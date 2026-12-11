use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use hermes_agent::AgentLoop;
use hermes_gateway::{AppState, GatewayServer};
use hermes_providers::InferenceProvider;
use hermes_state::StateDb;
use std::io::{self, Write};
use std::sync::Arc;

mod kanban_cli;
mod plugins_cli;
mod pm_cli;
// WP-6.1: Provider-/Runtime-Kommandos (model/moa/fallback/secrets/logout/proxy/lsp/codex-runtime/setup/migrate)
mod provider_cli;
// WP-6.2: Ops-Kommandos (browser/worktree/egress/pause/resume/webhook/peer/portal/project/hooks/pairing/console/skin).
mod ops_cli;
// WP-6.3: Data-/Management-Kommandos (backup/checkpoints/import/bundles/curator/pets/journey/
// computer-use/connectors/insights/usage/monitoring/vault/verify).
mod data_cli;
// WP-6.4: System-/Lifecycle-Kommandos (security/approvals/dump/debug/update/uninstall/acp/
// profile/completion/dashboard/serve/webapp).
mod system_cli;
// WP-6.5: Platform-/Messaging-Kommandos (whatsapp/whatsapp-cloud/slack/send/logs/prompt-size/login).
mod platforms_cli;
mod eval_cli;
mod openclaw_migrate;

#[cfg(test)]
pub(crate) mod test_env {
    pub static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub struct EnvGuard {
        prev_home: Option<std::ffi::OsString>,
        prev_root: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        pub fn set_isolated(dir: &std::path::Path) -> Self {
            let prev_home = std::env::var_os("RUSTY_HERMES_HOME");
            let prev_root = std::env::var_os("RUSTY_HERMES_STATE_ROOT");
            unsafe {
                std::env::set_var("RUSTY_HERMES_HOME", dir);
                std::env::set_var("RUSTY_HERMES_STATE_ROOT", dir);
            }
            Self { prev_home, prev_root }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev_home {
                    Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                    None => std::env::remove_var("RUSTY_HERMES_HOME"),
                }
                match &self.prev_root {
                    Some(v) => std::env::set_var("RUSTY_HERMES_STATE_ROOT", v),
                    None => std::env::remove_var("RUSTY_HERMES_STATE_ROOT"),
                }
            }
        }
    }
}

#[derive(Parser)]
#[command(name = "rusty-hermes")]
#[command(about = "Rusty Hermes ☤ - 100% Native Rust AI Agent", long_about = None)]
// WP-9.1: Version aus Workspace-Cargo.toml (kein Hardcode mehr); --version zeigt zusätzlich den Git-SHA-Stempel aus build.rs.
#[command(version = env!("CARGO_PKG_VERSION"), long_version = concat!(env!("CARGO_PKG_VERSION"), " (build ", env!("GIT_SHA_SHORT"), ")"))]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

/// WP-6.3: Hilfe einer Subkommando anzeigen (Upstream-Parität: nacktes Kommando → Hilfe, Exit 0).
fn print_subcommand_help(name: &str) -> anyhow::Result<()> {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    if let Some(sub) = cmd.find_subcommand_mut(name) {
        println!("{}", sub.render_help());
    }
    Ok(())
}

#[derive(Subcommand)]
enum Commands {
    /// Startet eine interaktive Chat-Sitzung im Terminal (Standardverhalten)
    Chat {
        /// Optionale Session-ID
        #[arg(short, long, default_value = "default_session")]
        session: String,
        /// Volle Terminal-UI (ratatui) statt Zeilen-Chat — verbindet sich mit dem Gateway
        #[arg(short = 't', long)]
        tui: bool,
    },
    /// Startet die eigenständige grafische Desktop-App
    Desktop,
    /// Alias für Desktop
    Gui,
    /// Startet die Terminal-UI (ratatui) — verbindet sich mit dem Gateway über /api/ws
    Tui {
        /// Gateway-URL (Standard: RUSTY_HERMES_GATEWAY_URL oder http://127.0.0.1:8808)
        #[arg(long)]
        url: Option<String>,
        /// Stufe 3: Zielprofil für diese TUI-Verbindung (`?profile=...` auf `/api/ws`)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Führt einen direkten Prompt mit dem Agenten aus
    Run {
        /// Der Eingabe-Prompt
        prompt: String,
        /// Optionale Session-ID
        #[arg(short, long, default_value = "default_session")]
        session: String,
    },
    /// Scannt das System nach lokalen LLMs (LM Studio, Ollama)
    Discover {
        /// Optionaler Zielhost (Standard: 127.0.0.1)
        #[arg(long)]
        host: Option<String>,
    },
    /// Startet den Gateway-Server (REST API & JSON-RPC für Desktop/Web)
    Gateway {
        /// Port für den Server (Standard: Config `gateway.port`, sonst 8808)
        #[arg(short, long)]
        port: Option<u16>,
        /// Bind-Adresse. Standard: 127.0.0.1 (nur lokal). Für LAN-Zugriff explizit `--host 0.0.0.0` setzen.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Isoliertes Gateway (trägt sich als isolated ein; umgeht Host-Singleton).
        #[arg(long)]
        isolated: bool,
    },
    // ── Phase 5: CLI-Subcommands (Parität zum Original-Hermes) ───────────────
    /// Konfiguration anzeigen oder setzen (get/set/list)
    Config {
        /// Optionales Zielprofil (z. B. `--profile work`); Standard: aktives/Default-Profil
        #[arg(long, global = true)]
        profile: Option<String>,
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Session-Verwaltung (list/show/create/delete/search/export/fork)
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// Cron-Job-Verwaltung (list/add/remove/toggle/history)
    Cron {
        #[command(subcommand)]
        action: CronAction,
    },
    /// MCP-Server-Status und -Verwaltung (list/probe/toggle/remove)
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Skill-Verwaltung (list/enable/disable)
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Systemstatus (Version, Profil, DB-Pfad, Gateway-Erreichbarkeit)
    Status,
    /// Diagnose: DB-Integrität, Zähler, Gateway-Port, Provider-Endpunkt
    Doctor,
    /// Memory-Anzeige/-Pflege für SOUL.md / MEMORY.md (show/save/clear)
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
    /// Toolset-Toggles und verfügbare Tools (list/toggle)
    Tools {
        #[command(subcommand)]
        action: ToolsAction,
    },
    /// Credential-Pool-Verwaltung (add/list/remove/reset/priority/refresh/status)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    // ── WP-1.4: Kanban-Board & Dispatcher (Parität zu upstream `hermes kanban`) ──
    /// Multi-Profil-Kollaborationsboard (Tasks, Abhängigkeiten, Dispatcher)
    Kanban {
        /// Board-Slug (Standard: 'default' unter dem State-Root)
        #[arg(long)]
        board: Option<String>,
        #[command(subcommand)]
        action: kanban_cli::KanbanAction,
    },
    // ── WP-1.5: Paketverwaltung (Parität zu upstream `hermes pm`) ────────────
    /// Paketverwaltung (lock/install/env/doctor/repair/environment/gc/bundle/status/update)
    Pm {
        #[command(subcommand)]
        action: pm_cli::PmAction,
    },
    // ── WP-2.4: Plugin-Verwaltung (Parität zu upstream `hermes plugins`) ─────
    /// Plugin-Verwaltung (list/install/enable/disable/info)
    Plugins {
        #[command(subcommand)]
        action: plugins_cli::PluginsAction,
    },
    // ── WP-6.1: Provider-/Runtime-Kommandos (Parität zu upstream `hermes`) ───
    /// Modell & Provider verwalten (show/list/set/switch)
    Model {
        #[command(subcommand)]
        action: provider_cli::ModelAction,
    },
    /// Mixture-of-Agents-Config verwalten (list/show/set/clear)
    Moa {
        #[command(subcommand)]
        action: provider_cli::MoaAction,
    },
    /// Fallback-Provider-Kette verwalten (list/add/remove/clear)
    Fallback {
        #[command(subcommand)]
        action: provider_cli::FallbackAction,
    },
    /// Externe Secret-Quellen verwalten (list/show/set/remove/status)
    Secrets {
        #[command(subcommand)]
        action: provider_cli::SecretsAction,
    },
    /// Provider-Credentials aus dem Auth-Pool entfernen
    Logout {
        /// Provider (Standard: aktiver Provider)
        #[arg(long)]
        provider: Option<String>,
    },
    /// Lokaler OpenAI-kompatibler Proxy zu OAuth-Providern (start/status/providers)
    Proxy {
        #[command(subcommand)]
        action: provider_cli::ProxyAction,
    },
    /// LSP-Server-Konfiguration verwalten (status/list/add/remove/enable/disable/which)
    Lsp {
        #[command(subcommand)]
        action: provider_cli::LspAction,
    },
    /// Codex-Runtime-Helfer (status/migrate)
    CodexRuntime {
        #[command(name = "codex-runtime")]
        #[command(subcommand)]
        action: provider_cli::CodexRuntimeAction,
    },
    /// Setup-Wizard für Provider/Modell/Gateway/Toolset
    Setup {
        /// Sektion (all|model|gateway|tools)
        #[arg(default_value = "all")]
        section: String,
        /// Nicht-interaktiv ausführen (Defaults/Env nutzen)
        #[arg(long)]
        non_interactive: bool,
        /// Alias für --non-interactive
        #[arg(short = 'y', long)]
        yes: bool,
        /// Relevante Config zuerst zurücksetzen
        #[arg(long)]
        reset: bool,
    },
    /// Config-Migrationen für retired Models/deprecated Settings (xai/relay)
    Migrate {
        #[command(subcommand)]
        action: provider_cli::MigrateAction,
    },
    /// OpenClaw-Migration & nicht-destruktive Staging-Bereinigung (migrate/cleanup)
    Claw {
        #[command(subcommand)]
        action: openclaw_migrate::ClawAction,
    },
    /// Importiert Arbeitsdaten aus fremden Agenten-Homes (z. B. `openclaw`)
    ImportAgent {
        /// Quell-Agent (unterstützt: `openclaw`)
        agent: String,
        /// Quellverzeichnis (Default: ~/.openclaw)
        #[arg(long)]
        source: Option<std::path::PathBuf>,
        /// Zielverzeichnis (Default: ~/.hermes oder HERMES_HOME)
        #[arg(long)]
        target: Option<std::path::PathBuf>,
        /// Migrationsumfang: minimal | user-data | full
        #[arg(long, default_value = "full")]
        preset: String,
        /// Nur Vorschau ohne Schreibzugriff
        #[arg(long)]
        dry_run: bool,
        /// Konflikte überschreiben (mit Pre-Migration-Backup)
        #[arg(long)]
        overwrite: bool,
        /// Caution-/Dangerous-Skills erzwingen
        #[arg(long)]
        force: bool,
        /// Secrets explizit mitmigrieren
        #[arg(long)]
        migrate_secrets: bool,
        /// Bericht als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
    // ── WP-6.2: Ops-Kommandos (Parität zu upstream `hermes`) ────────────────
    /// Browser-Profil-Sperren auflösen (close-profile)
    Browser {
        #[command(subcommand)]
        action: ops_cli::BrowserAction,
    },
    /// Git-Worktree-Audit/-Prune/-Restore (list/prune/restore)
    Worktree {
        #[command(subcommand)]
        action: ops_cli::WorktreeAction,
    },
    /// Egress-Proxy (iron-proxy) verwalten (install/setup/start/stop/restart/reload/status/disable/config)
    Egress {
        #[command(subcommand)]
        action: ops_cli::EgressAction,
    },
    /// Emergency stop: pause cron/kanban dispatch and new gateway turns
    Pause {
        /// Optional reason stored with the pause state and shown to users
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift the emergency stop set by `hermes pause`
    Resume,
    /// Webhook-Subscriptions verwalten (subscribe/list/remove/test)
    Webhook {
        #[command(subcommand)]
        action: ops_cli::WebhookAction,
    },
    /// Bot-to-Bot-Peers verwalten (add/list/remove/dm/run/status/stop)
    Peer {
        #[command(subcommand)]
        action: ops_cli::PeerAction,
    },
    /// Nous Portal (login/info/open/tools)
    Portal {
        #[command(subcommand)]
        action: ops_cli::PortalAction,
    },
    /// Projekt-Verwaltung (create/list/show/add-folder/remove-folder/rename/set-primary/use/archive/restore/bind-board)
    Project {
        #[command(subcommand)]
        action: ops_cli::ProjectAction,
    },
    /// Shell-Hooks verwalten (list/approve/test/revoke/doctor)
    Hooks {
        #[command(subcommand)]
        action: ops_cli::HooksAction,
    },
    /// DM-Pairing-Codes verwalten (list/approve/revoke/clear-pending)
    Pairing {
        #[command(subcommand)]
        action: ops_cli::PairingAction,
    },
    /// Sichere Kommando-Konsole über die portierten CLI-Befehle
    Console,
    /// TUI-/Chat-Skins verwalten (list/use/set)
    Skin {
        #[command(subcommand)]
        action: ops_cli::SkinAction,
    },
    // ── WP-6.3: Data-/Management-Kommandos (Parität zum Original-Hermes) ───
    /// Hermes-State in eine Zip-Datei sichern (Backup)
    Backup {
        /// Ausgabepfad der Zip-Datei (Default: <home>/hermes-backup-<timestamp>.zip)
        #[arg(short, long)]
        output: Option<String>,
        /// Quick-Snapshot: nur kritische State-Dateien
        #[arg(short, long)]
        quick: bool,
        /// Label für den Snapshot (nur mit --quick)
        #[arg(short, long)]
        label: Option<String>,
        /// Alte hermes-backup-*.zip über die neuesten N hinaus löschen (Default 3; 0 = alle behalten)
        #[arg(short, long, default_value_t = 3)]
        keep: u32,
    },
    /// Hermes-Backup aus einer Zip-Datei wiederherstellen
    Import {
        /// Pfad zur Backup-Zip-Datei
        zipfile: String,
        /// Vorhandene Dateien ohne Rückfrage überschreiben
        #[arg(short, long)]
        force: bool,
    },
    /// Message-History-Checkpoints verwalten (status/list/create/rewind/prune/clear)
    Checkpoints {
        #[command(subcommand)]
        action: Option<data_cli::CheckpointAction>,
    },
    /// Skill-Bundles verwalten (list/show/create/delete/reload)
    Bundles {
        #[command(subcommand)]
        action: Option<data_cli::BundleAction>,
    },
    /// Skill-Curator verwalten (status/usage/run/pause/resume/archive/prune/…)
    Curator {
        #[command(subcommand)]
        action: Option<data_cli::CuratorAction>,
    },
    /// Petdex-Pets verwalten (list/install/select/show/off/scale/remove/doctor)
    Pets {
        #[command(subcommand)]
        action: Option<data_cli::PetAction>,
    },
    /// Lern-Timeline anzeigen (Skills + Memory); Subaktionen list/delete/edit
    Journey {
        /// Rohen Graph-Payload als JSON ausgeben
        #[arg(long)]
        json_flag: bool,
        #[command(subcommand)]
        action: Option<data_cli::JourneyAction>,
    },
    /// Computer-Use-Backend verwalten (install/status/doctor/enable/disable/permissions)
    ComputerUse {
        #[command(subcommand)]
        action: Option<data_cli::ComputerUseAction>,
    },
    /// Hosted-App-Connectoren verwalten (list/accounts/connect/rename/disconnect)
    Connectors {
        #[command(subcommand)]
        action: Option<data_cli::ConnectorAction>,
    },
    /// Nutzungs-Insights und Analytics anzeigen (Token, Modelle, Tools, Tagesverlauf)
    Insights {
        /// Anzahl der zu analysierenden Tage (Default 30)
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// Nach Plattform filtern (cli, telegram, discord, …)
        #[arg(long)]
        source: Option<String>,
    },
    /// Phase 6: Streng lesende Optimierungsanalyse lokaler Chat-Logs (KV-Cache, Loops, Tool-Feedback, Approvals)
    Analyze {
        #[command(subcommand)]
        action: Option<data_cli::AnalyzeAction>,
    },
    /// Provider-Konten-Limits anzeigen (Quota-Fenster des konfigurierten Providers)
    Usage {
        /// Provider explizit wählen (Default: konfigurierter)
        #[arg(long)]
        provider: Option<String>,
    },
    /// Gateway-Monitoring inspizieren (Health-Export & Diagnostics-Postur)
    Monitoring {
        #[command(subcommand)]
        action: Option<data_cli::MonitoringAction>,
    },
    /// Credential-/Secret-Vault verwalten (add/list/rm/lock/unlock/sources)
    Vault {
        #[command(subcommand)]
        action: data_cli::VaultAction,
    },
    /// Projekt-Run-Rezept erkennen und Smoke-Testen (bootstrap→build→test→start)
    Verify {
        /// Projekt-Root zum Verifizieren (Default: aktuelles Verzeichnis)
        path: Option<String>,
        /// Nur Rezept erkennen und als JSON ausgeben — nichts ausführen
        #[arg(long)]
        detect_only: bool,
        /// Rezept als .hermes/environment.json speichern
        #[arg(long)]
        save: bool,
        /// Start-Phase (App + Readiness-Poll) überspringen
        #[arg(long)]
        skip_start: bool,
        /// Nur die angegebenen Phasen ausführen (wiederholbar: bootstrap|build|test|start)
        #[arg(long)]
        phase: Vec<String>,
        /// Port für den Readiness-Poll überschreiben
        #[arg(long)]
        port: Option<u16>,
        /// Timeout pro Phase in Sekunden (Default 600)
        #[arg(long, default_value_t = 600.0)]
        timeout: f64,
        /// Readiness-Poll-Timeout in Sekunden (Default 60)
        #[arg(long, default_value_t = 60.0)]
        ready_timeout: f64,
        /// Maschinell lesbares JSON-Ergebnis
        #[arg(long)]
        json_flag: bool,
    },
    // ── WP-6.4: System-/Lifecycle-Kommandos (Parität zu upstream `hermes`) ──────────────
    /// Supply-Chain-Security-Audit & Advisory-Katalog (audit/advisories)
    Security {
        #[command(subcommand)]
        action: system_cli::SecurityAction,
    },
    /// Docker-/Podman-Sandbox-Image bauen, prüfen und aktivieren (status/build-image/test)
    Sandbox {
        /// Ziel-Profil (Default: aktives Profil)
        #[arg(long, global = true)]
        profile: Option<String>,
        #[command(subcommand)]
        action: system_cli::SandboxAction,
    },
    /// Approval-History auswerten & command_allowlist vorschlagen (suggest/test)
    Approvals {
        #[command(subcommand)]
        action: system_cli::ApprovalsAction,
    },
    /// Setup-Dump für Support/Debugging anzeigen
    Dump {
        /// API-Keys maskiert anzeigen (Default: nur set/not set)
        #[arg(long)]
        show_keys: bool,
    },
    /// Debug-Report erstellen & teilen (share/delete)
    Debug {
        #[command(subcommand)]
        action: system_cli::DebugAction,
    },
    /// Hermes über den Git-Kanal aktualisieren (WP-4.5)
    Update {
        /// Nur prüfen, ob ein Update verfügbar ist — nichts ändern
        #[arg(long)]
        check: bool,
    },
    /// Hermes deinstallieren (Code/GUI/Daten; --dry-run zeigt nur die Liste)
    Uninstall {
        /// Alles entfernen: Code + GUI + Daten
        #[arg(long)]
        full: bool,
        /// Desktop-GUI-Artefakte entfernen
        #[arg(long)]
        gui: bool,
        /// User-Daten (State-Root) entfernen
        #[arg(long)]
        data: bool,
        /// Nur die Liste der zu entfernenden Artefakte anzeigen — nichts löschen
        #[arg(long)]
        dry_run: bool,
    },
    /// Agent Client Protocol Server starten (VS Code/Zed/JetBrains-Anbindung)
    Acp {
        /// Versions-Info des ACP-Servers anzeigen
        #[arg(long = "version")]
        version_flag: bool,
        /// Nur prüfen, ob der ACP-Server verfügbar ist
        #[arg(long)]
        check: bool,
    },
    /// Profile verwalten (list/use/create/delete/show)
    Profile {
        #[command(subcommand)]
        action: system_cli::ProfileAction,
    },
    /// Shell-Completion-Skripte generieren (bash/zsh/fish)
    Completion {
        /// Ziel-Shell (bash|zsh|fish)
        shell: String,
    },
    /// Gateway-Dashboard öffnen (startet das Gateway bei Bedarf)
    Dashboard {
        /// Browser nicht automatisch öffnen
        #[arg(long)]
        no_open: bool,
        /// Gateway nicht starten, wenn es nicht läuft
        #[arg(long)]
        no_spawn: bool,
    },
    /// Gateway im Vordergrund starten (Lifecycle-Handling)
    Serve {
        /// Port überschreiben (Default: Config gateway.port oder 8808)
        #[arg(long)]
        port: Option<u16>,
        /// Bind-Host (Default: 127.0.0.1; 0.0.0.0 für LAN-Zugriff)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Isoliertes Gateway (umgeht Host-Singleton).
        #[arg(long)]
        isolated: bool,
    },
    /// Webapp starten/verwalten (startet das Gateway bei Bedarf)
    Webapp {
        /// Browser nicht automatisch öffnen
        #[arg(long)]
        no_open: bool,
        /// Webapp-Bundle neu bauen (erzwingt den Build)
        #[arg(long)]
        force_build: bool,
        /// Build überspringen und das bestehende Bundle verwenden
        #[arg(long)]
        skip_build: bool,
        /// Nur bauen — nicht starten
        #[arg(long)]
        build_only: bool,
        /// Status der Webapp anzeigen
        #[arg(long)]
        status: bool,
        /// Aus dem Webapp-Session-Speicher abmelden
        #[arg(long)]
        sign_out: bool,
    },
    // ── WP-6.5: Platform-/Messaging-Kommandos (Parität zu upstream `hermes`) ──────────────
    /// WhatsApp einrichten (Baileys-Bridge für persönliche Konten) — Config-Keys verwalten
    Whatsapp {
        /// Modus wählen: bot (separate Bot-Nummer) oder self-chat (persönliche Nummer)
        #[arg(long)]
        mode: Option<String>,
        /// Erlaubte Nutzer (kommagetrennte Telefonnummern, * für alle)
        #[arg(long)]
        allowed_users: Option<String>,
        /// WhatsApp aktivieren (WHATSAPP_ENABLED=true)
        #[arg(long)]
        enable: bool,
        /// WhatsApp deaktivieren (WHATSAPP_ENABLED=false)
        #[arg(long)]
        disable: bool,
    },
    /// WhatsApp Business Cloud API einrichten (offizielles Meta-Adapter) — Config-Keys verwalten
    #[command(name = "whatsapp-cloud")]
    WhatsappCloud {
        /// Access-Token der Meta-Cloud-API setzen (whatsapp_cloud.access_token)
        #[arg(long)]
        token: Option<String>,
        /// Phone-Number-ID der Meta-Cloud-API setzen (whatsapp_cloud.phone_number_id)
        #[arg(long)]
        phone_number_id: Option<String>,
        /// App-Secret für HMAC-Signaturprüfung setzen (whatsapp_cloud.app_secret)
        #[arg(long)]
        app_secret: Option<String>,
        /// Webhook-Verify-Token setzen
        #[arg(long)]
        verify_token: Option<String>,
        /// Öffentliche Webhook-URL setzen
        #[arg(long)]
        webhook_url: Option<String>,
        /// Cloud-API aktivieren
        #[arg(long)]
        enable: bool,
        /// Cloud-API deaktivieren
        #[arg(long)]
        disable: bool,
    },
    /// Slack-Integration-Helfer (Manifest-Generierung)
    Slack {
        #[command(subcommand)]
        action: platforms_cli::SlackAction,
    },
    /// Nachricht an eine konfigurierte Plattform senden (Skripte, Cron-Jobs, CI)
    Send {
        /// Zustell-Ziel. Format: 'platform', 'platform:chat_id' oder 'platform:chat_id:thread_id'
        #[arg(short = 't', long)]
        to: Option<String>,
        /// Nachrichtentext. Falls weggelassen, aus --file oder stdin lesen.
        message: Option<String>,
        /// Nachrichtentext aus PATH lesen (nur Text). '-' erzwingt stdin.
        #[arg(short = 'f', long)]
        file: Option<std::path::PathBuf>,
        /// Betreff-/Header-Zeile vor dem Nachrichtentext einfügen
        #[arg(short = 's', long)]
        subject: Option<String>,
        /// Nur WhatsApp: native Teilnehmer-Erwähnung hinzufügen (wiederholbar)
        #[arg(long)]
        mention: Vec<String>,
        /// Verfügbare Ziele auflisten. Optionaler Positional-Filter: `send --list telegram`
        #[arg(short = 'l', long = "list")]
        list_flag: bool,
        /// stdout bei Erfolg unterdrücken (nur Exit-Code)
        #[arg(short = 'q', long)]
        quiet: bool,
        /// Rohes JSON-Ergebnis statt menschenlesbarer Ausgabe
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Hermes-Logdateien anzeigen und filtern (agent/errors/gateway/gui/desktop/update/handoff/list)
    Logs {
        /// Anzuzeigendes Log: agent (Default), errors, gateway, gui, desktop, update, handoff oder 'list'
        log_name: Option<String>,
        /// Anzahl der anzuzeigenden Zeilen (Default: 50)
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Log in Echtzeit verfolgen (wie tail -f)
        #[arg(short = 'f', long)]
        follow: bool,
        /// Minimales LogLevel anzuzeigen (DEBUG, INFO, WARNING, ERROR)
        #[arg(long)]
        level: Option<String>,
        /// Zeilen nach dieser Session-ID-Teilzeichenkette filtern
        #[arg(long)]
        session: Option<String>,
        /// Zeilen seit TIME anzeigen (z. B. 1h, 30m, 2d)
        #[arg(long)]
        since: Option<String>,
        /// Nach Komponente filtern: gateway, agent, tools, cli, cron, gui
        #[arg(long)]
        component: Option<String>,
    },
    /// Byte-Aufschlüsselung von System-Prompt + Tool-Schemas anzeigen (offline)
    #[command(name = "prompt-size")]
    PromptSize {
        /// Zu simulierende Plattform (cli, telegram, discord, …). Default: cli
        #[arg(long, default_value = "cli")]
        platform: String,
        /// Aufschlüsselung als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Batch-Runner über JSONL-Aufgaben mit optionalem Trajectory-Export
    Batch {
        /// Eingabedatei (.jsonl) mit `{id?, prompt, expected?, grader?}`-Zeilen
        input: std::path::PathBuf,
        /// Zieldatei für JSONL-Trajektorien
        #[arg(short = 'o', long)]
        output: Option<std::path::PathBuf>,
        /// Maximale gleichzeitige Tasks (1..=32)
        #[arg(short = 'j', long, default_value_t = 4)]
        concurrency: usize,
        /// Zusammenfassung als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Eval-Harness mit automatischen Gradern (`exact`, `substring`, `regex`, `json_keys`)
    Eval {
        /// Eingabedatei (.jsonl)
        input: std::path::PathBuf,
        /// Optionale Zieldatei für JSONL-Trajektorien
        #[arg(short = 'o', long)]
        output: Option<std::path::PathBuf>,
        /// Maximale gleichzeitige Tasks (1..=32)
        #[arg(short = 'j', long, default_value_t = 4)]
        concurrency: usize,
        /// Mindest-Pass-Rate (0.0..=1.0), unter der Exit-Code 1 geliefert wird
        #[arg(long, default_value_t = 1.0)]
        min_pass_rate: f64,
        /// Ergebnis als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// RL-Umgebungen & ShareGPT-Trajektorien (list/run/compress/inspect)
    Rl {
        #[command(subcommand)]
        action: eval_cli::RlAction,
    },
    /// 7-Säulen-Alignment- & Harness-Verifikation (Identität, Sicherheit, Delegation, Recovery, Memory, Autonomie, Stabilität)
    Alignment {
        /// Optionale Säule (`identity`, `safety`, `delegation`, `recovery`, `memory`, `autonomy`, `stability` oder `1`..`7`)
        #[arg(long)]
        pillar: Option<String>,
        /// Ergebnis als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
        /// Optionaler Zielpfad für JSON-Report
        #[arg(short = 'o', long)]
        output: Option<std::path::PathBuf>,
        /// Optionaler Zielpfad für Markdown-Scorecard
        #[arg(long)]
        markdown: Option<std::path::PathBuf>,
        /// Optional gegen ein echtes konfiguriertes Sprachmodell statt deterministischem Mock prüfen
        #[arg(long)]
        live: bool,
        /// Modellname im `--live`-Modus (Default: aktives Modell aus Config)
        #[arg(long)]
        model: Option<String>,
    },
    /// A-16: Deterministischer Rainbow Hermes Test-Controller & Evaluations-Engine (run/trends)
    #[command(name = "test-controller")]
    TestController {
        #[command(subcommand)]
        action: TestControllerAction,
    },
    /// Langzeit-Endurance- & Soak-Harness (Multi-Profil-Konkurrenz, Fault-Injection, WAL-Restarts)
    Soak {
        /// Maximale Anzahl an Turns pro Soak-Lauf (Standard: 24)
        #[arg(long, default_value_t = 24)]
        max_turns: usize,
        /// Maximale Wanduhrzeit in Sekunden (0 = turn-begrenzt)
        #[arg(long, default_value_t = 0)]
        duration_secs: u64,
        /// Anzahl paralleler Profile/Worker (Standard: 3)
        #[arg(long, default_value_t = 3)]
        concurrency: usize,
        /// Simulierter SQLite-WAL-Restart alle N Turns (Standard: 8)
        #[arg(long, default_value_t = 8)]
        restart_every: usize,
        /// Deterministischer PRNG-Seed (Standard: SoakConfig::default().seed)
        #[arg(long)]
        seed: Option<u64>,
        /// Fault-Injection-Rate zwischen 0.0 und 1.0 (Standard: 0.25)
        #[arg(long, default_value_t = 0.25)]
        fault_rate: f64,
        /// Anzahl isolierter paralleler Profile (1..=8, Standard: 2)
        #[arg(long, default_value_t = 2)]
        profiles: usize,
        /// Gegen ein echtes OpenAI-kompatibles Live-Modell testen statt lokalem Mock-Server
        #[arg(long)]
        live: bool,
        /// API-Endpoint für --live (Standard: http://127.0.0.1:1234/v1)
        #[arg(long)]
        endpoint: Option<String>,
        /// Modell-ID für --live
        #[arg(long)]
        model: Option<String>,
        /// Optionaler Bearer API-Key für --live
        #[arg(long)]
        api_key: Option<String>,
        /// Strukturierten Soak-Report als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Veraltetes Alias-Kommando (hidden) — zeigt eine Deprecation-Meldung
    #[command(hide = true)]
    Login {
        /// (veraltet) Provider-Name; wird ignoriert — siehe `hermes model`
        #[arg(long)]
        provider: Option<String>,
        /// Portal-Basis-URL (Default: Produktions-Portal)
        #[arg(long)]
        portal_url: Option<String>,
        /// Inference-API-Basis-URL (Default: Produktions-Inference-API)
        #[arg(long)]
        inference_url: Option<String>,
        /// Zu verwendende OAuth-Client-ID (Default: hermes-cli)
        #[arg(long)]
        client_id: Option<String>,
        /// Anzufordernder OAuth-Scope
        #[arg(long)]
        scope: Option<String>,
        /// Browser nicht automatisch öffnen
        #[arg(long)]
        no_browser: bool,
        /// HTTP-Request-Timeout in Sekunden (Default: 15)
        #[arg(long, default_value_t = 15.0)]
        timeout: f64,
        /// Pfad zur CA-Bundle-PEM-Datei für TLS-Verifikation
        #[arg(long)]
        ca_bundle: Option<std::path::PathBuf>,
        /// TLS-Verifikation deaktivieren (nur zum Testen)
        #[arg(long)]
        insecure: bool,
    },
}

#[derive(Subcommand)]
enum TestControllerAction {
    /// Deterministische Test-Controller-Suite ausführen (SOUL/AGENTS/Security/Memory/Agent/Multi-Agent)
    Run {
        /// Deterministischer PRNG-Seed (Standard: DEFAULT_SEED)
        #[arg(long)]
        seed: Option<u64>,
        /// Ziel-Suite: all, soul, agents, security, memory, agent, multi-agent (kommagetrennt möglich)
        #[arg(long, default_value = "all")]
        suite: String,
        /// Optionaler Case-ID-/Titel-Filter (Substring)
        #[arg(long)]
        case: Option<String>,
        /// Reproduzierbarkeit über zwei identische Läufe bit-identisch verifizieren
        #[arg(long)]
        verify_repro: bool,
        /// Optionaler Pfad für die JSONL-Trend-Historie (Standard: <hermes_home>/evals/test-controller-history.jsonl)
        #[arg(long)]
        history: Option<std::path::PathBuf>,
        /// Strukturierten Report als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
        /// Gegen einen echten OpenAI-kompatiblen Live-Endpunkt ausführen statt deterministischem Harness
        #[arg(long)]
        live: bool,
        /// Modell-ID im `--live`-Modus (Standard: erstes Nicht-Embedding-Modell aus `GET {endpoint}/models`)
        #[arg(long)]
        model: Option<String>,
        /// OpenAI-kompatible Basis-URL im `--live`-Modus (Standard: http://127.0.0.1:1234/v1)
        #[arg(long)]
        endpoint: Option<String>,
        /// Optionaler API-Key für den `--live`-Endpunkt (Authorization: Bearer)
        #[arg(long)]
        api_key: Option<String>,
        /// Request-Timeout pro Live-Case in Sekunden (Standard: 90)
        #[arg(long, default_value_t = 90)]
        timeout_secs: u64,
    },
    /// Historische Evaluation-Trends aus JSONL-Historie analysieren
    Trends {
        /// Optionaler Pfad zur JSONL-Trend-Historie
        #[arg(long)]
        history: Option<std::path::PathBuf>,
        /// Trend-Analyse als JSON ausgeben
        #[arg(long = "json")]
        json_flag: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Einzelnen Wert anzeigen (key) oder alle ohne Argument
    Get { key: Option<String> },
    /// Wert setzen: config set <key> <value>
    Set { key: String, value: String },
    /// Alle Werte auflisten
    List,
}

#[derive(Subcommand)]
pub(crate) enum SessionsAction {
    /// Sessions auflisten (neueste zuerst)
    List {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// Alle Messages einer Session anzeigen
    Show { id: String },
    /// Leere Session anlegen
    Create { id: String },
    /// Session inkl. Messages löschen
    Delete { id: String },
    /// Volltextsuche über alle Messages (FTS5)
    Search {
        query: String,
        #[arg(short, long, default_value_t = 10)]
        limit: usize,
    },
    /// Session als Markdown, HTML oder JSON exportieren (funktioniert auch offline)
    Export {
        /// Session-ID
        id: String,
        /// Zielformat: md | markdown | html | json
        #[arg(long, default_value = "md")]
        format: String,
        /// Optionale Zieldatei (ohne Angabe: Ausgabe auf stdout)
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
        /// Secret-Redaction deaktivieren (Standard: aktiv)
        #[arg(long)]
        no_redact: bool,
        /// Gedankenkette / Reasoning im Export einschließen (Standard: aus)
        #[arg(long)]
        include_reasoning: bool,
    },
    /// Session forken oder bis zu einer Message-RowID abzweigen (funktioniert auch offline)
    Fork {
        /// Quell-Session-ID
        id: String,
        /// Optionale maximale Message-RowID (inklusive) für Branch
        #[arg(long)]
        up_to: Option<i64>,
        /// Optionaler benutzerdefinierter Titel
        #[arg(long)]
        title: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum CronAction {
    /// Alle Jobs auflisten
    List,
    /// Job anlegen: cron add <title> <schedule> <prompt> [--channel chat]
    Add {
        title: String,
        schedule: String,
        prompt: String,
        #[arg(long, default_value = "chat")]
        channel: String,
    },
    /// Job löschen
    Remove { id: String },
    /// Job aktivieren/deaktivieren
    Toggle {
        id: String,
        #[arg(short, long)]
        enable: bool,
    },
    /// Ausführungs-History anzeigen
    History {
        #[arg(short, long, default_value_t = 10)]
        limit: usize,
    },
}

#[derive(Subcommand)]
pub(crate) enum McpAction {
    /// Konfigurierte MCP-Server auflisten
    List,
    /// Server-Verbindung testen
    Probe { id: String },
    /// Server aktivieren/deaktivieren
    Toggle {
        id: String,
        #[arg(long)]
        disable: bool,
    },
    /// Server entfernen
    Remove { id: String },
    /// Neuen Stdio- oder HTTP-MCP-Server registrieren
    Add {
        id: String,
        #[arg(long)]
        command: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        url: Option<String>,
    },
    /// Katalog verfügbarer Nous-/Community-MCP-Server anzeigen (66 Einträge)
    Catalog {
        #[arg(long)]
        query: Option<String>,
    },
    /// MCP-Server direkt aus dem eingebetteten Katalog installieren
    Install {
        name: String,
        #[arg(long)]
        disabled: bool,
    },
    /// Include-/Exclude-Tool-Filter für einen MCP-Server setzen
    ToolsFilter {
        id: String,
        #[arg(long = "include")]
        include: Vec<String>,
        #[arg(long = "exclude")]
        exclude: Vec<String>,
    },
    /// Hermes-Tools, Ressourcen & Skills selbst als Stdio-MCP-Server bereitstellen (Standard: read-only)
    Serve {
        /// Optional: bestimmtes Toolset statt kuratierter Standard-Tools exponieren
        #[arg(long)]
        toolset: Option<String>,
        /// Alle verfügbaren Agent-Tools exponieren (ohne --allow-write weiterhin read-only gefiltert)
        #[arg(long)]
        all_tools: bool,
        /// Nur lesende Tools ohne Schreib-/Ausführungsrechte exponieren (Standard; gewinnt auch bei --allow-write)
        #[arg(long)]
        read_only: bool,
        /// Explizites Opt-in für mutierende/schreibende MCP-Tools (RH-005: Standard ist read-only)
        #[arg(long)]
        allow_write: bool,
        /// Optionale MCP-Client-Identität für Pro-Client-Toolset-/Berechtigungsrichtlinien (`mcp.server.clients.<id>.*`)
        #[arg(long)]
        client: Option<String>,
        /// Explizites Opt-in für private Ressourcen (`MEMORY.md`, `USER.md`, `hermes://sessions*`) — Standard: gesperrt (RH-006)
        #[arg(long)]
        expose_private_resources: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum SkillsAction {
    /// Alle Skills auflisten (mit Enabled-Status)
    List,
    /// Skill aktivieren
    Enable { name: String },
    /// Skill deaktivieren
    Disable { name: String },
    /// Skill-Verzeichnis oder -Datei statisch mit skills_guard v10 scannen
    Scan {
        /// Pfad zum Skill-Ordner, einer SKILL.md oder Name eines installierten Skills
        target: String,
        #[arg(long, default_value = "community")]
        source: String,
    },
    /// Hub-Registries (GitHub, skills.sh, ClawHub) durchsuchen
    Search {
        query: String,
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
    /// Skill aus GitHub/skills.sh/ClawHub/URL installieren (inkl. skills_guard-Check)
    Install {
        identifier: String,
        #[arg(long)]
        force: bool,
    },
    /// Installierten Skill aus dem lokalen Store entfernen
    Uninstall { name: String },
    /// SKILL.md eines installierten Skills anzeigen
    Show { name: String },
}

#[derive(Subcommand)]
pub(crate) enum MemoryAction {
    /// Inhalt anzeigen (memory | soul)
    Show {
        #[arg(default_value = "memory")]
        file: String,
    },
    /// Text anhängen (--replace überschreibt): memory save <text> [--file memory|soul]
    Save {
        text: String,
        #[arg(long)]
        replace: bool,
        #[arg(long, default_value = "memory")]
        file: String,
    },
    /// Datei löschen (memory | soul)
    Clear {
        #[arg(default_value = "memory")]
        file: String,
    },
    /// Memory-Hygiene prüfen und abgelaufene/temporäre/doppelte Einträge verlustfrei nach MEMORY_ARCHIVE.md archivieren (Default: Dry-Run)
    Curate {
        /// Änderungen tatsächlich anwenden und nach MEMORY_ARCHIVE.md archivieren (ohne Flag: nur Vorschau)
        #[arg(long)]
        apply: bool,
        /// Maschinenlesbare JSON-Ausgabe
        #[arg(long)]
        json: bool,
        /// Zieldatei: memory (MEMORY.md) oder user (USER.md)
        #[arg(long, default_value = "memory")]
        file: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ToolsAction {
    /// Toolset-Toggles + verfügbare Tools anzeigen
    List,
    /// Toolset aktivieren/deaktivieren: tools toggle <name> <true|false>
    Toggle { name: String, enabled: bool },
    /// Auflöste Tool-Liste eines Upstream-Toolsets anzeigen: tools show <name>
    Show { name: String },
}

/// WP-0.2: Credential-Pool-Verwaltung (hermes-auth).
#[derive(Subcommand)]
enum AuthAction {
    /// API-Key zum Pool hinzufügen (OAuth-Flows folgen in WP-3.3)
    Add {
        provider: String,
        #[arg(long)]
        api_key: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long, default_value_t = 0)]
        priority: i32,
    },
    /// Pool-Zeilen auflisten (alle Provider oder einen)
    List { provider: Option<String> },
    /// Zeile entfernen (ID, Label oder Index) und Source unterdrücken
    Remove { provider: String, target: String },
    /// Status/Cooldowns zurücksetzen (eine Zeile oder alle)
    Reset {
        provider: String,
        target: Option<String>,
    },
    /// Priorität einer Zeile ändern (0 = höchste)
    Priority {
        provider: String,
        target: String,
        priority: i32,
    },
    /// Cooldown einer Zeile auflösen (Store-Zustand wird cleared)
    Refresh {
        provider: String,
        target: Option<String>,
    },
    /// Pool-Status anzeigen (aktiver Provider, Zeilen pro Provider, Store-Pfad)
    Status { provider: String },
}

async fn run_interactive_chat(
    agent: Arc<AgentLoop>,
    db: Arc<StateDb>,
    session: &str,
) -> Result<()> {
    println!("{}", "==========================================".cyan());
    println!(
        "{}",
        "   ☤ Rusty Hermes ☤ - Terminal Chat       ".bold().cyan()
    );
    println!("{}", "==========================================".cyan());
    println!("Session: {} | Tippe '/exit' zum Beenden.", session.yellow());
    println!();

    db.create_session(session, "cli_chat", None).ok();

    loop {
        print!("{} ", "User >".bold().green());
        io::stdout().flush()?;

        // L-06: Blocking read auf einem dedizierten Thread — blockiert keinen Runtime-Worker.
        let line_result = tokio::task::spawn_blocking(|| {
            let stdin = io::stdin();
            let mut line = String::new();
            let n = stdin.read_line(&mut line)?;
            Ok::<Option<String>, io::Error>(if n == 0 { None } else { Some(line) })
        })
        .await
        .map_err(|e| io::Error::other(e.to_string()))??;

        let input = match line_result {
            Some(l) => l,
            None => break, // EOF (z. B. Strg+D)
        };

        let input = input.trim();
        if input.is_empty() {
            continue;
        }

        if input == "/exit" || input == "exit" || input == "quit" {
            println!("{}", "Auf Wiedersehen!".cyan());
            break;
        }

        if input == "/discover" {
            println!("{}", "Scanne lokale Inferenz-Server...".cyan());
            let endpoints = InferenceProvider::discover_local(Some("127.0.0.1")).await;
            if endpoints.is_empty() {
                println!("{}", "Keine aktiven lokalen Endpunkte gefunden.".yellow());
            } else {
                for ep in endpoints {
                    println!(
                        "{} Gefunden: {}:{} ({})",
                        "✔".green(),
                        ep.host,
                        ep.port,
                        ep.provider_type
                    );
                }
            }
            continue;
        }

        let response = match agent.run_turn(session, input).await {
            Ok(res) => res.response,
            Err(e) => format!("Fehler bei Inferenz: {}", e),
        };

        println!("\n{} {}\n", "Rusty Hermes ☤:".bold().magenta(), response);
    }

    Ok(())
}

/// WP-5.1: Startet die ratatui-TUI gegen das Gateway (spawnt es bei Bedarf).
async fn run_tui(url_override: Option<String>, profile_override: Option<String>) -> Result<()> {
    let base = url_override.unwrap_or_else(hermes_tui::app::resolve_gateway_url);
    let url = hermes_tui::app::attach_profile_query(&base, profile_override.as_deref());
    // Local-Bootstrap: kein Gateway erreichbar → als Kind-Prozess starten.
    let gateway_child = hermes_tui::app::spawn_gateway_if_needed(&url).await?;
    if gateway_child.is_some() {
        eprintln!("{} {}", "Gateway wird gestartet:".dimmed(), url.dimmed());
        let port: u16 = url.rsplit_once(':').and_then(|p| p.1.parse().ok()).unwrap_or(8808);
        if !hermes_tui::app::wait_for_port("127.0.0.1", port, std::time::Duration::from_secs(15)).await {
            anyhow::bail!("Gateway wurde nicht erreichbar: {url}");
        }
    }
    // Bindung lebt bis zum Funktionsende → Kind-Prozess überlebt die TUI-Laufzeit.
    let _gateway_child = gateway_child;
    hermes_tui::app::run(&url).await
}

fn launch_desktop_process() -> Result<()> {
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let default_bin = format!(r"{local_app}\Rusty_Hermes\bin\rusty-hermes-desktop.exe");
    let legacy_bin = format!(r"{local_app}\rusty-hermes\bin\rusty-hermes-desktop.exe");
    let target_bin = r"target\x86_64-pc-windows-gnu\release\hermes-desktop.exe";
    let candidates = [
        "rusty-hermes-desktop.exe",
        &default_bin,
        &legacy_bin,
        target_bin,
        "hermes-desktop.exe",
    ];

    for candidate in &candidates {
        if std::path::Path::new(candidate).exists() {
            println!("{} Starte Desktop App: {}", "☤".bold().cyan(), candidate);
            std::process::Command::new(candidate).spawn()?;
            return Ok(());
        }
    }

    println!(
        "{} Starte 'rusty-hermes-desktop' aus dem Systempfad...",
        "☤".bold().cyan()
    );
    std::process::Command::new("rusty-hermes-desktop.exe").spawn()?;
    Ok(())
}

// ── Phase 5: CLI-Handler-Funktionen ────────────────────────────────────────

/// Kandidaten-Pfade für SOUL.md / MEMORY.md (Env, Exe-Verzeichnis, Standard-Orte).
fn resolve_memory_file(file: &str) -> Option<std::path::PathBuf> {
    let fname = if file.eq_ignore_ascii_case("soul") || file.eq_ignore_ascii_case("soul.md") {
        "SOUL.md"
    } else if file.eq_ignore_ascii_case("user") || file.eq_ignore_ascii_case("user.md") {
        "USER.md"
    } else if file.eq_ignore_ascii_case("archive")
        || file.eq_ignore_ascii_case("memory_archive")
        || file.eq_ignore_ascii_case("memory_archive.md")
    {
        hermes_tools::memory::MEMORY_ARCHIVE_FILENAME
    } else {
        "MEMORY.md"
    };
    // Aktives benanntes Profil: profiles/<active>/<file> hat strengen Vorrang.
    // Audit #4: Für profil-isolierte Gedächtnisdateien (`MEMORY.md`, `USER.md`, `MEMORY_ARCHIVE.md`)
    // darf bei aktivem benanntem Profil NIEMALS still auf CWD oder Default-Profil zurückgefallen werden!
    if let Some(p) = hermes_state::StateDb::active_profile_file(fname) {
        if matches!(
            fname,
            "MEMORY.md" | "USER.md" | hermes_tools::memory::MEMORY_ARCHIVE_FILENAME
        ) {
            return p.exists().then_some(p);
        }
        if p.exists() {
            return Some(p);
        }
    }
    let env_var = if fname == "SOUL.md" {
        "HERMES_SOUL_PATH"
    } else if fname == "MEMORY.md" {
        "HERMES_MEMORY_PATH"
    } else {
        ""
    };
    let mut candidates: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from(fname)];
    if !env_var.is_empty()
        && let Ok(v) = std::env::var(env_var)
    {
        candidates.push(std::path::PathBuf::from(v));
    }
    // Aktives Profil: profiles/<active>/<file> vor den globalen Kandidaten.
    if let Some(p) = hermes_state::StateDb::active_profile_file(fname) {
        candidates.push(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe.parent()
    {
        candidates.push(p.join(fname));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            std::path::PathBuf::from(local_app)
                .join("rusty-hermes")
                .join(fname),
        );
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(std::path::PathBuf::from(home).join(".hermes").join(fname));
    }
    candidates.into_iter().find(|c| c.exists())
}

/// Skills-Verzeichnis-Kandidaten (gleiche Logik wie der Gateway-Skills-Handler).
fn skills_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = vec![std::path::PathBuf::from("skills")];
    if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
        candidates.push(std::path::PathBuf::from(v));
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            std::path::PathBuf::from(local_app)
                .join("rusty-hermes")
                .join("skills"),
        );
    } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(
            std::path::PathBuf::from(home)
                .join(".hermes")
                .join("skills"),
        );
    }
    candidates
}

pub(crate) fn cmd_config(db: &StateDb, action: ConfigAction) -> Result<()> {
    match action {
        ConfigAction::Get { key } => {
            let key = key
                .ok_or_else(|| anyhow::anyhow!("Bitte Key angeben (oder 'config list' nutzen)."))?;
            match db.get_config(&key)? {
                Some(v) => println!("{} = {}", key.bold(), v),
                None => println!("{}", format!("Key nicht gefunden: {}", key).yellow()),
            }
        }
        ConfigAction::Set { key, value } => {
            db.set_config(&key, &value)?;
            let prof = db.profile_name();
            if prof.eq_ignore_ascii_case("default") {
                println!("{} {} = {}", "✔".green(), key.bold(), value);
            } else {
                println!(
                    "{} {} = {} {}",
                    "✔".green(),
                    key.bold(),
                    value,
                    format!("(Profil: {prof})").dimmed()
                );
            }
        }
        ConfigAction::List => {
            let configs = db.get_all_configs()?;
            if configs.is_empty() {
                println!("{}", "Keine Konfigurationswerte gesetzt.".yellow());
            } else {
                let mut keys: Vec<&String> = configs.keys().collect();
                keys.sort();
                for k in keys {
                    println!("{} = {}", k.bold(), configs[k]);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn cmd_sessions(db: &StateDb, action: SessionsAction) -> Result<()> {
    match action {
        SessionsAction::List { limit } => {
            let sessions = db.list_sessions()?;
            if sessions.is_empty() {
                println!("{}", "Keine Sessions gefunden.".yellow());
                return Ok(());
            }
            for s in sessions.iter().take(limit) {
                let when = chrono::DateTime::from_timestamp(s.last_activity_at as i64, 0)
                    .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_else(|| "?".into());
                let title = s
                    .title
                    .as_deref()
                    .map(|t| format!(" — {}", t))
                    .unwrap_or_default();
                println!(
                    "{} {} [{}] — {} Messages{}",
                    if s.pinned { "📌" } else { "•" },
                    s.id.bold(),
                    when,
                    s.message_count,
                    title.dimmed()
                );
            }
        }
        SessionsAction::Show { id } => {
            let msgs = db.get_messages(&id)?;
            if msgs.is_empty() {
                println!(
                    "{}",
                    format!("Session '{}' hat keine Messages.", id).yellow()
                );
                return Ok(());
            }
            for m in &msgs {
                let content = m.content.clone().unwrap_or_default();
                let preview: String = content.chars().take(200).collect();
                let tool = m
                    .name
                    .as_deref()
                    .map(|t| format!(" [{}]", t))
                    .unwrap_or_default();
                let role_str = match m.role {
                    hermes_types::Role::System => "system",
                    hermes_types::Role::User => "user",
                    hermes_types::Role::Assistant => "assistant",
                    hermes_types::Role::Tool => "tool",
                };
                println!(
                    "{} {}:{} {}",
                    "•".cyan(),
                    role_str,
                    tool.dimmed(),
                    preview.dimmed()
                );
            }
        }
        SessionsAction::Create { id } => {
            db.create_session(&id, "cli", None)?;
            println!("{} Session angelegt: {}", "✔".green(), id.bold());
        }
        SessionsAction::Delete { id } => {
            let existed = db.get_session_summary(&id).ok().flatten().is_some();
            db.delete_session(&id)?;
            if existed {
                let profile_name = db.profile_name();
                let _ = hermes_tools::GuardrailConfig::remove_session_attachment_dir(
                    &profile_name,
                    &id,
                );
                let _ = hermes_tools::GuardrailConfig::remove_session_sandbox_dir(
                    &profile_name,
                    &id,
                );
            }
            println!("{} Session gelöscht: {}", "✔".green(), id.bold());
        }
        SessionsAction::Search { query, limit } => {
            let hits = db.search_messages(&query, limit as i64)?;
            if hits.is_empty() {
                println!("{}", format!("Keine Treffer für '{}'.", query).yellow());
                return Ok(());
            }
            for h in &hits {
                println!(
                    "{} {} ({}) — {}",
                    "•".cyan(),
                    h.session_id.bold(),
                    h.role,
                    h.snippet.dimmed()
                );
            }
        }
        SessionsAction::Export {
            id,
            format,
            output,
            no_redact,
            include_reasoning,
        } => {
            if db.get_session_summary(&id)?.is_none() {
                anyhow::bail!("Session nicht gefunden: {}", id);
            }
            let opts = hermes_gateway::phase45_api::SessionExportOptions {
                format,
                include_tools: true,
                include_reasoning,
                redact: !no_redact,
            };
            let exported = hermes_gateway::phase45_api::build_session_export(db, &id, &opts)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let content = exported["content"].as_str().unwrap_or("");
            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, content)?;
                println!(
                    "{} Session '{}' exportiert ({}) → {}",
                    "✔".green(),
                    id.bold(),
                    exported["format"].as_str().unwrap_or("md"),
                    out_path.display()
                );
            } else {
                println!("{content}");
            }
        }
        SessionsAction::Fork { id, up_to, title } => {
            let new_id = format!("fork_{}", uuid::Uuid::new_v4());
            let (copied, derived_title) =
                db.fork_session_with_options(&id, &new_id, up_to, title.as_deref(), None)?;
            println!(
                "{} Session '{}' geforkt → {} (Titel: {}, {} Messages kopiert)",
                "✔".green(),
                id.bold(),
                new_id.bold(),
                derived_title,
                copied
            );
        }
    }
    Ok(())
}

pub(crate) async fn cmd_cron(db: Arc<StateDb>, action: CronAction) -> Result<()> {
    use hermes_gateway::bots_and_cron::{CronJob, next_run_for_schedule};
    let scheduler = hermes_gateway::CronScheduler::with_persistence(db);
    match action {
        CronAction::List => {
            let jobs = scheduler.list_jobs().await;
            if jobs.is_empty() {
                println!("{}", "Keine Cron-Jobs definiert.".yellow());
                return Ok(());
            }
            for j in &jobs {
                let status = j.last_status.as_deref().unwrap_or("—");
                println!(
                    "{} {} [{}] — {} (Channel: {}, Status: {})",
                    if j.enabled {
                        "✔".green()
                    } else {
                        "✖".red()
                    },
                    j.title.bold(),
                    j.schedule,
                    j.id.dimmed(),
                    j.target_channel,
                    status
                );
            }
        }
        CronAction::Add {
            title,
            schedule,
            prompt,
            channel,
        } => {
            let now = chrono::Utc::now();
            let job = CronJob {
                id: uuid::Uuid::new_v4().to_string(),
                title: title.clone(),
                schedule: schedule.clone(),
                prompt,
                target_channel: channel,
                model: None,
                enabled: true,
                last_run: None,
                last_status: None,
                last_error: None,
                next_run: None,
                next_run_at: next_run_for_schedule(&schedule, now).map(|d| d.to_rfc3339()),
            };
            let _ = scheduler.add_job(job).await;
            println!("{} Cron-Job angelegt: {}", "✔".green(), title.bold());
        }
        CronAction::Remove { id } => match scheduler.delete_job(&id).await {
            Ok(()) => println!("{} Job gelöscht: {}", "✔".green(), id.bold()),
            Err(e) => anyhow::bail!("{}", e),
        },
        CronAction::Toggle { id, enable } => match scheduler.toggle_job(&id, enable).await {
            Ok(()) => println!(
                "{} Job {}:",
                "✔".green(),
                if enable { "aktiviert" } else { "deaktiviert" }
            ),
            Err(e) => anyhow::bail!("{}", e),
        },
        CronAction::History { limit } => {
            let history = scheduler.list_history().await;
            if history.is_empty() {
                println!("{}", "Keine Ausführungs-History vorhanden.".yellow());
                return Ok(());
            }
            for h in history.iter().take(limit) {
                println!("{} {} — {}", "•".cyan(), h.job_id.dimmed(), h.status);
            }
        }
    }
    Ok(())
}

pub(crate) async fn cmd_mcp(db: Arc<StateDb>, action: McpAction) -> Result<()> {
    use hermes_gateway::McpManager;
    match action {
        McpAction::List => {
            let servers = McpManager::list_all();
            if servers.is_empty() {
                println!("{}", "Keine MCP-Server konfiguriert.".yellow());
                return Ok(());
            }
            for s in &servers {
                println!(
                    "{} {} [{}] — {} Tools (Status: {})",
                    if s.enabled {
                        "✔".green()
                    } else {
                        "✖".red()
                    },
                    s.name.bold(),
                    s.id.dimmed(),
                    s.tool_count,
                    s.status
                );
            }
        }
        McpAction::Probe { id } => {
            let result = McpManager::probe_server(&id);
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        McpAction::Toggle { id, disable } => match McpManager::toggle_server(&id, !disable) {
            Ok(()) => println!(
                "{} Server {}:",
                "✔".green(),
                if disable { "deaktiviert" } else { "aktiviert" }
            ),
            Err(e) => anyhow::bail!("{}", e),
        },
        McpAction::Remove { id } => match McpManager::remove_server(&id) {
            Ok(()) => println!("{} Server entfernt: {}", "✔".green(), id.bold()),
            Err(e) => anyhow::bail!("{}", e),
        },
        McpAction::Add { id, command, args, url } => {
            let entry = hermes_gateway::mcp::McpServerEntry {
                command,
                args,
                env: std::collections::HashMap::new(),
                url,
                tools: None,
                headers: std::collections::HashMap::new(),
                auth: None,
                enabled: true,
            };
            McpManager::add_or_update_server(id.clone(), entry).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{} MCP-Server gespeichert: {}", "✔".green(), id.bold());
        }
        McpAction::Catalog { query } => {
            let entries = hermes_gateway::mcp_catalog::list_catalog().map_err(|e| anyhow::anyhow!("{e}"))?;
            let q = query.unwrap_or_default().to_ascii_lowercase();
            for e in entries {
                if !q.is_empty()
                    && !e.name.to_ascii_lowercase().contains(&q)
                    && !e.description.to_ascii_lowercase().contains(&q)
                {
                    continue;
                }
                println!(
                    "{} {} [{}] — {}",
                    if e.installed { "✔".green() } else { "·".dimmed() },
                    e.name.bold(),
                    e.transport.cyan(),
                    e.description
                );
            }
        }
        McpAction::Install { name, disabled } => {
            hermes_gateway::mcp_catalog::install_entry(
                &name,
                std::collections::HashMap::new(),
                !disabled,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{} Katalog-Server installiert: {}", "✔".green(), name.bold());
        }
        McpAction::ToolsFilter { id, include, exclude } => {
            let filter = if include.is_empty() && exclude.is_empty() {
                None
            } else {
                Some(hermes_gateway::mcp::ToolsFilter {
                    include: (!include.is_empty()).then_some(include),
                    exclude: (!exclude.is_empty()).then_some(exclude),
                })
            };
            McpManager::update_tools_filter(&id, filter).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("{} Tool-Filter aktualisiert für: {}", "✔".green(), id.bold());
        }
        McpAction::Serve {
            toolset,
            all_tools,
            read_only,
            allow_write,
            client,
            expose_private_resources,
        } => {
            // RH-005: Stdio MCP defaults to read-only; explicit `--read-only` always wins fail-closed.
            let effective_read_only = read_only || !allow_write;
            let agent = Arc::new(hermes_agent::AgentLoop::new(db));
            hermes_gateway::mcp_server::run_stdio_mcp_server(
                agent,
                hermes_gateway::mcp_server::McpServerOptions {
                    toolset,
                    all_tools,
                    read_only: effective_read_only,
                    client_id: client,
                    expose_private_resources,
                    ..Default::default()
                },
            )
            .await?;
        }
    }
    Ok(())
}

pub(crate) async fn cmd_skills(db: &StateDb, action: SkillsAction) -> Result<()> {
    match action {
        SkillsAction::List => {
            let configs = db.get_all_configs().unwrap_or_default();
            let mut seen = std::collections::HashSet::new();
            let mut found_any = false;
            for dir in skills_candidates() {
                if !dir.is_dir() {
                    continue;
                }
                for (name, _path, desc) in hermes_gateway::walkdir_skills(&dir) {
                    if !seen.insert(name.clone()) {
                        continue;
                    }
                    found_any = true;
                    let enabled_key = format!("skill.{}.enabled", name);
                    let enabled = configs
                        .get(&enabled_key)
                        .map(|v| v != "false")
                        .unwrap_or(true);
                    println!(
                        "{} {} — {}",
                        if enabled { "✔".green() } else { "✖".red() },
                        name.bold(),
                        desc.dimmed()
                    );
                }
            }
            if !found_any {
                println!("{}", "Keine Skills gefunden (gesucht: skills/, HERMES_SKILLS_DIR, %LOCALAPPDATA%\\rusty-hermes\\skills, ~/.hermes/skills)".yellow());
            }
        }
        SkillsAction::Enable { name } => {
            db.set_config(&format!("skill.{}.enabled", name), "true")?;
            println!("{} Skill aktiviert: {}", "✔".green(), name.bold());
        }
        SkillsAction::Disable { name } => {
            db.set_config(&format!("skill.{}.enabled", name), "false")?;
            println!("{} Skill deaktiviert: {}", "✔".green(), name.bold());
        }
        SkillsAction::Scan { target, source } => {
            let candidate = std::path::PathBuf::from(&target);
            let resolved_path = if candidate.exists() {
                candidate
            } else {
                skills_candidates()
                    .into_iter()
                    .find_map(|dir| {
                        let p = dir.join(&target);
                        p.exists().then_some(p)
                    })
                    .ok_or_else(|| anyhow::anyhow!("Skill oder Pfad '{}' nicht gefunden", target))?
            };
            let res = hermes_skills::guard::scan_skill_dir(&resolved_path, &source);
            println!("{}", hermes_skills::guard::format_scan_report(&res));
            let (allowed, policy, reason) =
                hermes_skills::guard::should_allow_install(&res, false);
            println!("Policy: {} ({})", policy.as_str(), reason);
            if !allowed {
                anyhow::bail!("skills_guard hat '{}' mit '{}' blockiert.", res.skill_name, res.verdict.as_str());
            }
        }
        SkillsAction::Search { query, limit } => {
            let skills_dir = hermes_state::StateDb::state_root_dir().join("skills");
            let hub = hermes_gateway::skills_hub::SkillsHubState::new(skills_dir);
            let resp = {
                let guard = hub.sources.lock().await;
                guard.search_all(&query, limit).await?
            };
            if resp.results.is_empty() {
                println!("{}", "Keine Treffer gefunden.".yellow());
            } else {
                for r in &resp.results {
                    println!(
                        "• {} [{}] — {}",
                        r.identifier.as_deref().unwrap_or(&r.name).bold(),
                        r.source.cyan(),
                        r.description
                    );
                }
            }
        }
        SkillsAction::Install { identifier, force } => {
            let skills_dir = hermes_state::StateDb::state_root_dir().join("skills");
            let hub = hermes_gateway::skills_hub::SkillsHubState::new(skills_dir);
            let resolved = {
                let guard = hub.sources.lock().await;
                guard.resolve(&identifier).await?
            };
            let Some((meta, bundle)) = resolved else {
                anyhow::bail!("Skill '{}' wurde in keiner Quelle gefunden", identifier);
            };
            let source = meta.repo.as_deref().unwrap_or(meta.source.as_str());
            let scan = hermes_skills::guard::scan_skill_bundle(&bundle, Some(source));
            println!("{}", hermes_skills::guard::format_scan_report(&scan));
            let (allowed, _, reason) = hermes_skills::guard::should_allow_install(&scan, force);
            if !allowed {
                anyhow::bail!("{}", reason);
            }
            let path = hub
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .install_bundle(&meta, &bundle)?;
            println!("{} Installiert nach: {}", "✔".green(), path.display());
        }
        SkillsAction::Uninstall { name } => {
            let skills_dir = hermes_state::StateDb::state_root_dir().join("skills");
            let store = hermes_skills::SkillsStore::new(skills_dir);
            store.uninstall_skill(&name)?;
            println!("{} Skill deinstalliert: {}", "✔".green(), name.bold());
        }
        SkillsAction::Show { name } => {
            let mut found = None;
            for dir in skills_candidates() {
                if !dir.is_dir() {
                    continue;
                }
                for (sname, spath, _) in hermes_gateway::walkdir_skills(&dir) {
                    if sname.eq_ignore_ascii_case(&name) {
                        found = Some(std::path::PathBuf::from(spath).join("SKILL.md"));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            let md_path = found.ok_or_else(|| anyhow::anyhow!("Skill '{}' nicht gefunden", name))?;
            println!("{}", std::fs::read_to_string(md_path)?);
        }
    }
    Ok(())
}

/// F-06: Service-aware Gateway-Probe — HTTP GET /api/status statt rohem TCP-Connect
/// (verifiziert, dass tatsächlich ein Hermes-Gateway/Host auf 127.0.0.1:8808 antwortet).
async fn probe_gateway(db: &StateDb) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .build()
    else {
        return false;
    };
    let mut req = client.get("http://127.0.0.1:8808/api/status");
    if let Some(tok) = system_cli::resolve_gateway_token(db) {
        req = req.bearer_auth(tok);
    }
    matches!(req.send().await, Ok(resp) if resp.status().is_success())
}

pub(crate) async fn cmd_status(db: &StateDb) -> Result<()> {
    println!(
        "{} v{}",
        "☤ Rusty Hermes".bold().cyan(),
        env!("CARGO_PKG_VERSION")
    );
    let profile = std::env::var("RUSTY_HERMES_PROFILE").unwrap_or_default();
    let (profile_name, db_path) =
        if !profile.trim().is_empty() && !profile.eq_ignore_ascii_case("default") {
            (profile.clone(), StateDb::profile_db_path(&profile))
        } else {
            ("default".to_string(), StateDb::default_db_path())
        };
    println!("Profil:   {}", profile_name.bold());
    println!("DB-Pfad:  {}", db_path.display());
    println!("Sessions: {}", db.session_count()?);
    // F-06 + Stufe 2: Service-aware Probe über spawn-ledger.json + Port 8808.
    if let Some(rec) = GatewayServer::discover_active_gateway(Some(8808)).await {
        println!("Gateway/Host:  {} erreichbar ({}, {}, PID {})", "✔".green(), rec.dial_url(), rec.purpose, rec.pid);
    } else if probe_gateway(db).await {
        println!("Gateway/Host:  {} erreichbar (127.0.0.1:8808)", "✔".green());
    } else {
        println!("Gateway/Host:  {} nicht aktiv (127.0.0.1:8808)", "✖".red());
    }
    Ok(())
}

pub(crate) async fn cmd_doctor(db: &StateDb) -> Result<()> {
    println!("{}", "☤ Rusty Hermes Doctor".bold().cyan());
    // 1. DB-Integrität
    match db.check_integrity() {
        Ok(report) => {
            println!("{} DB-Integritätscheck:", "✔".green());
            for line in report.lines() {
                println!("   {}", line);
            }
        }
        Err(e) => println!("{} DB-Integritätscheck fehlgeschlagen: {}", "✖".red(), e),
    }
    // 2. Zähler
    let sessions = db.session_count().unwrap_or(0);
    println!("Sessions: {}", sessions);
    // 3. Gateway-Port (F-06 + Stufe 2: spawn-ledger.json + Port 8808)
    if let Some(rec) = GatewayServer::discover_active_gateway(Some(8808)).await {
        println!("{} Gateway antwortet auf {} ({}, PID {})", "✔".green(), rec.dial_url(), rec.purpose, rec.pid);
    } else if probe_gateway(db).await {
        println!("{} Gateway-Port 8808 antwortet", "✔".green());
    } else {
        println!("ℹ Gateway-Port 8808 nicht belegt (kein aktiver Server)");
    }
    // 4. Provider-Endpunkt (Config oder LM-Studio-Default)
    let endpoint = db
        .get_config("custom.endpoint.url")
        .ok()
        .flatten()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string());
    let host_port = endpoint
        .replace("https://", "")
        .replace("http://", "")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    match std::net::TcpStream::connect_timeout(
        &host_port
            .parse()
            .map_err(|e| anyhow::anyhow!("Ungültiger Endpunkt: {}", e))?,
        std::time::Duration::from_millis(1000),
    ) {
        Ok(_) => println!("{} Provider-Endpunkt erreichbar: {}", "✔".green(), endpoint),
        Err(_) => println!(
            "✖ Provider-Endpunkt nicht erreichbar: {} (LM Studio / Ollama gestartet?)",
            endpoint.red()
        ),
    }
    // 5. Sandbox-Isolation & ehrlicher Windows-Standardmodus-Hinweis
    let sandbox_backend = db
        .get_config("permissions.sandbox_backend")
        .ok()
        .flatten()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "os".to_string());
    let sandbox_summary = hermes_tools::sandbox::sandbox_isolation_summary(&sandbox_backend);
    let fs_iso = sandbox_summary
        .get("filesystem_namespace_isolated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let net_iso = sandbox_summary
        .get("network_namespace_isolated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    println!(
        "{} Sandbox-Backend: {} (OS: {}, FS-Namespace-Isolation: {}, Netzwerk-Namespace-Isolation: {})",
        if fs_iso { "✔".green() } else { "⚠".yellow() },
        sandbox_summary["backend"]
            .as_str()
            .unwrap_or(&sandbox_backend),
        sandbox_summary["os"].as_str().unwrap_or(std::env::consts::OS),
        if fs_iso { "Ja" } else { "Nein" },
        if net_iso { "Ja" } else { "Nein" }
    );
    if let Some(warn) = sandbox_summary
        .get("windows_standard_mode_warning")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        println!(
            "{} {}: {}",
            "⚠".yellow().bold(),
            "Windows-Sandbox-Warnung".yellow().bold(),
            warn
        );
    }
    Ok(())
}

pub(crate) fn cmd_memory(action: MemoryAction) -> Result<()> {
    match action {
        MemoryAction::Show { file } => match resolve_memory_file(&file) {
            Some(path) => {
                let content = std::fs::read_to_string(&path)?;
                println!(
                    "{} {}",
                    path.display().to_string().bold(),
                    "─".repeat(20).dimmed()
                );
                println!("{}", content);
            }
            None => println!("{}", format!("Keine {}-Datei gefunden.", file).yellow()),
        },
        MemoryAction::Save {
            text,
            replace,
            file,
        } => {
            let fname = if file.eq_ignore_ascii_case("soul") {
                "SOUL.md"
            } else {
                "MEMORY.md"
            };
            // Aktives Profil: SOUL.md/MEMORY.md gehört zum Profil-Verzeichnis (profiles/<active>/).
            let path = match hermes_state::StateDb::active_profile_file(fname) {
                Some(profile_path) => {
                    if let Some(parent) = profile_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    profile_path
                }
                None => resolve_memory_file(&file)
                    .or_else(|| Some(std::path::PathBuf::from(fname)))
                    .ok_or_else(|| anyhow::anyhow!("Kein Zielpfad für '{}' ermittelt.", file))?,
            };
            if replace || !path.exists() {
                std::fs::write(&path, &text)?;
            } else {
                use std::io::Write as _;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)?;
                writeln!(f, "\n{}", text)?;
            }
            println!(
                "{} {} gespeichert: {}",
                "✔".green(),
                file.bold(),
                path.display()
            );
        }
        MemoryAction::Clear { file } => match resolve_memory_file(&file) {
            Some(path) => {
                std::fs::remove_file(&path)?;
                println!("{} {} gelöscht.", "✔".green(), path.display());
            }
            None => println!(
                "{}",
                format!("Keine {}-Datei zum Löschen gefunden.", file).yellow()
            ),
        },
        MemoryAction::Curate { apply, json: as_json, file } => {
            let norm_file = file.trim().to_ascii_lowercase();
            let (resolve_key, fname) = match norm_file.as_str() {
                "memory" | "memory.md" => ("memory", "MEMORY.md"),
                "user" | "user.md" => ("user", "USER.md"),
                _ => {
                    anyhow::bail!(
                        "Ungültige Zieldatei '{}' für `memory curate` (erlaubt: memory | user).",
                        file
                    );
                }
            };
            let Some(path) = resolve_memory_file(resolve_key).filter(|p| p.is_file()) else {
                if as_json {
                    println!(
                        "{}",
                        serde_json::json!({ "ok": false, "error": format!("Keine {fname}-Datei gefunden.") })
                    );
                } else {
                    println!("{}", format!("Keine {fname}-Datei gefunden.").yellow());
                }
                return Ok(());
            };
            let content = std::fs::read_to_string(&path)?;
            let today = chrono::Utc::now().date_naive();
            let report = hermes_tools::memory::analyze_memory_hygiene(
                &content,
                hermes_tools::memory::DEFAULT_MEMORY_CHAR_LIMIT,
                today,
            );
            let archive_path = path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(hermes_tools::memory::MEMORY_ARCHIVE_FILENAME);
            if apply {
                let indices: Vec<usize> = report.candidates.iter().map(|c| c.line_index).collect();
                let res = hermes_tools::memory::apply_memory_hygiene(
                    &path,
                    &archive_path,
                    &indices,
                    Some(&report.content_sha256),
                    today,
                )?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "{} {} Einträge aus {} nach {} archiviert (-{} Zeichen / ~{} Tokens, {} verbleibend).",
                        "✔".green(),
                        res.archived_count,
                        path.display(),
                        archive_path.display(),
                        res.saved_chars,
                        res.saved_tokens,
                        res.remaining_entries
                    );
                }
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{} {} ({} Einträge · {} / {} Zeichen · ~{} Tokens)",
                    "🧹 Memory-Hygiene (Dry-Run):".bold(),
                    path.display(),
                    report.total_entries,
                    report.chars,
                    report.char_limit,
                    report.estimated_tokens
                );
                if report.candidates.is_empty() {
                    println!("{}", "✔ Keine abgelaufenen, doppelten oder temporären Archiv-Kandidaten gefunden.".green());
                } else {
                    println!(
                        "Gefundene Archiv-Kandidaten: {} (Einsparpotenzial: -{} Zeichen / ~{} Tokens):",
                        report.candidates.len(),
                        report.potential_saved_chars,
                        report.potential_saved_tokens
                    );
                    for c in &report.candidates {
                        println!(
                            "  [Z.{} · {}] {} — {}",
                            c.line_index + 1,
                            c.category.yellow(),
                            c.entry,
                            c.reason.dimmed()
                        );
                    }
                    println!(
                        "\nAusführen & verlustfrei nach {} archivieren mit:\n  rusty_hermes memory curate --apply",
                        archive_path.display()
                    );
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn cmd_tools(db: &StateDb, action: ToolsAction) -> Result<()> {
    match action {
        ToolsAction::List => {
            let names = [
                "filesystem",
                "terminal",
                "git",
                "web",
                "memory",
                "developer",
                "timeline",
            ];
            println!("{}", "Toolsets:".bold());
            for n in names {
                let key = format!("toolset.{}", n);
                let enabled = db
                    .get_config(&key)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "true".into())
                    == "true";
                println!("  {} {}", if enabled { "✔".green() } else { "✖".red() }, n);
            }

            // WP-1.1: Alle statischen Upstream-Toolsets (additions-first; Legacy-Toggles bleiben unverändert).
            let all_sets = hermes_tools::toolsets::get_all_toolsets();
            let configs = db.get_all_configs().unwrap_or_default();
            let active_toolset = hermes_tools::toolsets::configured_toolset(&configs);
            println!();
            println!(
                "{}",
                format!("Upstream-Toolsets ({}):", all_sets.len()).bold()
            );
            for info in &all_sets {
                // Aktives/ausgewähltes Set markieren, falls eines konfiguriert ist.
                let mark = match &active_toolset {
                    Some(a) if a == &info.name => "▶".green().to_string(),
                    _ => " ".to_string(),
                };
                let unit = if info.tool_count == 1 {
                    "Tool"
                } else {
                    "Tools"
                };
                println!(
                    "  {} {} — {} ({} {})",
                    mark,
                    info.name.bold(),
                    info.description,
                    info.tool_count,
                    unit
                );
            }
            if let Some(name) = active_toolset
                .as_ref()
                .filter(|name| !all_sets.iter().any(|i| i.name == **name))
            {
                println!(
                    "{}",
                    format!("⚠ Konfigurierter Toolset '{name}' ist unbekannt.").yellow()
                );
            }

            let tools = AgentLoop::get_tools_schema();
            println!(
                "{}",
                format!("\nVerfügbare Tools ({}):", tools.len()).bold()
            );
            for t in &tools {
                let name = t
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .or_else(|| t.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("?");
                println!("  • {}", name);
            }
        }
        ToolsAction::Toggle { name, enabled } => {
            let key = format!("toolset.{}", name);
            db.set_config(&key, if enabled { "true" } else { "false" })?;
            println!(
                "{} Toolset {}:",
                "✔".green(),
                if enabled { "aktiviert" } else { "deaktiviert" }
            );
        }
        // WP-1.1: Auflöste Tool-Liste eines Upstream-Toolsets anzeigen (rekursive Includes).
        ToolsAction::Show { name } => {
            let tools = hermes_tools::toolsets::resolve_toolset(&name)?;
            println!(
                "{}",
                format!("Toolset '{}' — aufgelöste Tools ({}):", name, tools.len()).bold()
            );
            for t in &tools {
                println!("  • {}", t);
            }
        }
    }
    Ok(())
}

// ── WP-0.2: Credential-Pool CLI (hermes-auth) ────────────────────────────────

/// Maskiert einen API-Key für die Anzeige (erste + letzte 4 Zeichen).
fn mask_api_key(key: &str) -> String {
    let cs: Vec<char> = key.chars().collect();
    if cs.len() <= 8 {
        return "***".to_string();
    }
    let head: String = cs.iter().take(4).collect();
    let tail: String = cs
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

fn cmd_auth(action: AuthAction) -> Result<()> {
    use hermes_auth::{AuthStore, PooledCredential};
    match action {
        AuthAction::Add {
            provider,
            api_key,
            label,
            priority,
        } => {
            // WP-0.2: API-Key ist Pflicht — OAuth-Flows folgen in WP-3.3.
            let key = api_key.ok_or_else(|| {
                anyhow::anyhow!("--api-key fehlt (OAuth-Flows folgen in WP-3.3).")
            })?;
            let mut pool = hermes_auth::load_pool(&provider)?;

            let mut entry = PooledCredential::new(&provider);
            entry.label = label.unwrap_or_else(|| mask_api_key(&key));
            entry.access_token = key.clone();
            entry.source = "manual".to_string();

            // add_entry hängt an (priority = len); ein explizites --priority wird danach angewendet.
            let assigned_priority = pool.entries().len() as i32;
            let added_id = pool.add_entry(entry)?.id.clone();
            if priority != assigned_priority {
                let _ = pool.move_entry(&added_id, priority); // clamps to valid range
            }

            let (_i, added) = pool
                .resolve_target(&added_id)
                .map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "{} Hinzugefügt: {} ({}) — Provider '{}', Priorität {}",
                "✔".green(),
                added.label.bold(),
                added.id.dimmed(),
                provider,
                added.priority
            );
        }
        AuthAction::List { provider } => {
            // Ganzer (global-merged) Pool; optional auf einen Provider filtern.
            let value = hermes_auth::read_credential_pool(None)?;
            let obj = match &value {
                serde_json::Value::Object(m) => m.clone(),
                _ => serde_json::Map::new(),
            };

            // Persistierter Current-Marker (providers[name].pool_current_id), falls vorhanden.
            let store_path = hermes_auth::auth_store_path();
            let store = AuthStore::load(&store_path).unwrap_or_else(|_| AuthStore::empty());

            let mut names: Vec<String> = match &provider {
                Some(p) => vec![p.clone()],
                None => obj.keys().cloned().collect(),
            };
            names.sort();
            let has_rows = |n: &str| {
                obj.get(n)
                    .and_then(serde_json::Value::as_array)
                    .map(|a| !a.is_empty())
                    .unwrap_or(false)
            };

            if names.iter().all(|n| !has_rows(n)) {
                println!(
                    "{}",
                    "Keine Credential-Pool-Zeilen vorhanden — 'auth add <provider> --api-key <key>' anlegen.".yellow()
                );
                return Ok(());
            }

            for name in names {
                let rows = obj
                    .get(&name)
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if rows.is_empty() {
                    continue;
                }
                println!("{}", format!("Provider '{}':", name).bold());
                let current = store
                    .providers
                    .get(&name)
                    .and_then(|v| v.get("pool_current_id"))
                    .and_then(serde_json::Value::as_str);
                for (i, row) in rows.iter().enumerate() {
                    let Ok(entry) = serde_json::from_value::<PooledCredential>(row.clone()) else {
                        continue;
                    };
                    let arrow = if current == Some(entry.id.as_str()) {
                        "→"
                    } else {
                        " "
                    };
                    let status_suffix = match entry.last_status.as_deref() {
                        Some("exhausted") => "  [exhausted]".to_string(),
                        Some("dead") => "  [dead]".to_string(),
                        _ => String::new(),
                    };
                    println!(
                        "{} {}. {} [{}] — auth_type={} prio={} source={}{status_suffix}",
                        arrow,
                        i + 1,
                        entry.label.bold(),
                        entry.id.dimmed(),
                        entry.auth_type,
                        entry.priority,
                        entry.source
                    );
                }
            }
        }
        AuthAction::Remove { provider, target } => {
            let mut pool = hermes_auth::load_pool(&provider)?;
            if pool.entries().is_empty() {
                println!(
                    "{}",
                    format!("Provider '{}' hat keine Pool-Zeilen.", provider).yellow()
                );
                return Ok(());
            }
            let (idx0, entry) = pool
                .resolve_target(&target)
                .map_err(|e| anyhow::anyhow!(e))?;
            let removed_id = entry.id.clone();
            let removed_label = entry.label.clone();
            let removed_source = entry.source.clone();

            if pool.remove_index(idx0 + 1).is_none() {
                anyhow::bail!("Fehler: Zeile '{}' konnte nicht entfernt werden.", target);
            }
            // Source unterdrücken, damit sie beim nächsten Load nicht neu seeded wird.
            hermes_auth::suppress_credential_source(&provider, &removed_source)?;
            println!(
                "{} Zeile entfernt: {} ({}) — Source '{}' unterdrückt.",
                "✔".green(),
                removed_label.bold(),
                removed_id.dimmed(),
                removed_source
            );
        }
        AuthAction::Reset { provider, target } => {
            let mut pool = hermes_auth::load_pool(&provider)?;
            match target {
                Some(t) => {
                    let (_i, e) = pool.resolve_target(&t).map_err(|e| anyhow::anyhow!(e))?;
                    let id = e.id.clone();
                    if pool.reset_status(&id).is_some() {
                        println!("{} Status zurückgesetzt: {}", "✔".green(), t.bold());
                    } else {
                        anyhow::bail!("Fehler: Zeile '{}' nicht gefunden.", t);
                    }
                }
                None => {
                    let n = pool.reset_statuses();
                    println!(
                        "{} {} Zeilen zurückgesetzt (Status/Cooldowns).",
                        "✔".green(),
                        n
                    );
                }
            }
        }
        AuthAction::Priority {
            provider,
            target,
            priority,
        } => {
            let mut pool = hermes_auth::load_pool(&provider)?;
            let (_i, e) = pool
                .resolve_target(&target)
                .map_err(|e| anyhow::anyhow!(e))?;
            let id = e.id.clone();
            match pool.move_entry(&id, priority) {
                Some(e2) => println!(
                    "{} Priorität von '{}' → {}.",
                    "✔".green(),
                    target.bold(),
                    e2.priority
                ),
                None => anyhow::bail!("Fehler: Zeile '{}' nicht gefunden.", target),
            }
        }
        AuthAction::Refresh { provider, target } => {
            let mut pool = hermes_auth::load_pool(&provider)?;
            match target {
                Some(t) => {
                    let (_i, e) = pool.resolve_target(&t).map_err(|e| anyhow::anyhow!(e))?;
                    let id = e.id.clone();
                    if pool.reset_status(&id).is_some() {
                        println!("{} Cooldown aufgelöst: {}", "✔".green(), t.bold());
                    } else {
                        anyhow::bail!("Fehler: Zeile '{}' nicht gefunden.", t);
                    }
                }
                None => {
                    let n = pool.reset_statuses();
                    println!("{} Cooldowns aufgelöst ({} Zeilen).", "✔".green(), n);
                }
            }
            // Store-level state is cleared now; real token rotation needs the OAuth flows.
            println!(
                "{}",
                "ℹ Store-Zustand ist cleared — Provider-OAuth-Token-Rotation folgt in WP-3.3."
                    .yellow()
            );
        }
        AuthAction::Status { provider } => {
            let store_path = hermes_auth::auth_store_path();
            let store = AuthStore::load(&store_path).unwrap_or_else(|_| AuthStore::empty());

            println!("{}", "Credential-Pool-Status:".bold());
            println!("  Store-Pfad:       {}", store_path.display());
            let active = store.active_provider.as_deref().unwrap_or("—");
            println!("  Aktiver Provider: {}", active.bold());

            // Zeilen pro Provider (global-merged View, inkl. Profile-Fallback).
            let value = hermes_auth::read_credential_pool(None)?;
            if let Some(obj) = value.as_object() {
                let mut names: Vec<&String> = obj.keys().collect();
                names.sort();
                println!("{}", "  Zeilen pro Provider:".bold());
                if names.is_empty() {
                    println!("{}", "    (keine Provider im Pool)".yellow());
                }
                for name in names {
                    let count = obj
                        .get(name)
                        .and_then(serde_json::Value::as_array)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let marker = if name.as_str() == provider {
                        "  ←"
                    } else {
                        ""
                    };
                    println!("    • {}: {}{}", name, count, marker);
                }
            }

            // Detailzeilen des angefragten Providers.
            let pool = hermes_auth::load_pool(&provider)?;
            if !pool.entries().is_empty() {
                println!("{}", format!("  Zeilen für '{}':", provider).bold());
                for (i, e) in pool.entries().iter().enumerate() {
                    let status = e.last_status.as_deref().unwrap_or("ok");
                    println!(
                        "    {}. {} [{}] — prio={}, source={}, status={}",
                        i + 1,
                        e.label.bold(),
                        e.id.dimmed(),
                        e.priority,
                        e.source,
                        status
                    );
                }
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .thread_name("hermes-cli-rt")
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<()> {
    hermes_state::runtime_log::init_tracing_subscriber();
    // Clap's ~52-subcommand tree exceeds Windows GNU's 2 MiB debug stack; parse on a 16 MiB stack.
    let cli = std::thread::Builder::new()
        .name("hermes-cli-parse".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(Cli::parse)
        .map_err(|e| anyhow::anyhow!("CLI-Parse-Thread konnte nicht gestartet werden: {e}"))?
        .join()
        .map_err(|_| anyhow::anyhow!("CLI-Parse-Thread abgestürzt"))?;

    let db = match StateDb::open_default() {
        Ok(db) => Arc::new(db),
        Err(_) => Arc::new(StateDb::open("hermes.db")?),
    };
    let agent = Arc::new(AgentLoop::new(db.clone()));
    hermes_agent::start_delegation_supervisor(hermes_state::SwappedDb::new(db.clone()));
    hermes_gateway::audio_api::install_builtin_audio_providers();
    hermes_tools::computer_use::install_native_os_computer_use_if_unset();

    match cli.command {
        Some(Commands::Chat { session, tui }) => {
            if tui {
                // WP-5.1: Volle Terminal-UI über das Gateway (Session wird dort angelegt).
                run_tui(None, None).await?;
            } else {
                run_interactive_chat(agent, db, &session).await?;
            }
        }
        Some(Commands::Tui { url, profile }) => {
            run_tui(url, profile).await?;
        }
        Some(Commands::Desktop) | Some(Commands::Gui) => {
            launch_desktop_process()?;
        }
        Some(Commands::Run { prompt, session }) => {
            println!("{}", "☤ Rusty Hermes (Rust Core)".bold().cyan());
            db.create_session(&session, "cli_run", None).ok();

            println!("{} {}", "User:".bold().green(), prompt);
            let response = agent.run_turn(&session, &prompt).await?;
            println!("{} {}", "Rusty Hermes:".bold().magenta(), response);
        }
        Some(Commands::Discover { host }) => {
            println!("{}", "Scanne nach lokalen Inferenz-Servern...".cyan());
            let target_host = host.as_deref().unwrap_or("127.0.0.1");
            let endpoints = InferenceProvider::discover_local(Some(target_host)).await;

            if endpoints.is_empty() {
                println!("{}", "Keine aktiven Inferenz-Server gefunden.".yellow());
            } else {
                for ep in endpoints {
                    println!(
                        "{} Gefunden: {} auf Port {} (Provider: {})",
                        "✔".green().bold(),
                        ep.host,
                        ep.port,
                        ep.provider_type.bold()
                    );
                    for m in ep.models {
                        println!("    └─ Modell: {}", m.cyan());
                    }
                }
            }
        }
        Some(Commands::Gateway { port, host, isolated }) => {
            // WP-0.1: explizites --port > Config gateway.port > Default 8808
            let port = port.unwrap_or_else(|| {
                db.get_config("gateway.port")
                    .ok()
                    .flatten()
                    .and_then(|s| s.trim().parse::<u16>().ok())
                    .filter(|p| *p > 0)
                    .unwrap_or(8808)
            });
            if !isolated
                && let Some(existing) = GatewayServer::discover_active_gateway(Some(port)).await
            {
                println!(
                    "{} Host-Gateway läuft bereits auf {} ({}, PID {}) — starte kein zweites Gateway (nutze `--isolated` für Tests).",
                    "ℹ".cyan(),
                    existing.dial_url().bold().green(),
                    existing.purpose,
                    existing.pid
                );
                return Ok(());
            }
            let remote_manager = std::sync::Arc::new(hermes_gateway::RemoteSessionManager::new());
            // F-06: Vorab-Bind mit Retry-Fenster (Parität Desktop): Port belegt → dynamischer Port statt harter Fehler.
            let mut listener = None;
            for _ in 0..20 {
                match tokio::net::TcpListener::bind(&format!("{}:{}", host, port)).await {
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
                        "{} Port {} belegt — weiche auf dynamischen Port aus...",
                        "ℹ".yellow(),
                        port
                    );
                    let l = tokio::net::TcpListener::bind((host.as_str(), 0)).await?;
                    let p = l.local_addr()?.port();
                    (l, p)
                }
            };
            // K-01/F-01: Standard-Bind ist 127.0.0.1; LAN-Zugriff nur explizit via --host 0.0.0.0.
            // Bindet an alle Schnittstellen ohne gesetztes HERMES_GATEWAY_TOKEN, wird ein zufälliges
            // Session-Token generiert (Loopback bleibt offen) — kein unauthentifizierter LAN-RCE mehr.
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
                // Persistiert in StateDb (`AppState::new` liest `gateway.token` aus StateDb — kein UB `env::set_var` im Tokio-Runtime).
                db.set_config("gateway.token", &generated)?;
                println!(
                    "{} Gateway bindet an ALLE Schnittstellen — LAN-Zugriff nur mit API-Token: {}",
                    "🔑".yellow(),
                    generated.bold()
                );
            } else if non_loopback {
                println!(
                    "{} Gateway bindet an ALLE Schnittstellen (API-Token aktiv).",
                    "ℹ".yellow()
                );
            } else {
                let allow_unauth_loopback = db
                    .get_config("gateway.allow_unauthenticated_loopback")
                    .ok()
                    .flatten()
                    .is_some_and(|v| {
                        matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1")
                    });
                if !allow_unauth_loopback
                    && hermes_gateway::ensure_loopback_gateway_token(&db)?.is_some()
                {
                    println!(
                        "{} Loopback-Token-Authentifizierung aktiv (Token via HERMES_GATEWAY_TOKEN, StateDb `gateway.token` oder `<state_root>/loopback.token`).",
                        "🔒".cyan()
                    );
                }
            }
            // M-10: Tatsächlicher Port wird in den AppState übernommen (LAN-URLs/Remote-Tokens)
            let _ledger_guard = hermes_state::ledger::LedgerGuard::register(actual_port, &host, "gateway", isolated);
            let state = AppState::new(agent, db, remote_manager, actual_port);
            let app = GatewayServer::create_router(state);
            println!(
                "{} Gateway aktiv auf http://{}:{}",
                "☤".bold().cyan(),
                host.bold().green(),
                actual_port.to_string().bold().green()
            );

            GatewayServer::serve_with_listener(listener, app).await?;
        }
        // ── Phase 5: CLI-Subcommands ───────────────────────────────
        Some(Commands::Config { profile, action }) => {
            if let Some(p) = profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if p.eq_ignore_ascii_case("default") {
                    let def_db = StateDb::open(StateDb::default_db_path())?;
                    cmd_config(&def_db, action)?;
                } else {
                    let p_path = StateDb::profile_db_path(p);
                    if !p_path.exists() {
                        anyhow::bail!(
                            "Profil '{}' nicht gefunden ({}). Verfügbare Profile anzeigen mit: rusty_hermes profile list",
                            p,
                            p_path.display()
                        );
                    }
                    let prof_db = StateDb::open_for_profile(p, &p_path)?;
                    cmd_config(&prof_db, action)?;
                }
            } else {
                cmd_config(&db, action)?;
            }
        }
        Some(Commands::Sessions { action }) => cmd_sessions(&db, action)?,
        Some(Commands::Cron { action }) => cmd_cron(db.clone(), action).await?,
        Some(Commands::Mcp { action }) => cmd_mcp(db.clone(), action).await?,
        Some(Commands::Skills { action }) => cmd_skills(&db, action).await?,
        Some(Commands::Status) => cmd_status(&db).await?,
        Some(Commands::Doctor) => cmd_doctor(&db).await?,
        Some(Commands::Memory { action }) => cmd_memory(action)?,
        Some(Commands::Tools { action }) => cmd_tools(&db, action)?,
        // ── WP-0.2: Credential-Pool (hermes-auth) ───────────────────────
        Some(Commands::Auth { action }) => cmd_auth(action)?,
        // ── WP-1.4: Kanban-Board & Dispatcher ───────────────────────────
        Some(Commands::Kanban { board, action }) => {
            kanban_cli::cmd_kanban(db.clone(), agent.clone(), board, action).await?
        }
        // ── WP-1.5: Paketverwaltung (hermes-pm) ──────────────────────────
        Some(Commands::Pm { action }) => std::process::exit(pm_cli::cmd_pm(action)?),
        // ── WP-2.4: Plugin-Verwaltung (Parität zu upstream `hermes plugins`) ──
        Some(Commands::Plugins { action }) => {
            std::process::exit(plugins_cli::cmd_plugins(&db, action)?)
        }
        // ── WP-6.1: Provider-/Runtime-Kommandos (Parität zu upstream `hermes`) ──
        Some(Commands::Model { action }) => provider_cli::cmd_model(&db, action).await?,
        Some(Commands::Moa { action }) => provider_cli::cmd_moa(&db, action)?,
        Some(Commands::Fallback { action }) => provider_cli::cmd_fallback(&db, action)?,
        Some(Commands::Secrets { action }) => provider_cli::cmd_secrets(&db, action)?,
        Some(Commands::Logout { provider }) => provider_cli::cmd_logout(provider)?,
        Some(Commands::Proxy { action }) => std::process::exit(provider_cli::cmd_proxy(&db, action).await?),
        Some(Commands::Lsp { action }) => provider_cli::cmd_lsp(&db, action)?,
        Some(Commands::CodexRuntime { action }) => provider_cli::cmd_codex_runtime(&db, action)?,
        Some(Commands::Setup {
            section,
            non_interactive,
            yes,
            reset,
        }) => {
            provider_cli::cmd_setup(
                &db,
                provider_cli::SetupArgs {
                    section,
                    non_interactive,
                    yes,
                    reset,
                },
            )
            .await?
        }
        Some(Commands::Migrate { action }) => provider_cli::cmd_migrate(&db, action)?,
        Some(Commands::Claw { action }) => {
            std::process::exit(openclaw_migrate::cmd_claw(&db, action)?)
        }
        Some(Commands::ImportAgent {
            agent: src_agent,
            source,
            target,
            preset,
            dry_run,
            overwrite,
            force,
            migrate_secrets,
            json_flag,
        }) => std::process::exit(openclaw_migrate::cmd_import_agent(
            &db,
            src_agent,
            source,
            target,
            preset,
            dry_run,
            overwrite,
            force,
            migrate_secrets,
            json_flag,
        )?),
        // ── WP-6.2: Ops-Kommandos ────────────────────────────────────────────
        Some(Commands::Browser { action }) => std::process::exit(ops_cli::cmd_browser(action)?),
        Some(Commands::Worktree { action }) => std::process::exit(ops_cli::cmd_worktree(action)?),
        Some(Commands::Egress { action }) => std::process::exit(ops_cli::cmd_egress(&db, action)?),
        Some(Commands::Pause { reason }) => ops_cli::cmd_pause(&db, reason)?,
        Some(Commands::Resume) => ops_cli::cmd_resume(&db)?,
        Some(Commands::Webhook { action }) => std::process::exit(ops_cli::cmd_webhook(&db, action).await?),
        Some(Commands::Peer { action }) => std::process::exit(ops_cli::cmd_peer(&db, action).await?),
        Some(Commands::Portal { action }) => std::process::exit(ops_cli::cmd_portal(&db, action).await?),
        Some(Commands::Project { action }) => std::process::exit(ops_cli::cmd_project(&db, action)?),
        Some(Commands::Hooks { action }) => std::process::exit(ops_cli::cmd_hooks(&db, action)?),
        Some(Commands::Pairing { action }) => std::process::exit(ops_cli::cmd_pairing(action)?),
        Some(Commands::Console) => ops_cli::cmd_console(&db).await?,
        Some(Commands::Skin { action }) => std::process::exit(ops_cli::cmd_skin(&db, action)?),
        // ── WP-6.3: Data-/Management-Kommandos ────────────────────────────────
        Some(Commands::Backup { output, quick, label, keep }) => {
            std::process::exit(data_cli::cmd_backup(output, quick, label, keep)?)
        }
        Some(Commands::Import { zipfile, force }) => {
            std::process::exit(data_cli::cmd_import(std::path::Path::new(&zipfile), force)?)
        }
        Some(Commands::Checkpoints { action }) => std::process::exit(match action {
            Some(a) => data_cli::cmd_checkpoints(&db, a)?,
            None => data_cli::cmd_checkpoints(&db, data_cli::CheckpointAction::Status { limit: 50 })?,
        }),
        Some(Commands::Bundles { action }) => std::process::exit(match action {
            Some(a) => data_cli::cmd_bundles(a)?,
            None => data_cli::cmd_bundles(data_cli::BundleAction::List)?,
        }),
        Some(Commands::Curator { action }) => match action {
            Some(a) => std::process::exit(data_cli::cmd_curator(a)?),
            None => print_subcommand_help("curator")?,
        },
        Some(Commands::Pets { action }) => match action {
            Some(a) => std::process::exit(data_cli::cmd_pets(&db, a)?),
            None => print_subcommand_help("pets")?,
        },
        Some(Commands::Journey { json_flag, action }) => std::process::exit(match action {
            Some(a) => data_cli::cmd_journey(a)?,
            None => data_cli::cmd_journey_show(json_flag)?,
        }),
        Some(Commands::ComputerUse { action }) => match action {
            Some(a) => std::process::exit(data_cli::cmd_computer_use(&db, a)?),
            None => print_subcommand_help("computer-use")?,
        },
        Some(Commands::Connectors { action }) => std::process::exit(match action {
            Some(a) => data_cli::cmd_connectors(a)?,
            None => data_cli::cmd_connectors(data_cli::ConnectorAction::List)?,
        }),
        Some(Commands::Insights { days, source }) => std::process::exit(data_cli::cmd_insights(&db, days, source)?),
        Some(Commands::Analyze { action }) => match action {
            Some(a) => std::process::exit(data_cli::cmd_analyze(&db, a)?),
            None => std::process::exit(data_cli::cmd_analyze(
                &db,
                data_cli::AnalyzeAction::Logs {
                    days: 30,
                    json: false,
                    markdown: None,
                },
            )?),
        },
        Some(Commands::Usage { provider }) => std::process::exit(data_cli::cmd_usage(provider)?),
        Some(Commands::Monitoring { action }) => match action {
            Some(a) => std::process::exit(data_cli::cmd_monitoring_action(&db, a)?),
            None => std::process::exit(data_cli::cmd_monitoring_action(&db, data_cli::MonitoringAction::Status)?),
        },
        Some(Commands::Vault { action }) => std::process::exit(data_cli::cmd_vault(&db, action)?),
        Some(Commands::Verify { path, detect_only, save, skip_start, phase, port, timeout, ready_timeout, json_flag }) => {
            std::process::exit(
                data_cli::cmd_verify(
                    path.map(std::path::PathBuf::from),
                    detect_only,
                    save,
                    skip_start,
                    phase,
                    port,
                    timeout,
                    ready_timeout,
                    json_flag,
                )
                .await?,
            )
        }
        // ── WP-6.4: System-/Lifecycle-Kommandos ────────────────────────────────
        Some(Commands::Security { action }) => std::process::exit(system_cli::cmd_security(&db, action).await?),
        Some(Commands::Sandbox { profile, action }) => {
            let code = if let Some(p) = profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if p.eq_ignore_ascii_case("default") {
                    let def_db = StateDb::open(StateDb::default_db_path())?;
                    system_cli::cmd_sandbox(&def_db, action)?
                } else {
                    let p_path = StateDb::profile_db_path(p);
                    if !p_path.exists() {
                        anyhow::bail!(
                            "Profil '{}' nicht gefunden ({}). Verfügbare Profile anzeigen mit: rusty_hermes profile list",
                            p,
                            p_path.display()
                        );
                    }
                    let prof_db = StateDb::open_for_profile(p, &p_path)?;
                    system_cli::cmd_sandbox(&prof_db, action)?
                }
            } else {
                system_cli::cmd_sandbox(&db, action)?
            };
            std::process::exit(code);
        }
        Some(Commands::Approvals { action }) => std::process::exit(system_cli::cmd_approvals(&db, action)?),
        Some(Commands::Dump { show_keys }) => std::process::exit(system_cli::cmd_dump(&db, show_keys).await?),
        Some(Commands::Debug { action }) => std::process::exit(system_cli::cmd_debug(&db, action).await?),
        Some(Commands::Update { check }) => std::process::exit(system_cli::cmd_update(&db, check)?),
        Some(Commands::Uninstall { full, gui, data, dry_run }) => {
            std::process::exit(system_cli::cmd_uninstall(full, gui, data, dry_run)?)
        }
        Some(Commands::Acp { version_flag, check }) => {
            std::process::exit(system_cli::cmd_acp(db.clone(), version_flag, check).await?)
        }
        Some(Commands::Profile { action }) => std::process::exit(system_cli::cmd_profile(&db, action)?),
        Some(Commands::Completion { shell }) => std::process::exit(system_cli::cmd_completion(&shell)?),
        Some(Commands::Dashboard { no_open, no_spawn }) => {
            std::process::exit(system_cli::cmd_dashboard(&db, no_open, no_spawn).await?)
        }
        Some(Commands::Serve { port, host, isolated }) => system_cli::cmd_serve(db.clone(), port, host, isolated).await?,
        Some(Commands::Webapp { no_open, force_build, skip_build, build_only, status, sign_out }) => {
            std::process::exit(system_cli::cmd_webapp(&db, system_cli::WebappArgs { no_open, force_build, skip_build, build_only, status, sign_out }).await?)
        }
        // ── WP-6.5: Platform-/Messaging-Kommandos (Parität zu upstream `hermes`) ──────────────
        Some(Commands::Whatsapp { mode, allowed_users, enable, disable }) => {
            std::process::exit(platforms_cli::cmd_whatsapp(&db, mode, allowed_users, enable, disable)?)
        }
        Some(Commands::WhatsappCloud {
            token,
            phone_number_id,
            app_secret,
            verify_token,
            webhook_url,
            enable,
            disable,
        }) => {
            std::process::exit(platforms_cli::cmd_whatsapp_cloud(
                &db,
                token,
                phone_number_id,
                app_secret,
                verify_token,
                webhook_url,
                enable,
                disable,
            )?)
        }
        Some(Commands::Slack { action }) => {
            std::process::exit(platforms_cli::cmd_slack_with_db(Some(&db), action)?)
        }
        Some(Commands::Send { to, message, file, subject, mention, list_flag, quiet, json_flag }) => {
            std::process::exit(platforms_cli::cmd_send(&db, to, message, file, subject, mention, list_flag, quiet, json_flag).await?)
        }
        Some(Commands::Logs { log_name, lines, follow, level, session, since, component }) => {
            std::process::exit(platforms_cli::cmd_logs(log_name, lines, follow, level, session, since, component)?)
        }
        Some(Commands::PromptSize { platform, json_flag }) => {
            std::process::exit(platforms_cli::cmd_prompt_size(&db, &platform, json_flag)?)
        }
        Some(Commands::Batch {
            input,
            output,
            concurrency,
            json_flag,
        }) => std::process::exit(
            eval_cli::cmd_batch(agent.clone(), input, output, concurrency, json_flag).await?,
        ),
        Some(Commands::Eval {
            input,
            output,
            concurrency,
            min_pass_rate,
            json_flag,
        }) => std::process::exit(
            eval_cli::cmd_eval(
                agent.clone(),
                input,
                output,
                concurrency,
                min_pass_rate,
                json_flag,
            )
            .await?,
        ),
        Some(Commands::Rl { action }) => {
            std::process::exit(eval_cli::cmd_rl(Some(agent.clone()), action).await?)
        }
        Some(Commands::Alignment {
            pillar,
            json_flag,
            output,
            markdown,
            live,
            model,
        }) => {
            let live_model = if live {
                Some(model.unwrap_or_else(|| "default".to_string()))
            } else {
                None
            };
            let opts = hermes_agent::alignment::AlignmentRunOptions {
                pillar_filter: pillar,
                live_model,
                workspace_root: std::env::current_dir().ok(),
            };
            let report = hermes_agent::alignment::run_alignment_suite(&opts).await?;
            if let Some(ref out_path) = output {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(out_path, report.to_pretty_json())?;
            }
            if let Some(ref md_path) = markdown {
                if let Some(parent) = md_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(md_path, report.to_markdown())?;
            }
            if json_flag {
                println!("{}", report.to_pretty_json());
            } else {
                println!("{}", report.to_markdown());
            }
            std::process::exit(if report.passed { 0 } else { 1 });
        }
        Some(Commands::TestController { action }) => {
            std::process::exit(cmd_test_controller(action).await?);
        }
        Some(Commands::Soak {
            max_turns,
            duration_secs,
            concurrency,
            restart_every,
            seed,
            fault_rate,
            profiles,
            live,
            endpoint,
            model,
            api_key,
            json_flag,
        }) => {
            use hermes_agent::soak_harness::{SoakConfig, SoakHarness, SoakRunOptions};
            let mut cfg = SoakConfig::default();
            if let Some(s) = seed {
                cfg.seed = s;
            }
            cfg.max_turns = max_turns;
            cfg.duration_secs = duration_secs;
            cfg.concurrency = concurrency;
            cfg.restart_every_n_turns = restart_every;
            cfg.fault_injection_rate = fault_rate.clamp(0.0, 1.0);
            let opts = SoakRunOptions {
                profiles: profiles.clamp(1, 8),
                live_endpoint: if live {
                    Some(endpoint.unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string()))
                } else {
                    None
                },
                live_model: model,
                live_api_key: api_key,
            };
            let report = SoakHarness::run_with_options(&cfg, &opts).await;
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", SoakHarness::render_markdown_report(&report));
            }
            std::process::exit(if report.passed { 0 } else { 1 });
        }
        Some(Commands::Login { provider, portal_url, inference_url, client_id, scope, no_browser, timeout, ca_bundle, insecure }) => {
            std::process::exit(platforms_cli::cmd_login(provider, portal_url, inference_url, client_id, scope, no_browser, timeout, ca_bundle, insecure)?)
        }
        None => {
            // Genau wie im Original-Hermes: kein Subcommand startet direkt den interaktiven Chat!
            run_interactive_chat(agent, db, "default_session").await?;
        }
    }

    Ok(())
}

/// Default JSONL trend history path for `hermes test-controller`.
fn default_test_controller_history_path() -> std::path::PathBuf {
    ops_cli::hermes_home()
        .join("evals")
        .join("test-controller-history.jsonl")
}

/// A-16: `hermes test-controller run|trends`.
async fn cmd_test_controller(action: TestControllerAction) -> Result<i32> {
    use hermes_agent::test_controller::{
        DEFAULT_SEED, EvaluationEngine, ExecutionMode, TestController, TestControllerConfig,
        TestDomain,
    };

    match action {
        TestControllerAction::Run {
            seed,
            suite,
            case,
            verify_repro,
            history,
            json_flag,
            live,
            model,
            endpoint,
            api_key,
            timeout_secs,
        } => {
            let trimmed_suite = suite.trim();
            let domains: Vec<TestDomain> = if trimmed_suite.is_empty()
                || trimmed_suite.eq_ignore_ascii_case("all")
            {
                TestDomain::ALL.to_vec()
            } else {
                let mut parsed = Vec::new();
                for part in trimmed_suite.split(',') {
                    let tok = part.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    match TestDomain::from_str_lossy(tok) {
                        Some(d) => {
                            if !parsed.contains(&d) {
                                parsed.push(d);
                            }
                        }
                        None => {
                            eprintln!(
                                "✗ Ungültige Suite '{tok}' — erlaubt: all, soul, agents, security, memory, agent, multi-agent"
                            );
                            return Ok(2);
                        }
                    }
                }
                if parsed.is_empty() {
                    TestDomain::ALL.to_vec()
                } else {
                    parsed
                }
            };

            let (mode, model_version) = if live {
                let raw_endpoint = endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("http://127.0.0.1:1234/v1")
                    .trim_end_matches('/')
                    .to_string();

                let parsed_url = match reqwest::Url::parse(&raw_endpoint) {
                    Ok(u)
                        if matches!(u.scheme(), "http" | "https")
                            && u.host_str().is_some_and(|h| !h.is_empty()) =>
                    {
                        u
                    }
                    _ => {
                        eprintln!(
                            "✗ Ungültiger --endpoint '{raw_endpoint}' — erwartet eine gültige http:// oder https:// URL (z. B. http://127.0.0.1:1234/v1)"
                        );
                        return Ok(2);
                    }
                };
                let normalized_endpoint = parsed_url.as_str().trim_end_matches('/').to_string();

                let resolved_model = if let Some(m) = model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    m.to_string()
                } else {
                    let models_url = format!("{normalized_endpoint}/models");
                    let probe_timeout = timeout_secs.clamp(5, 30);
                    let client = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(probe_timeout))
                        .build()?;
                    let mut req = client.get(&models_url);
                    if let Some(ref key) = api_key
                        && !key.trim().is_empty()
                    {
                        req = req.bearer_auth(key.trim());
                    }
                    let resp = match req.send().await {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!(
                                "✗ Konnte Modellliste von '{models_url}' nicht abrufen ({e}) — gib explizit `--model <id>` an oder starte den Live-Endpunkt."
                            );
                            return Ok(1);
                        }
                    };
                    if !resp.status().is_success() {
                        eprintln!(
                            "✗ Endpunkt '{models_url}' antwortete mit HTTP {} — gib explizit `--model <id>` an.",
                            resp.status().as_u16()
                        );
                        return Ok(1);
                    }
                    let body: serde_json::Value = match resp.json().await {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!(
                                "✗ Ungültiges JSON von '{models_url}' ({e}) — gib explizit `--model <id>` an."
                            );
                            return Ok(1);
                        }
                    };
                    let discovered = body
                        .get("data")
                        .and_then(serde_json::Value::as_array)
                        .and_then(|arr| {
                            arr.iter().find_map(|entry| {
                                let id = entry.get("id")?.as_str()?.trim();
                                if id.is_empty() || id.to_ascii_lowercase().contains("embed") {
                                    None
                                } else {
                                    Some(id.to_string())
                                }
                            })
                        });
                    match discovered {
                        Some(m) => m,
                        None => {
                            eprintln!(
                                "✗ Kein Nicht-Embedding-Modell unter '{models_url}' gefunden — gib explizit `--model <id>` an."
                            );
                            return Ok(1);
                        }
                    }
                };

                let clean_key = api_key
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty());
                (
                    ExecutionMode::Live {
                        endpoint: normalized_endpoint,
                        model: resolved_model.clone(),
                        api_key: clean_key,
                        timeout_secs: timeout_secs.max(5),
                    },
                    resolved_model,
                )
            } else {
                (
                    ExecutionMode::Deterministic,
                    "deterministic-harness-v1".to_string(),
                )
            };

            let history_path = history.unwrap_or_else(default_test_controller_history_path);
            let cfg = TestControllerConfig {
                seed: seed.unwrap_or(DEFAULT_SEED),
                model_version,
                domains,
                case_filter: case.clone(),
                history_path: Some(history_path),
                mode,
            };

            let mut report = TestController::run(&cfg).await;
            let mut repro_ok = true;
            if verify_repro {
                let check = TestController::verify_reproducibility(&cfg).await;
                repro_ok = check.verified;
                report.reproducibility_verified = Some(check.verified);
                if !check.verified && !json_flag {
                    eprintln!("✗ Reproduzierbarkeits-Prüfung fehlgeschlagen:");
                    for m in &check.mismatches {
                        eprintln!("  - {m}");
                    }
                }
            }

            if json_flag {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", EvaluationEngine::render_markdown_report(&report));
            }

            if case.is_some() && report.cases.is_empty() {
                eprintln!("✗ Kein Testfall entspricht dem Filter {:?}", case);
                return Ok(1);
            }

            if report.failures.is_empty() && repro_ok {
                Ok(0)
            } else {
                Ok(1)
            }
        }
        TestControllerAction::Trends { history, json_flag } => {
            let history_path = history.unwrap_or_else(default_test_controller_history_path);
            let points = EvaluationEngine::load_history(&history_path);

            if points.is_empty() {
                if json_flag {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "history_path": history_path.to_string_lossy(),
                            "total_runs": 0,
                            "latest": serde_json::Value::Null,
                            "trend": serde_json::Value::Null,
                            "points": [],
                        }))?
                    );
                } else {
                    println!(
                        "Keine Test-Controller-Historie gefunden ({}). Führe zuerst `hermes test-controller run` aus.",
                        history_path.display()
                    );
                }
                return Ok(0);
            }

            let last = &points[points.len() - 1];
            let prev = &points[..points.len().saturating_sub(1)];
            let analysis = EvaluationEngine::compute_trends(prev, last);

            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "history_path": history_path.to_string_lossy(),
                        "total_runs": points.len(),
                        "latest": last,
                        "trend": analysis,
                        "points": points,
                    }))?
                );
            } else {
                println!("Rainbow Hermes Test-Controller Trends ({})", history_path.display());
                println!("  Läufe gesamt:      {}", analysis.runs_analyzed);
                println!("  Letzter Score:     {:.2}% ({}/{} bestanden, run={})", analysis.latest_score, last.passed, last.total, last.run_id);
                println!("  Gleitender Ø (10): {:.2}%", analysis.moving_avg_score);
                println!("  Delta vs. Vorlauf: {:+.2}", analysis.score_delta_vs_prev);
                println!("  Flakiness-Index:   {:.4}", analysis.flakiness_index);
                if !analysis.per_domain_delta.is_empty() {
                    println!("  Domänen-Deltas:");
                    for (dom, delta) in &analysis.per_domain_delta {
                        println!("    {:<14} {:+.2}", dom, delta);
                    }
                }
            }
            Ok(0)
        }
    }
}
