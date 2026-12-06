use anyhow::Result;
use hermes_agent::AgentLoop;
use hermes_gateway::{AppState, GatewayServer, RemoteSessionManager};
use hermes_state::StateDb;
use std::sync::Arc;

mod shell;

/// Bestimmt den Bind-Host für das Desktop-Gateway: Default `127.0.0.1` (nur lokal),
/// Opt-in `0.0.0.0` via `HERMES_BIND_HOST`, `gateway.host` oder `gateway.allow_lan=true`.
fn preferred_bind_host(db: &StateDb) -> String {
    if let Ok(env_host) = std::env::var("HERMES_BIND_HOST") {
        let trimmed = env_host.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(Some(cfg_host)) = db.get_config("gateway.host") {
        let trimmed = cfg_host.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(Some(allow_lan)) = db.get_config("gateway.allow_lan")
        && matches!(allow_lan.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
    {
        return "0.0.0.0".to_string();
    }
    "127.0.0.1".to_string()
}

fn is_non_loopback_bind_host(bind_host: &str) -> bool {
    let trimmed = bind_host.trim();
    !trimmed
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        && !trimmed.eq_ignore_ascii_case("localhost")
}

/// Builds the WebView/browser initial launch URL. When a gateway token is present, routes through
/// `/api/auth/bootstrap?token=<tok>&redirect=/` so the gateway sets an `HttpOnly` session cookie
/// before redirecting to `/` (keeping the token out of `window.location` and aux window URLs).
fn build_webview_bootstrap_url(base_url: &str, token: Option<&str>) -> String {
    match token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(tok) => {
            let base = base_url.trim_end_matches('/');
            format!("{base}/api/auth/bootstrap?token={tok}&redirect=/")
        }
        None => base_url.to_string(),
    }
}

/// WP-0.1: gateway.port aus den Einstellungen (Default 8808) — ungültige oder ≤0 Werte fallen auf den Default zurück.
fn preferred_gateway_port(db: &StateDb) -> u16 {
    db.get_config("gateway.port")
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .unwrap_or(8808)
}

/// Resolves the initial workspace directory for `hermes-desktop`:
/// 1. Explicit `terminal.cwd` or `sessions.default_path` from `StateDb` (if existing dir and not guardrail-blocked).
/// 2. If the OS process CWD is the binary install folder (`exe_dir`, e.g. `%LOCALAPPDATA%\rusty-hermes\bin`)
///    or `System32`, redirect to `<state_root>/workspace` so the user never starts inside `bin\`.
fn resolve_startup_workspace_cwd(
    db: &StateDb,
    current_cwd: &std::path::Path,
    exe_dir: Option<&std::path::Path>,
    state_root: &std::path::Path,
) -> Option<std::path::PathBuf> {
    let configs = db.get_all_configs().unwrap_or_default();
    let guardrails = hermes_tools::GuardrailConfig::from_configs(&configs);
    for key in ["terminal.cwd", "sessions.default_path"] {
        if let Some(raw) = configs.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let p = std::path::PathBuf::from(raw);
            if p.is_dir() && !guardrails.path_blocked(raw) {
                return Some(p);
            }
        }
    }
    let norm = |p: &std::path::Path| {
        std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .replace(r"\\?\", "")
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    };
    let cur_norm = norm(current_cwd);
    let in_exe_dir = exe_dir.is_some_and(|ed| cur_norm == norm(ed));
    let in_system32 = cur_norm.ends_with(r"\windows\system32") || cur_norm.ends_with("/windows/system32");
    if in_exe_dir || in_system32 {
        let ws = state_root.join("workspace");
        let _ = std::fs::create_dir_all(&ws);
        if ws.is_dir() {
            return Some(ws);
        }
    }
    None
}

fn apply_initial_workspace_cwd(db: &StateDb) -> Option<std::path::PathBuf> {
    let cur = std::env::current_dir().ok()?;
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let state_root = StateDb::state_root_dir();
    let target = resolve_startup_workspace_cwd(db, &cur, exe_dir.as_deref(), &state_root)?;
    if std::env::set_current_dir(&target).is_ok() {
        Some(target)
    } else {
        None
    }
}

/// WP-8.1: Wie wird die UI bei diesem Start präsentiert?
#[derive(PartialEq, Eq, Debug)]
enum UiMode {
    /// Natives Tauri/WebView2-Fenster (Fallback auf Browser-Fenster, wenn WebView2 fehlt).
    Window,
    /// Kein Fenster (RUSTY_HERMES_NO_BROWSER=1 ohne Profil-Re-Exec-Marker — z.B. Smoke-Test/CI).
    Headless,
}

/// Reine Logik von decide_ui_mode, entkoppelt von Env (für deterministische Tests).
fn ui_mode_for(no_browser: bool, is_profile_reexec: bool) -> UiMode {
    if !no_browser {
        return UiMode::Window;
    }
    // RUSTY_HERMES_NO_BROWSER=1: Beim Profile-Switch-Re-Exec (RUSTY_HERMES_PROFILE gesetzt) öffnet die
    // neue Instanz ein frisches natives Fenster — das alte Fenster starb mit dem alten Prozess.
    // Ohne Profil-Marker bleibt der Start headless (Smoke-Test/CI).
    if is_profile_reexec {
        UiMode::Window
    } else {
        UiMode::Headless
    }
}

fn decide_ui_mode() -> UiMode {
    let no_browser = std::env::var("RUSTY_HERMES_NO_BROWSER").is_ok_and(|v| v == "1");
    let is_profile_reexec =
        std::env::var("RUSTY_HERMES_PROFILE").is_ok_and(|p| !p.trim().is_empty());
    ui_mode_for(no_browser, is_profile_reexec)
}

/// Hermes Desktop Host:
/// 1. Startet den nativen Backend-Server (REST API + JSON-RPC) auf einer Tokio-Runtime mit 8-MiB-Worker-Stacks
/// 2. Liefert die eingebettete Desktop-Benutzeroberfläche aus
/// 3. WP-8.1: Öffnet ein natives WebView2-Fenster (Tauri v2) direkt auf dem OS-Hauptthread (außerhalb von
///    `rt.block_on`, sodass der Win32-Event-Loop komplett frei von Tokio-Kontext läuft); ohne WebView2-Runtime
///    fällt es auf das eigenständige Browser-App-Fenster zurück
enum DesktopLaunchPlan {
    AlreadyDone,
    RunNative {
        gateway_base_url: String,
        bootstrap_url: String,
        single_instance: Option<shell::SingleInstanceGuard>,
        notify_rx: Option<std::sync::mpsc::Receiver<String>>,
        serve: Option<tokio::task::JoinHandle<Result<()>>>,
    },
}

fn main() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .thread_name("hermes-desktop-rt")
        .build()?;

    let plan = rt.block_on(async_startup())?;
    if let DesktopLaunchPlan::RunNative {
        gateway_base_url,
        bootstrap_url,
        single_instance,
        notify_rx,
        serve,
    } = plan
    {
        // Der Tauri-Event-Loop läuft direkt auf dem sauberen OS-Hauptthread (außerhalb von `rt.block_on`),
        // während das Gateway auf den Tokio-Worker-Threads weiterläuft.
        let normal_exit = shell::run_native_window(
            &gateway_base_url,
            &bootstrap_url,
            single_instance.as_ref(),
            notify_rx,
        );
        if !normal_exit
            && let Some(serve_handle) = serve
        {
            // Browser-Fallback aktiv: Gateway im Vordergrund weiterlaufen lassen.
            rt.block_on(async move { serve_handle.await? })?;
        } else {
            // Nach dem Schließen des Fensters darf ein hängender Blocking-Task (z. B. Inference/Subprozess)
            // das Prozessende nicht unbegrenzt verzögern.
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
        }
    }
    Ok(())
}

async fn async_startup() -> Result<DesktopLaunchPlan> {
    hermes_state::runtime_log::init_tracing_subscriber();
    println!("==========================================");
    println!("   ☤ Rusty Hermes Desktop App gestartet   ");
    println!("==========================================");

    // WP-8.1: Single-Instance — ein zweiter Start fokussiert das bestehende Fenster und beendet sich.
    // Ausgenommen ist der Profile-Switch-Re-Exec (RUSTY_HERMES_NO_BROWSER=1): dort läuft die alte
    // Instanz noch kurz mit, während die neue den Port übernimmt.
    let ui_mode = decide_ui_mode();
    // WP-8.3b: Deep links (rusty-hermes:// / rusty_hermes://) — Windows starts this exe with the link as an argument. We
    // stage it for pickup by the shell watcher (covers both "already running" relay and cold start)
    // and keep the per-user protocol registration current (idempotent, no admin rights). A second
    // instance exits via the single-instance path below; its staged link is picked up by the first.
    if matches!(ui_mode, UiMode::Window) {
        if let Some(link) = std::env::args()
            .find(|a| a.starts_with("rusty-hermes://") || a.starts_with("rusty_hermes://"))
        {
            println!("🔗 Deep-Link erkannt: {link}");
            shell::stage_deep_link(&link);
        }
        shell::register_deep_link_protocol();
    }
    let suppress_single_instance = std::env::var("RUSTY_HERMES_NO_BROWSER").is_ok_and(|v| v == "1");
    let single_instance = if suppress_single_instance {
        None
    } else {
        match shell::acquire_single_instance() {
            Ok(guard) => Some(guard),
            Err(()) => {
                println!("ℹ Hermes läuft bereits — bestehendes Fenster wird fokussiert.");
                std::process::exit(0);
            }
        }
    };

    // Gemeinsame Root-Prozessstruktur (Windows Nested Job Object mit KILL_ON_JOB_CLOSE | BREAKAWAY_OK,
    // Linux PR_SET_CHILD_SUBREAPER): alle Kind-/Enkelprozesse (Chrome, MCP, PTY, Python-Kernel,
    // terminal_exec, llama-server, WebView2) bleiben unter einem Prozessbaum und werden beim
    // Beenden oder Absturz atomar aufgeräumt (Updater/Re-Exec/Explorer nutzen spawn_detached_child).
    if let Err(e) = hermes_tools::sandbox::attach_process_tree_root() {
        eprintln!("⚠ Prozessbaum-Bindung (Root-Job/Subreaper) nicht aktiv: {e}");
    }

    let db = match StateDb::open_default() {
        Ok(db) => Arc::new(db),
        Err(e) => {
            eprintln!(
                "Warnung: Standard-DB konnte nicht geladen werden ({}). Nutze Fallback...",
                e
            );
            // F-08: Fallback-DB liegt absolut unter der gleichen Basis wie die Standard-DB
            // (%LOCALAPPDATA%\rusty-hermes bzw. ~/.hermes) — zuvor relativer Pfad (CWD-abhängig).
            let fb = StateDb::default_db_path().with_file_name("hermes_desktop_fallback.db");
            Arc::new(StateDb::open(&fb)?)
        }
    };
    hermes_gateway::audio_api::install_builtin_audio_providers();
    hermes_tools::computer_use::install_native_os_computer_use_if_unset();
    hermes_state::runtime_log::init_log_file(
        StateDb::state_root_dir().join("logs").join("hermes.log"),
        5 * 1024 * 1024,
    );
    let preferred_port = preferred_gateway_port(&db);
    if let Some(workspace_cwd) = apply_initial_workspace_cwd(&db) {
        hermes_state::runtime_log::append_log(
            "INFO",
            "desktop",
            &format!("Arbeitsverzeichnis initialisiert: {}", workspace_cwd.display()),
        );
    }
    hermes_state::runtime_log::append_log(
        "INFO",
        "desktop",
        &format!("Hermes Desktop gestartet (Zielport {preferred_port})"),
    );

    // Stufe 2 (Host-Singleton & Attach): Läuft bereits ein Host-Gateway (z. B. `hermes serve`),
    // hängt sich Desktop direkt als WebView2-Fenster daran an, statt einen zweiten AgentLoop/Cron-Ticker zu starten.
    let is_profile_reexec = std::env::var("RUSTY_HERMES_NO_BROWSER").is_ok_and(|v| v == "1")
        && std::env::var("RUSTY_HERMES_PROFILE").is_ok_and(|p| !p.trim().is_empty());
    if matches!(ui_mode, UiMode::Window)
        && !is_profile_reexec
        && let Some(existing) = GatewayServer::discover_active_gateway(Some(preferred_port)).await
    {
        let attach_base_url = existing.dial_url();
        let attach_token = std::env::var("HERMES_GATEWAY_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .or_else(|| {
                db.get_config("gateway.token")
                    .ok()
                    .flatten()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
            });
        let attach_url = build_webview_bootstrap_url(&attach_base_url, attach_token.as_deref());
        println!(
            "🔗 Hänge an laufendes Host-Gateway an: {} ({}, PID {})",
            attach_base_url, existing.purpose, existing.pid
        );
        if !shell::webview2_runtime_installed() {
            let url_clone = attach_url.clone();
            let _ = tokio::task::spawn_blocking(move || shell::launch_standalone_window(&url_clone))
                .await;
            return Ok(DesktopLaunchPlan::AlreadyDone);
        } else {
            return Ok(DesktopLaunchPlan::RunNative {
                gateway_base_url: attach_base_url,
                bootstrap_url: attach_url,
                single_instance,
                notify_rx: None,
                serve: None,
            });
        }
    }

    let agent = Arc::new(AgentLoop::new(db.clone()));
    let remote_manager = Arc::new(RemoteSessionManager::new());

    // Phase 4: Aktives Profil anzeigen (RUSTY_HERMES_PROFILE)
    if let Ok(p) = std::env::var("RUSTY_HERMES_PROFILE")
        && !p.trim().is_empty()
        && !p.eq_ignore_ascii_case("default")
    {
        println!("✔ Aktives Profil: {}", p);
    }

    let bind_host = preferred_bind_host(&db);

    // Phase 4: Beim Profile-Switch-Re-Exec hält die alte Instanz den Port noch kurz —
    // vor dem Fallback auf einen dynamischen Port kurz retryen.
    let mut listener = None;
    for _ in 0..20 {
        match tokio::net::TcpListener::bind(format!("{bind_host}:{preferred_port}")).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
        }
    }
    let listener = match listener {
        Some(l) => l,
        None => {
            println!("ℹ Port {preferred_port} belegt, weiche auf dynamischen Port aus...");
            tokio::net::TcpListener::bind(format!("{bind_host}:0")).await?
        }
    };

    let port = listener.local_addr()?.port();
    // M-10: Der tatsächliche (ggf. Fallback-)Port wird in den AppState übernommen,
    // damit LAN-URLs und Remote-Token-Anleitungen die korrekte Adresse zeigen.
    // F-01: Bei nicht-lokalem Bind (0.0.0.0 / ::) wird ohne gesetztes HERMES_GATEWAY_TOKEN ein
    // zufälliges Session-Token generiert (Loopback bleibt offen, s. token_gate), damit LAN-Geräte
    // die API nicht unauthentifiziert nutzen können. Token wird angezeigt + in der State-DB persistiert.
    let non_loopback = is_non_loopback_bind_host(&bind_host);
    let allow_unauth_loopback = db
        .get_config("gateway.allow_unauthenticated_loopback")
        .ok()
        .flatten()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
    let loopback_token = if !non_loopback && !allow_unauth_loopback {
        hermes_gateway::ensure_loopback_gateway_token(&db)
            .ok()
            .flatten()
    } else {
        None
    };
    let require_loopback_token = std::env::var("HERMES_REQUIRE_TOKEN_ON_LOOPBACK")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        || db
            .get_config("gateway.require_loopback_token")
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    let env_token = std::env::var("HERMES_GATEWAY_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let db_token = db
        .get_config("gateway.token")
        .ok()
        .flatten()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let mut active_token = loopback_token.clone().or(env_token).or(db_token);
    if (non_loopback || require_loopback_token) && active_token.is_none() {
        let generated = uuid::Uuid::new_v4().simple().to_string();
        // Persistiert in StateDb (`AppState` liest `gateway.token` aus StateDb — kein UB `env::set_var` im Tokio-Runtime).
        db.set_config("gateway.token", &generated)?;
        println!("🔑 Gateway-Token: {}", generated);
        if non_loopback {
            println!(
                "   Lokale Clients (127.0.0.1) bleiben ohne Token erreichbar. Remote-Geräte: ?token=<Token> oder Bearer-Header."
            );
        } else {
            println!("   Loopback-Token-Pflicht aktiv: ?token=<Token> oder Bearer-Header erforderlich.");
        }
        active_token = Some(generated);
    }
    let state = AppState::new(agent, db, remote_manager, port);
    let _ledger_guard = hermes_state::ledger::LedgerGuard::register(port, &bind_host, "desktop", false);

    // WP-8.3b: native attention signal — mirror attention-relevant event-bus frames
    // (`turn_complete`, `approval_pending`, `clarify_pending`) onto a std channel consumed by the
    // shell window thread (taskbar flash + Windows 11 Toast notifications).
    let notify_rx = {
        let st = state.clone();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        tokio::spawn(async move {
            let mut bus = st.event_bus.subscribe();
            loop {
                match bus.recv().await {
                    Ok(frame) if frame.contains("turn_complete") || frame.contains("approval_pending") || frame.contains("clarify_pending") => {
                        if tx.send(frame).is_err() {
                            break; // shell thread gone → stop mirroring
                        }
                    }
                    Ok(_) => {} // not attention-relevant — keep listening
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // missed frames are acceptable for a notification signal
                    }
                    Err(_) => break, // bus closed → gateway gone
                }
            }
        });
        rx
    };

    // Kombinierter Router: API + eingebettetes Web-/Desktop-UI kommen direkt aus hermes-gateway
    let app = GatewayServer::create_router(state);

    let url = format!("http://127.0.0.1:{}", port);
    let bootstrap_token = loopback_token
        .as_deref()
        .or_else(|| require_loopback_token.then_some(active_token.as_deref()).flatten());
    let launch_url = build_webview_bootstrap_url(&url, bootstrap_token);
    println!(
        "✔ Desktop-Anwendung läuft auf: http://127.0.0.1:{} (Bind: {}:{})",
        port, bind_host, port
    );

    // WP-8.1: UI-Fenster öffnen — natives WebView2-Fenster (Tauri v2) oder Browser-Fallback.
    match ui_mode {
        UiMode::Headless => {
            println!("ℹ App-Fenster übersprungen (RUSTY_HERMES_NO_BROWSER=1).");
            GatewayServer::serve_with_listener(listener, app).await?;
            Ok(DesktopLaunchPlan::AlreadyDone)
        }
        UiMode::Window if !shell::webview2_runtime_installed() => {
            // WebView2-Runtime fehlt → Browser-Fallback, damit die App trotzdem nutzbar ist.
            println!("⚠ WebView2-Runtime nicht gefunden — Desktop läuft im Browser-Fenster.");
            println!(
                "   Für das native Fenster installiere den Microsoft Edge WebView2 Runtime: \
https://go.microsoft.com/fwlink/p/?LinkId=2124703"
            );
            let url_clone = launch_url.clone();
            tokio::spawn(async move {
                tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
                // F-06: Die synchrone Funktion (enthält blockierende Wartezeiten) läuft im
                // Blocking-Pool, nicht auf einem Async-Worker der Tokio-Runtime.
                let _ = tokio::task::spawn_blocking(move || shell::launch_standalone_window(&url_clone))
                    .await;
            });
            GatewayServer::serve_with_listener(listener, app).await?;
            Ok(DesktopLaunchPlan::AlreadyDone)
        }
        UiMode::Window => {
            // Das Gateway läuft auf der tokio-Runtime weiter; der Tauri-Event-Loop startet
            // direkt auf dem OS-Hauptthread nach Rückkehr aus `rt.block_on`.
            let serve = tokio::spawn(async move {
                let _keep_ledger = _ledger_guard;
                GatewayServer::serve_with_listener(listener, app).await
            });
            Ok(DesktopLaunchPlan::RunNative {
                gateway_base_url: url,
                bootstrap_url: launch_url,
                single_instance,
                notify_rx: Some(notify_rx),
                serve: Some(serve),
            })
        }
    }
}

// ── WP-7.1b: unit tests for the extracted pure logic ──────────────────────────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;

    /// preferred_gateway_port: Config-Wert (getrimmt) gewinnt, ungültige/≤0 Werte → Default 8808.
    #[test]
    fn preferred_gateway_port_parsing() {
        let db = StateDb::open_in_memory().expect("in-memory DB");

        assert_eq!(
            preferred_gateway_port(&db),
            8808,
            "Default ohne Config-Eintrag"
        );

        db.set_config("gateway.port", "9123").unwrap();
        assert_eq!(preferred_gateway_port(&db), 9123);

        db.set_config("gateway.port", "  7777  ").unwrap();
        assert_eq!(
            preferred_gateway_port(&db),
            7777,
            "Whitespace muss getrimmt werden"
        );

        db.set_config("gateway.port", "abc").unwrap();
        assert_eq!(
            preferred_gateway_port(&db),
            8808,
            "nicht-numerisch → Default"
        );

        db.set_config("gateway.port", "0").unwrap();
        assert_eq!(
            preferred_gateway_port(&db),
            8808,
            "Port 0 ist ungültig → Default"
        );
    }

    /// WP-8.1: decide_ui_mode — Fenster nur bei NO_BROWSER=1 + Profil-Marker (Re-Exec) oder ohne NO_BROWSER.
    #[test]
    fn ui_mode_decision() {
        assert_eq!(ui_mode_for(false, false), UiMode::Window);
        assert_eq!(ui_mode_for(false, true), UiMode::Window);
        assert_eq!(
            ui_mode_for(true, true),
            UiMode::Window,
            "Re-Exec öffnet frisches Fenster"
        );
        assert_eq!(
            ui_mode_for(true, false),
            UiMode::Headless,
            "NO_BROWSER ohne Profil → headless"
        );
    }

    #[test]
    fn preferred_bind_host_defaults_to_loopback_and_supports_opt_in() {
        let db = StateDb::open_in_memory().expect("in-memory DB");
        assert_eq!(preferred_bind_host(&db), "127.0.0.1");

        db.set_config("gateway.allow_lan", "true").unwrap();
        assert_eq!(preferred_bind_host(&db), "0.0.0.0");

        db.set_config("gateway.host", "192.168.1.50").unwrap();
        assert_eq!(preferred_bind_host(&db), "192.168.1.50");
    }

    #[test]
    fn non_loopback_bind_host_detects_lan_ips_and_allows_loopback() {
        for loopback in ["127.0.0.1", "127.0.1.5", "::1", "[::1]", "localhost", "LOCALHOST"] {
            assert!(
                !is_non_loopback_bind_host(loopback),
                "expected loopback host: {loopback}"
            );
        }
        for exposed in ["0.0.0.0", "::", "[::]", "192.168.1.50", "10.0.0.5", "my-host.local"] {
            assert!(
                is_non_loopback_bind_host(exposed),
                "expected non-loopback host: {exposed}"
            );
        }
    }

    #[test]
    fn build_webview_bootstrap_url_appends_bootstrap_route_for_non_empty_token() {
        assert_eq!(
            build_webview_bootstrap_url("http://127.0.0.1:8808", Some("abc123")),
            "http://127.0.0.1:8808/api/auth/bootstrap?token=abc123&redirect=/"
        );
        assert_eq!(
            build_webview_bootstrap_url("http://127.0.0.1:8808/", Some("  tok-9  ")),
            "http://127.0.0.1:8808/api/auth/bootstrap?token=tok-9&redirect=/"
        );
    }

    #[test]
    fn build_webview_bootstrap_url_returns_base_url_when_token_absent_or_blank() {
        assert_eq!(
            build_webview_bootstrap_url("http://127.0.0.1:8808", None),
            "http://127.0.0.1:8808"
        );
        assert_eq!(
            build_webview_bootstrap_url("http://127.0.0.1:8808", Some("")),
            "http://127.0.0.1:8808"
        );
        assert_eq!(
            build_webview_bootstrap_url("http://127.0.0.1:8808", Some("   ")),
            "http://127.0.0.1:8808"
        );
    }

    #[test]
    fn resolve_startup_workspace_cwd_prefers_configured_and_avoids_exe_bin_dir() {
        let db = StateDb::open_in_memory().expect("in-memory DB");
        let base = std::env::temp_dir().join(format!("hermes_desktop_cwd_test_{}", std::process::id()));
        let bin_dir = base.join("bin");
        let state_root = base.join("state");
        let repo_dir = base.join("my_repo");
        let _ = std::fs::create_dir_all(&bin_dir);
        let _ = std::fs::create_dir_all(&state_root);
        let _ = std::fs::create_dir_all(&repo_dir);

        // Starting inside exe_dir redirects to <state_root>/workspace
        let fallback = resolve_startup_workspace_cwd(&db, &bin_dir, Some(&bin_dir), &state_root);
        assert_eq!(fallback, Some(state_root.join("workspace")));

        // Starting in a real user directory without config keeps it untouched
        let keep = resolve_startup_workspace_cwd(&db, &repo_dir, Some(&bin_dir), &state_root);
        assert_eq!(keep, None);

        // Explicit terminal.cwd always wins
        db.set_config("terminal.cwd", &repo_dir.to_string_lossy()).unwrap();
        let configured = resolve_startup_workspace_cwd(&db, &bin_dir, Some(&bin_dir), &state_root);
        assert_eq!(configured, Some(repo_dir.clone()));

        let _ = std::fs::remove_dir_all(&base);
    }
}
