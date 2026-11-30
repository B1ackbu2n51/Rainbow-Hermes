//! Native Rusty Hermes cross-platform setup installer (Windows + Linux) & remote support client.
//!
//! Under Windows compiled as `hermes-installer.exe` / `hermes-remote-agent.exe`; under Linux as
//! `hermes-installer-linux-x86_64`. As an offline, self-contained installer it writes all embedded
//! binaries plus the `default-state/` bundle (Skills, Plugins, initial Config DB) to disk.

use anyhow::{Context, Result};
use colored::*;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
mod gui;

pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Pinned SHA-256 checksums for the bundled German offline Piper voice model (`de_DE-thorsten-medium`).
const PIPER_VOICE_ONNX_SHA256: &str =
    "fd270eb3d1ebf91d763f8a0f949b1b1bebdfefaea18c3aaf8577dd34536e064f";
const PIPER_VOICE_JSON_SHA256: &str =
    "e5bb7410dcbbcc0be6f4544f6bc66612b315ab5cb3099ec44bb46d860bc7cca9";

/// Embedded payloads written out during install; each entry is (target file name, bytes),
/// with aliases reusing the same binary bytes under a second name.
#[cfg(windows)]
static DESKTOP_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_DESKTOP_EXE"));
#[cfg(windows)]
static CLI_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_CLI_EXE"));

#[cfg(windows)]
const EMBEDDED: &[(&str, &[u8])] = &[
    ("hermes-desktop.exe", DESKTOP_EXE_BYTES),
    ("rusty-hermes-desktop.exe", DESKTOP_EXE_BYTES),
    ("hermes-cli.exe", CLI_EXE_BYTES),
    ("hermes.exe", CLI_EXE_BYTES),
    (
        "liblzma-5.dll",
        include_bytes!("../../../dlls/x86_64-pc-windows-msvc/liblzma-5.dll"),
    ),
    (
        "WebView2Loader.dll",
        include_bytes!("../../../dlls/x86_64-pc-windows-msvc/WebView2Loader.dll"),
    ),
];

/// Self-Contained Linux-Komponenten (ohne Windows-DLLs; systemweite WebKitGTK/GTK3-Libs via Distro/.deb).
#[cfg(not(windows))]
static DESKTOP_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_DESKTOP_EXE"));
#[cfg(not(windows))]
static CLI_EXE_BYTES: &[u8] = include_bytes!(env!("HERMES_CLI_EXE"));

#[cfg(not(windows))]
const EMBEDDED: &[(&str, &[u8])] = &[
    ("hermes-desktop", DESKTOP_EXE_BYTES),
    ("rusty-hermes-desktop", DESKTOP_EXE_BYTES),
    ("hermes-cli", CLI_EXE_BYTES),
    ("hermes", CLI_EXE_BYTES),
];

#[cfg(not(windows))]
const APP_ICON_PNG: &[u8] = include_bytes!("../../hermes-desktop/icons/128x128.png");

// Default-State-Bundle (default-state/) — von build.rs generiert.
include!(concat!(env!("OUT_DIR"), "/state_files.rs"));

/// Parsed installer CLI arguments.
pub(crate) struct InstallerArgs {
    pub remote_token: Option<String>,
    pub server: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub with_python: bool,
    pub with_node: bool,
    pub with_voice: bool,
    pub with_graphify: bool,
    pub with_wireshark: bool,
    pub with_ghidra: bool,
    pub no_extras: bool,
    #[allow(dead_code)]
    pub cli_mode: bool,
    #[allow(dead_code)]
    pub gui_mode: bool,
    pub show_version: bool,
}

/// Parses the flat flag list (`--remote-token`/`--server`/`--dir`/`--with-python`/`--with-node`/`--with-voice`/`--with-whisper`/`--with-graphify`/`--with-wireshark`/`--with-ghidra`/`--no-extras`/`--cli`/`--gui`/`--version`).
pub(crate) fn parse_args(args: &[String]) -> InstallerArgs {
    let mut remote_token = None;
    let mut remote_server = None;
    let mut install_dir_flag: Option<PathBuf> = None;
    let mut with_python = false;
    let mut with_node = false;
    let mut with_voice = false;
    let mut with_graphify = false;
    let mut with_wireshark = false;
    let mut with_ghidra = false;
    let mut no_extras = false;
    let mut cli_mode = false;
    let mut gui_mode = false;
    let mut show_version = false;

    let mut i = 1;
    while i < args.len() {
        if args[i] == "--remote-token" && i + 1 < args.len() {
            remote_token = Some(args[i + 1].clone());
            i += 1;
        } else if args[i] == "--server" && i + 1 < args.len() {
            remote_server = Some(args[i + 1].clone());
            i += 1;
        } else if args[i] == "--dir" && i + 1 < args.len() {
            install_dir_flag = Some(PathBuf::from(args[i + 1].clone()));
            i += 1;
        } else if args[i] == "--with-python" {
            with_python = true;
        } else if args[i] == "--with-node" {
            with_node = true;
        } else if args[i] == "--with-voice" || args[i] == "--with-whisper" {
            with_voice = true;
        } else if args[i] == "--with-graphify" {
            with_graphify = true;
        } else if args[i] == "--with-wireshark" {
            with_wireshark = true;
        } else if args[i] == "--with-ghidra" {
            with_ghidra = true;
        } else if args[i] == "--no-extras" {
            no_extras = true;
        } else if args[i] == "--cli" {
            cli_mode = true;
        } else if args[i] == "--gui" {
            gui_mode = true;
        } else if args[i] == "--version" || args[i] == "-V" {
            show_version = true;
        }
        i += 1;
    }

    InstallerArgs {
        remote_token,
        server: remote_server,
        install_dir: install_dir_flag,
        with_python,
        with_node,
        with_voice,
        with_graphify,
        with_wireshark,
        with_ghidra,
        no_extras,
        cli_mode,
        gui_mode,
        show_version,
    }
}

/// Target path for one embedded state file: `state.db` → the standard StateDb seed (hermes.db),
/// `plugins/*` next to the EXEs (the gateway scans `<exe_dir>\plugins`), everything else under
/// the state root.
pub(crate) fn state_dest(rel: &str, state_root: &Path, install_dir: &Path) -> PathBuf {
    if rel == "state.db" {
        state_root.join("hermes.db")
    } else if let Some(rest) = rel.strip_prefix("plugins/") {
        install_dir.join("plugins").join(rest)
    } else {
        state_root.join(rel)
    }
}

/// Bundled plugins, skills and capability-seed refresh on reinstall so new defaults ship with updates,
/// while user databases, profiles, AGENTS.md and SOUL.md stay untouched if already present.
pub(crate) fn should_overwrite_on_reinstall(rel: &str) -> bool {
    rel == "capability-seed.json"
        || rel.starts_with("plugins/")
        || rel.starts_with("skills/")
        || rel.starts_with("optional-mcps/")
}

/// Never ship user/agent artifacts, media, screenshots, or workspace outputs via installer.
pub(crate) fn should_skip_bundled_artifact(rel: &str) -> bool {
    rel.starts_with("artifacts/")
        || rel.starts_with("media/")
        || rel.starts_with("screenshots/")
        || rel.starts_with("workspace/")
        || rel.starts_with("backups/")
}

/// Entry point: either remote-support mode (--remote-token) or a local offline install into
/// %LOCALAPPDATA%\rusty-hermes\bin (or --dir).
/// Nativer Rusty Hermes Windows Setup Installer & Remote Client Launcher
pub(crate) struct InstallConfig {
    pub install_dir: PathBuf,
    pub create_shortcut: bool,
    pub with_python: bool,
    pub with_node: bool,
    pub with_voice: bool,
    pub with_graphify: bool,
    pub with_wireshark: bool,
    pub with_ghidra: bool,
    pub no_extras: bool,
    pub interactive_extras: bool,
}

pub(crate) struct InstallSummary {
    pub desktop_exe: PathBuf,
    pub total_bytes: u64,
    #[allow(dead_code)]
    pub state_written: u64,
}

pub(crate) fn desktop_bin_name() -> &'static str {
    if cfg!(windows) {
        "hermes-desktop.exe"
    } else {
        "hermes-desktop"
    }
}

pub(crate) fn cli_bin_name() -> &'static str {
    if cfg!(windows) {
        "hermes.exe"
    } else {
        "hermes"
    }
}

#[cfg(windows)]
pub(crate) fn default_install_dir() -> PathBuf {
    env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("rusty-hermes").join("bin"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\rusty-hermes\bin"))
}

#[cfg(not(windows))]
pub(crate) fn default_install_dir() -> PathBuf {
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("bin"))
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
}

#[cfg(windows)]
pub(crate) fn default_state_root() -> PathBuf {
    env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("rusty-hermes"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\rusty-hermes"))
}

#[cfg(not(windows))]
pub(crate) fn default_state_root() -> PathBuf {
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".hermes"))
        .unwrap_or_else(|| PathBuf::from("/tmp/.hermes"))
}

/// Strips Windows verbatim path prefixes (`\\?\C:\...` -> `C:\...`, `\\?\UNC\srv\share` -> `\\srv\share`)
/// so install paths written to `PATH`, `.lnk` shortcuts, and logs remain normal Win32 paths.
pub(crate) fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc_rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

fn canonicalize_install_dir(install_dir: PathBuf) -> Result<PathBuf> {
    let resolved = match install_dir.canonicalize() {
        Ok(p) => p,
        Err(_) => {
            let mut parent = install_dir.clone();
            let last = install_dir
                .file_name()
                .map(|n| n.to_os_string())
                .context("Installationspfad ohne Dateinamen?")?;
            if !parent.pop() {
                parent = PathBuf::from(".");
            }
            let base = parent.canonicalize().unwrap_or(parent);
            base.join(last)
        }
    };
    Ok(strip_windows_verbatim_prefix(resolved))
}

pub(crate) fn perform_install(
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) -> Result<InstallSummary> {
    let install_dir = canonicalize_install_dir(cfg.install_dir.clone())?;
    on_progress(
        5,
        &format!("✔ Erstelle Installationsverzeichnis: {}", install_dir.display()),
    );
    fs::create_dir_all(&install_dir).with_context(|| {
        format!(
            "Verzeichnis nicht anlegbar (Rechte?) — {}: ggf. als Administrator starten",
            install_dir.display()
        )
    })?;

    // ── 2. Eingebettete Komponenten ausliefern (Offline, keine Sidecar-Dateien) ─
    let mut total_bytes: u64 = 0;
    let total_files = EMBEDDED.len().max(1);
    for (idx, (name, source)) in EMBEDDED.iter().enumerate() {
        let dest = install_dir.join(name);
        #[cfg(unix)]
        if dest.exists() {
            // Unlink vor Neuschreiben verhindert ETXTBSY, falls ein altes Binary noch läuft.
            let _ = fs::remove_file(&dest);
        }
        if let Err(err) = fs::write(&dest, source) {
            if err.raw_os_error() == Some(32) {
                anyhow::bail!(
                    "Datei ist gerade gesperrt ({name} läuft noch) — bitte Rusty Hermes zuerst komplett schließen und erneut versuchen: {}",
                    dest.display()
                );
            }
            return Err(err).with_context(|| format!("Schreiben fehlgeschlagen: {}", dest.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("chmod +x fehlgeschlagen: {}", dest.display()))?;
        }
        let size = source.len();
        total_bytes += size as u64;
        let pct = 10 + (((idx + 1) * 55) / total_files) as u8;
        on_progress(
            pct,
            &format!(
                "✔ Kopiert (aus Installer): {}  [{:.1} MB]",
                name,
                size as f64 / 1_048_576.0
            ),
        );
    }

    // ── 3. Default-State ausliefern (Skills, Plugins, Config-Saat) ───────────
    let state_root = default_state_root();
    let mut state_written: u64 = 0;
    let mut state_failed: u64 = 0;
    for (rel, bytes) in EMBEDDED_STATE.iter().copied() {
        if should_skip_bundled_artifact(rel) {
            continue;
        }
        let dest = state_dest(rel, &state_root, &install_dir);
        if dest.exists() && !should_overwrite_on_reinstall(rel) {
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).ok();
        }
        if fs::write(&dest, bytes).is_ok() {
            state_written += 1;
        } else {
            state_failed += 1;
        }
    }
    let _ = fs::create_dir_all(state_root.join("profiles"));
    on_progress(
        78,
        &format!(
            "✔ Default-State bereitgestellt: {} Dateien (Skills, Plugins, Config) → {}",
            state_written,
            state_root.display()
        ),
    );
    if state_failed > 0 {
        on_progress(
            78,
            &format!(
                "⚠ {state_failed} Default-State-Dateien konnten nicht geschrieben werden (Zugriffsrechte/Antivirus?)."
            ),
        );
    }

    // ── 4. Optionale Analyse- & Laufzeit-Tools (Python, Node.js, Wireshark & Ghidra) ─
    setup_optional_tools(&state_root, &install_dir, cfg, on_progress);

    // ── 5. Desktop-Shortcut / .desktop Starter (best-effort) ────────────────
    let desktop_exe = install_dir.join(desktop_bin_name());
    if cfg.create_shortcut {
        match create_desktop_shortcut(&desktop_exe, &install_dir) {
            Ok(path) => on_progress(96, &format!("✔ Desktop-Verknüpfung: {}", path.display())),
            Err(e) => on_progress(96, &format!("⚠ Desktop-Verknüpfung übersprungen: {e}")),
        }
    }

    Ok(InstallSummary {
        desktop_exe,
        total_bytes,
        state_written,
    })
}

fn run_cli_install(cli: &InstallerArgs) -> Result<()> {
    println!("{}", "==========================================".cyan());
    println!(
        "{}",
        format!("   ☤ Rusty Hermes v{APP_VERSION} - Native Setup Installer ")
            .bold()
            .cyan()
    );
    println!("{}", "      (Self-Contained / Offline-fähig)     ".cyan());
    println!("{}", "==========================================".cyan());

    let default_dir = default_install_dir();
    let interactive_dir = cli.install_dir.is_none();
    let install_dir: PathBuf = match &cli.install_dir {
        Some(dir) => dir.clone(),
        None => {
            println!("\nWähle das Installationsverzeichnis (Enter = Standard):");
            println!("  {}", default_dir.to_string_lossy().yellow());
            print!("Pfad> ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            if io::stdin().lock().read_line(&mut line).is_err() || line.trim().is_empty() {
                default_dir
            } else {
                PathBuf::from(line.trim())
            }
        }
    };

    let cfg = InstallConfig {
        install_dir: install_dir.clone(),
        create_shortcut: true,
        with_python: cli.with_python,
        with_node: cli.with_node,
        with_voice: cli.with_voice,
        with_graphify: cli.with_graphify,
        with_wireshark: cli.with_wireshark,
        with_ghidra: cli.with_ghidra,
        no_extras: cli.no_extras,
        interactive_extras: interactive_dir,
    };

    let mut progress = |_pct: u8, msg: &str| {
        println!("{msg}");
    };
    let summary = perform_install(&cfg, &mut progress)?;

    println!();
    println!(
        "{} Bereitgestellt unter: {}  ({:.1} MB, offline vollständig)",
        "✔".green().bold(),
        summary.desktop_exe.parent().unwrap_or(&install_dir).display(),
        summary.total_bytes as f64 / 1_048_576.0
    );
    println!();
    println!("Starte die Anwendung über den Desktop-Shortcut oder direkt:");
    println!("  {}", summary.desktop_exe.to_string_lossy().yellow());
    println!(
        "CLI (im selben Verzeichnis): {} \"Hallo\"",
        summary
            .desktop_exe
            .parent()
            .unwrap_or(&install_dir)
            .join(cli_bin_name())
            .display()
    );
    #[cfg(unix)]
    {
        let installed_bin = summary.desktop_exe.parent().unwrap_or(&install_dir);
        let in_path = env::var("PATH")
            .ok()
            .is_some_and(|p| env::split_paths(&p).any(|entry| entry == installed_bin));
        if !in_path {
            println!(
                "ℹ PATH-Hinweis: Ergänze deine ~/.bashrc oder ~/.zshrc bei Bedarf um:\n  export PATH=\"{}:$PATH\"",
                installed_bin.display()
            );
        }
    }

    println!(
        "\n{}",
        "Installation erfolgreich abgeschlossen!".bold().green()
    );
    Ok(())
}

pub(crate) fn validate_remote_server_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || !trimmed.chars().all(|c| {
            c.is_ascii()
                && (c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        ':' | '/' | '.' | '-' | '_' | '~' | '[' | ']' | '?' | '=' | '%' | '+'
                    ))
        })
    {
        anyhow::bail!(
            "Ungültige Server-URL (nur druckbare ASCII RFC-3986-Zeichen erlaubt; Leerzeichen, Steuerzeichen, Unicode-Quotes und Metazeichen sind blockiert)"
        );
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        anyhow::bail!("Server-URL muss mit https:// (oder lokal http://) beginnen: {trimmed}");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        anyhow::bail!("Ungültige Autorität oder eingebettete Credentials in Server-URL: {trimmed}");
    }
    let host = authority
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| authority.split(':').next().unwrap_or(""))
        .to_ascii_lowercase();
    if host.is_empty() {
        anyhow::bail!("Fehlender Hostname in Server-URL: {trimmed}");
    }
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    let allow_http = env::var("HERMES_ALLOW_INSECURE_HTTP").is_ok_and(|v| v == "1" || v == "true");
    if !is_https && !is_loopback && !allow_http {
        anyhow::bail!(
            "Unverschlüsseltes http:// für Remote-Server '{host}' abgelehnt (https:// erforderlich oder HERMES_ALLOW_INSECURE_HTTP=1 setzen)"
        );
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_remote_token(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        anyhow::bail!("Ungültiges Remote-Token (erlaubt sind nur A-Z, a-z, 0-9, _ . -)");
    }
    Ok(trimmed.to_string())
}

pub(crate) fn escape_ps_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

fn sanitize_desktop_field(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
        .collect()
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // ── Remote Support Mode ──────────────────────────────────────────────────
    let cli = parse_args(&args);

    if cli.show_version {
        println!("rusty-hermes-installer v{APP_VERSION}");
        return Ok(());
    }

    if let Some(raw_token) = cli.remote_token {
        let token = validate_remote_token(&raw_token)?;
        let raw_server = cli.server.unwrap_or_else(|| "http://127.0.0.1:8808".to_string());
        let server = validate_remote_server_url(&raw_server)?;
        println!(
            "{}",
            "=================================================".cyan()
        );
        println!(
            "{}",
            "   ☤ Rusty Hermes - Remote Support Client       "
                .bold()
                .yellow()
        );
        println!(
            "{}",
            "=================================================".cyan()
        );
        println!("Server: {}", server.green());
        println!("Token:  {}", token.cyan());
        println!("\nStarte sichere Remote-Session mit Not-Aus Stop-Knopf...\n");

        #[cfg(windows)]
        {
            // Force TLS 1.2 so Invoke-RestMethod works on older Windows defaults.
            // Pass server & token strictly via environment variables (never interpolated into -Command).
            let cmd = "& { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                 $srv = $env:HERMES_REMOTE_SERVER; $tok = $env:HERMES_REMOTE_TOKEN; \
                 if (-not $srv -or -not $tok) { throw 'Fehlende Remote-Parameter' }; \
                 $u = $srv + '/api/remote/client.ps1'; \
                 $body = (Invoke-WebRequest -Uri $u -UseBasicParsing).Content; \
                 if (-not $body) { throw 'Leeres Remote-Client-Skript' }; \
                 iex $body; Connect-Hermes -Token $tok -Server $srv }";

            let _ = spawn_silent_command("powershell")
                .env("HERMES_REMOTE_SERVER", &server)
                .env("HERMES_REMOTE_TOKEN", &token)
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd])
                .status();
        }
        #[cfg(not(windows))]
        {
            let cmd = "$srv = $env:HERMES_REMOTE_SERVER; $tok = $env:HERMES_REMOTE_TOKEN; \
                 if (-not $srv -or -not $tok) { throw 'Fehlende Remote-Parameter' }; \
                 $u = $srv + '/api/remote/client.ps1'; \
                 $body = (Invoke-WebRequest -Uri $u -UseBasicParsing).Content; \
                 if (-not $body) { throw 'Leeres Remote-Client-Skript' }; \
                 iex $body; Connect-Hermes -Token $tok -Server $srv";
            match Command::new("pwsh")
                .env("HERMES_REMOTE_SERVER", &server)
                .env("HERMES_REMOTE_TOKEN", &token)
                .args(["-NoProfile", "-Command", cmd])
                .status()
            {
                Ok(_) => {}
                Err(_) => {
                    println!(
                        "⚠ Remote-Support-Skript benötigt PowerShell (pwsh). Verbinde alternativ über `{}` oder die Web-UI.",
                        cli_bin_name()
                    );
                }
            }
        }

        return Ok(());
    }

    #[cfg(windows)]
    {
        let auto_gui = !cli.cli_mode
            && cli.install_dir.is_none()
            && !cli.with_python
            && !cli.with_node
            && !cli.with_voice
            && !cli.with_graphify
            && !cli.with_wireshark
            && !cli.with_ghidra
            && !cli.no_extras;
        if cli.gui_mode || auto_gui {
            return gui::run_gui_installer(&default_install_dir(), &default_state_root());
        }
    }

    run_cli_install(&cli)
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn render_linux_desktop_entry(
    target: &Path,
    working_dir: &Path,
    icon_name_or_path: &str,
) -> String {
    let exec_path = sanitize_desktop_field(&target.display().to_string())
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let work_path = sanitize_desktop_field(&working_dir.display().to_string());
    let icon_clean = sanitize_desktop_field(icon_name_or_path);
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Rusty Hermes\n\
         Comment=Rusty Hermes AI Coding Agent\n\
         Exec=\"{exec_path}\" %U\n\
         Path={work_path}\n\
         Icon={icon_clean}\n\
         Terminal=false\n\
         Categories=Development;Utility;\n\
         StartupWMClass=hermes-desktop\n"
    )
}

/// Locate the user's Desktop folder; falls back to the COM Known Folder when USERPROFILE/Desktop is missing.
/// Desktop-Verzeichnis ermitteln (USERPROFILE/Desktop, Fallback: COM Known Folder).
#[cfg(windows)]
fn desktop_dir() -> Option<PathBuf> {
    if let Ok(up) = env::var("USERPROFILE") {
        let d = PathBuf::from(up).join("Desktop");
        if d.is_dir() {
            return Some(d);
        }
    }
    // Fallback: Known Folder via COM (robuster als USERPROFILE/Desktop).
    let script = "([WScript.Shell]::New()).SpecialFolders('Desktop')";
    spawn_silent_command("powershell")
        .args(["-NoProfile", "-Command", script])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.is_dir())
}

/// Create "Rusty Hermes.lnk" on the desktop via a PowerShell/COM script; best-effort, caller reports errors.
/// Legt per PowerShell/COM eine .lnk-Verknüpfung auf dem Desktop an (best-effort).
#[cfg(windows)]
fn create_desktop_shortcut(target: &Path, working_dir: &Path) -> Result<PathBuf> {
    let desktop = desktop_dir().context("Desktop-Verzeichnis nicht gefunden")?;

    let lnk = desktop.join("Rusty Hermes.lnk");
    let esc = |p: &Path| escape_ps_single_quoted(&p.display().to_string());
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell;\
         $s = $ws.CreateShortcut('{}');\
         $s.TargetPath = '{}';\
         $s.WorkingDirectory = '{}';\
         $s.Description = 'Rusty Hermes Desktop App';\
         $s.Save()",
        esc(&lnk),
        esc(target),
        esc(working_dir)
    );
    let out = spawn_silent_command("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .context("PowerShell nicht verfügbar")?;
    if !out.status.success() {
        anyhow::bail!(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(lnk)
}

#[cfg(not(windows))]
fn xdg_data_home() -> Result<PathBuf> {
    if let Ok(xdg) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .context("HOME/XDG_DATA_HOME nicht gesetzt")?;
    Ok(PathBuf::from(home).join(".local").join("share"))
}

#[cfg(not(windows))]
fn create_desktop_shortcut(target: &Path, working_dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let data_home = xdg_data_home()?;
    let icons_dir = data_home
        .join("icons")
        .join("hicolor")
        .join("128x128")
        .join("apps");
    fs::create_dir_all(&icons_dir)?;
    let icon_path = icons_dir.join("rusty-hermes.png");
    let _ = fs::write(&icon_path, APP_ICON_PNG);

    let apps_dir = data_home.join("applications");
    fs::create_dir_all(&apps_dir)?;
    let desktop_file = apps_dir.join("rusty-hermes.desktop");
    let entry = render_linux_desktop_entry(target, working_dir, "rusty-hermes");
    fs::write(&desktop_file, &entry)?;
    fs::set_permissions(&desktop_file, fs::Permissions::from_mode(0o755))?;

    if let Ok(home) = env::var("HOME") {
        let user_desktop = PathBuf::from(home).join("Desktop");
        if user_desktop.is_dir() {
            let desktop_copy = user_desktop.join("rusty-hermes.desktop");
            if fs::write(&desktop_copy, &entry).is_ok() {
                let _ = fs::set_permissions(&desktop_copy, fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(desktop_file)
}

#[cfg(windows)]
pub(crate) fn detect_tshark() -> Option<PathBuf> {
    for candidate in [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(out) = Command::new("where").arg("tshark.exe").output()
        && out.status.success()
    {
        let first = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !first.is_empty() {
            return Some(PathBuf::from(first));
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn detect_ghidra_dir(state_root: &Path) -> Option<PathBuf> {
    let is_ghidra_home = |p: &Path| p.join("ghidraRun.bat").is_file() || p.join("ghidraRun").is_file();

    if let Ok(env_dir) = env::var("GHIDRA_INSTALL_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_ghidra_home(&p) {
                return Some(p);
            }
        }
    }

    let mut search_roots: Vec<PathBuf> = vec![state_root.join("tools")];
    if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
        let lad = PathBuf::from(local_app_data);
        search_roots.push(lad.join("Programs").join("ghidra"));
        search_roots.push(lad.join("Programs"));
    }
    if let Ok(user_profile) = env::var("USERPROFILE") {
        let up = PathBuf::from(user_profile);
        search_roots.push(up.join("ghidra"));
        search_roots.push(up.join("tools"));
    }
    search_roots.push(PathBuf::from(r"C:\Program Files\ghidra"));
    search_roots.push(PathBuf::from(r"C:\Program Files"));
    search_roots.push(PathBuf::from(r"C:\"));

    for root in &search_roots {
        if is_ghidra_home(root) {
            return Some(root.clone());
        }
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("ghidra"))
                    && is_ghidra_home(&p)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn which_unix(bin: &str) -> Option<PathBuf> {
    Command::new("which")
        .arg(bin)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .filter(|p| p.is_file())
}

#[cfg(not(windows))]
pub(crate) fn detect_tshark() -> Option<PathBuf> {
    for candidate in ["/usr/bin/tshark", "/usr/local/bin/tshark"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    which_unix("tshark")
}

#[cfg(not(windows))]
pub(crate) fn detect_ghidra_dir(state_root: &Path) -> Option<PathBuf> {
    if let Ok(env_dir) = env::var("GHIDRA_INSTALL_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if p.join("ghidraRun").is_file() {
            return Some(p);
        }
    }
    let tools_dir = state_root.join("tools");
    let home_tools = env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join("tools"));
    let mut roots: Vec<PathBuf> = vec![tools_dir, PathBuf::from("/opt")];
    if let Some(ht) = home_tools {
        roots.push(ht);
    }
    for root in roots {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("ghidra"))
                    && p.join("ghidraRun").is_file()
                {
                    return Some(p);
                }
            }
        }
    }
    if let Some(g) = which_unix("ghidraRun") {
        return g.parent().map(|p| p.to_path_buf());
    }
    None
}

fn ask_yes_no(prompt: &str) -> bool {
    print!("{prompt} [j/N]: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(
        line.trim().to_lowercase().as_str(),
        "j" | "ja" | "y" | "yes"
    )
}

#[cfg(windows)]
fn run_winget_install(id: &str, label: &str, on_progress: &mut dyn FnMut(u8, &str)) -> bool {
    on_progress(84, &format!("⏳ Installiere {label} via winget ({id})..."));
    let status = spawn_silent_command("winget")
        .args([
            "install",
            "-e",
            "--id",
            id,
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .stdin(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => {
            on_progress(88, &format!("✔ {label} installiert."));
            true
        }
        Ok(s) => {
            on_progress(88, &format!("⚠ winget für {label} beendet mit Status {s}."));
            false
        }
        Err(e) => {
            on_progress(
                88,
                &format!("⚠ winget nicht verfügbar ({e}): bitte {label} manuell installieren."),
            );
            false
        }
    }
}

#[cfg(windows)]
fn install_ghidra_bundle(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let java_ok = spawn_silent_command("where")
        .arg("java.exe")
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    if !java_ok {
        let _ = run_winget_install("EclipseAdoptium.Temurin.21.JDK", "Eclipse Temurin JDK 21", on_progress);
    } else {
        on_progress(89, "✔ Java Runtime bereits vorhanden.");
    }
    let tools_dir = state_root.join("tools");
    let _ = fs::create_dir_all(&tools_dir);
    let ps_dir = escape_ps_single_quoted(&tools_dir.to_string_lossy());
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest' -Headers @{{'User-Agent'='RustyHermesInstaller'}}; \
         $asset = $rel.assets | Where-Object {{ $_.name -match '^ghidra_[0-9A-Za-z._-]+\\.zip$' }} | Select-Object -First 1; \
         if (-not $asset) {{ throw 'Kein gueltiges Ghidra-Release-ZIP gefunden' }}; \
         if ($asset.browser_download_url -notlike 'https://github.com/NationalSecurityAgency/ghidra/releases/download/*') {{ \
             throw ('Unerwartete Download-Quelle: ' + $asset.browser_download_url) \
         }}; \
         $leaf = Split-Path -Leaf $asset.name; \
         if ($leaf -ne $asset.name -or $leaf -match '\\.\\.') {{ throw 'Unsicherer Archivname' }}; \
         $tmpDir = Join-Path $env:TEMP ('hermes-ghidra-' + [guid]::NewGuid().ToString('N')); \
         New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null; \
         $zip = Join-Path $tmpDir $leaf; \
         try {{ \
             Write-Host ('Lade ' + $leaf + ' herunter...'); \
             Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip; \
             if ($rel.body -match 'SHA-256[^0-9A-Fa-f]*([0-9A-Fa-f]{{64}})') {{ \
                 $expected = $Matches[1].ToLower(); \
                 $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower(); \
                 if ($actual -ne $expected) {{ throw ('Ghidra SHA-256 Pruefung fehlgeschlagen: ' + $actual + ' != ' + $expected) }} \
             }} else {{ \
                 throw 'Keine SHA-256-Pruefsumme im Ghidra-Release gefunden (Fail-Closed)' \
             }}; \
             Expand-Archive -Path $zip -DestinationPath '{ps_dir}' -Force; \
         }} finally {{ \
             Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue; \
         }}; \
         $gdir = Get-ChildItem '{ps_dir}' -Directory -Filter 'ghidra*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; \
         if ($gdir) {{ [Environment]::SetEnvironmentVariable('GHIDRA_INSTALL_DIR', $gdir.FullName, 'User'); Write-Host ('GHIDRA_INSTALL_DIR=' + $gdir.FullName) }}"
    );
    on_progress(
        90,
        &format!(
            "⏳ Lade aktuelles Ghidra Release herunter & entpacke nach {}...",
            tools_dir.display()
        ),
    );
    match spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => on_progress(94, "✔ Ghidra eingerichtet (GHIDRA_INSTALL_DIR gesetzt)."),
        Ok(s) => on_progress(94, &format!("⚠ Ghidra-Einrichtung beendet mit Status {s}.")),
        Err(e) => on_progress(94, &format!("⚠ Ghidra-Download fehlgeschlagen: {e}")),
    }
}

fn probe_binary_version(candidate: &Path) -> Option<String> {
    if !candidate.is_file() {
        return None;
    }
    let s_lower = candidate.to_string_lossy().to_ascii_lowercase();
    if s_lower.contains(r"\windowsapps\") {
        return None;
    }
    let mut cmd = Command::new(candidate);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let ver = if !stdout.is_empty() { stdout } else { stderr };
        if !ver.is_empty() {
            return Some(ver);
        }
    }
    None
}

fn check_python_candidate(candidate: &Path) -> Option<(PathBuf, String)> {
    let ver = probe_binary_version(candidate)?;
    if ver.starts_with("Python 3") {
        Some((candidate.to_path_buf(), ver))
    } else {
        None
    }
}

/// Validates `node --version` output and returns the first trimmed version line (e.g. `"v22.14.0"`).
pub(crate) fn parse_node_version_output(raw: &str) -> Option<String> {
    let line = raw.lines().map(str::trim).find(|s| !s.is_empty())?;
    let rest = line.strip_prefix('v')?;
    if rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && !rest.contains(char::is_whitespace)
    {
        Some(line.to_string())
    } else {
        None
    }
}

fn check_node_candidate(candidate: &Path) -> Option<(PathBuf, String)> {
    let raw = probe_binary_version(candidate)?;
    let ver = parse_node_version_output(&raw)?;
    Some((candidate.to_path_buf(), ver))
}

#[cfg(windows)]
fn windows_where_paths(bin: &str) -> Vec<PathBuf> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new("where");
    cmd.arg(bin).creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut out_paths = Vec::new();
    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                out_paths.push(PathBuf::from(trimmed));
            }
        }
    }
    out_paths
}

#[cfg(windows)]
pub(crate) fn detect_python() -> Option<(PathBuf, String)> {
    let mut candidates = windows_where_paths("python.exe");
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let progs = PathBuf::from(&local_app).join("Programs").join("Python");
        if let Ok(entries) = fs::read_dir(&progs) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                candidates.push(d.join("python.exe"));
            }
        }
        candidates.push(
            PathBuf::from(&local_app)
                .join("rusty-hermes")
                .join("tools")
                .join("python")
                .join("python.exe"),
        );
    }
    for root in [r"C:\Program Files", r"C:\"] {
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("python3"))
                {
                    candidates.push(p.join("python.exe"));
                }
            }
        }
    }
    for c in candidates {
        if let Some(found) = check_python_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn detect_python() -> Option<(PathBuf, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for bin in ["python3", "python"] {
        if let Some(p) = which_unix(bin) {
            candidates.push(p);
        }
    }
    for fixed in ["/usr/bin/python3", "/usr/local/bin/python3"] {
        candidates.push(PathBuf::from(fixed));
    }
    for c in candidates {
        if let Some(found) = check_python_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn detect_node(state_root: &Path) -> Option<(PathBuf, String)> {
    let mut candidates = windows_where_paths("node.exe");
    candidates.push(state_root.join("tools").join("nodejs").join("node.exe"));
    candidates.push(PathBuf::from(r"C:\Program Files\nodejs\node.exe"));
    candidates.push(PathBuf::from(r"C:\Program Files (x86)\nodejs\node.exe"));
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let la = PathBuf::from(local_app);
        candidates.push(la.join("Programs").join("nodejs").join("node.exe"));
        candidates.push(la.join("rusty-hermes").join("tools").join("nodejs").join("node.exe"));
    }
    if let Ok(nvm_sym) = env::var("NVM_SYMLINK") {
        let trimmed = nvm_sym.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed).join("node.exe"));
        }
    }
    if let Ok(up) = env::var("USERPROFILE") {
        candidates.push(PathBuf::from(up).join(".volta").join("bin").join("node.exe"));
    }
    for c in candidates {
        if let Some(found) = check_node_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn detect_node(state_root: &Path) -> Option<(PathBuf, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = which_unix("node") {
        candidates.push(p);
    }
    candidates.push(
        state_root
            .join("tools")
            .join("nodejs")
            .join("bin")
            .join("node"),
    );
    for fixed in ["/usr/bin/node", "/usr/local/bin/node"] {
        candidates.push(PathBuf::from(fixed));
    }
    if let Ok(home) = env::var("HOME") {
        let home_dir = PathBuf::from(home);
        candidates.push(home_dir.join(".volta").join("bin").join("node"));
        candidates.push(
            home_dir
                .join(".fnm")
                .join("aliases")
                .join("default")
                .join("bin")
                .join("node"),
        );
        let nvm_versions = home_dir.join(".nvm").join("versions").join("node");
        if let Ok(entries) = fs::read_dir(&nvm_versions) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            dirs.reverse();
            for d in dirs {
                candidates.push(d.join("bin").join("node"));
            }
        }
    }
    for c in candidates {
        if let Some(found) = check_node_candidate(&c) {
            return Some(found);
        }
    }
    None
}

#[cfg(windows)]
fn prepend_dirs_to_current_process_path(dirs: &[PathBuf]) {
    if dirs.is_empty() {
        return;
    }
    let current = env::var("PATH").unwrap_or_default();
    let existing_lower: Vec<String> = current
        .split(';')
        .map(|s| s.trim().trim_end_matches('\\').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut additions: Vec<String> = Vec::new();
    for dir in dirs {
        let s = dir.to_string_lossy().trim().to_string();
        let norm = s.trim_end_matches('\\').to_ascii_lowercase();
        if !norm.is_empty()
            && !existing_lower.contains(&norm)
            && !additions
                .iter()
                .any(|x| x.trim_end_matches('\\').eq_ignore_ascii_case(&norm))
        {
            additions.push(s);
        }
    }
    if !additions.is_empty() {
        let joined = additions.join(";");
        let new_path = if current.is_empty() {
            joined
        } else {
            format!("{joined};{current}")
        };
        // SAFETY: Aktualisiert PATH nur für den eigenen Installer-Prozess & gestartete Kindprozesse.
        unsafe {
            env::set_var("PATH", new_path);
        }
    }
}

#[cfg(windows)]
fn prepend_dirs_to_user_path(dirs: &[PathBuf]) {
    if dirs.is_empty() {
        return;
    }
    prepend_dirs_to_current_process_path(dirs);
    let array_items: Vec<String> = dirs
        .iter()
        .map(|d| format!("'{}'", escape_ps_single_quoted(&d.to_string_lossy())))
        .collect();
    let script = format!(
        "$u = [Environment]::GetEnvironmentVariable('Path', 'User'); \
         if (-not $u) {{ $u = '' }}; \
         $parts = $u -split ';' | Where-Object {{ $_ -ne '' }}; \
         $changed = $false; \
         foreach ($add in @({})) {{ \
             if (-not ($parts | Where-Object {{ $_.TrimEnd('\\') -ieq $add.TrimEnd('\\') }})) {{ \
                 $parts = @($add) + $parts; $changed = $true; \
             }} \
         }}; \
         if ($changed) {{ [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User') }}",
        array_items.join(", ")
    );
    let _ = spawn_silent_command("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .status();
}

#[cfg(windows)]
fn probe_npm_version(node_dir: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let node_exe = node_dir.join("node.exe");
    let npm_cli = node_dir
        .join("node_modules")
        .join("npm")
        .join("bin")
        .join("npm-cli.js");
    if node_exe.is_file() && npm_cli.is_file() {
        let mut cmd = Command::new(&node_exe);
        cmd.arg(&npm_cli)
            .arg("--version")
            .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                return Some(ver);
            }
        }
    }
    if node_dir.join("npm.cmd").is_file() {
        return Some("npm.cmd".to_string());
    }
    None
}

#[cfg(windows)]
fn ensure_python_on_user_path(python_exe: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(py_dir) = python_exe.parent() else {
        return;
    };
    let scripts_dir = py_dir.join("Scripts");
    prepend_dirs_to_user_path(&[py_dir.to_path_buf(), scripts_dir.clone()]);
    let has_pip = scripts_dir.join("pip.exe").is_file() || scripts_dir.join("pip3.exe").is_file();
    let label = if has_pip {
        "Python & pip im User-PATH registriert"
    } else {
        "Python- & Scripts-Pfad im User-PATH registriert"
    };
    on_progress(81, &format!("✔ {label}: {}", py_dir.display()));
}

#[cfg(windows)]
fn ensure_node_on_user_path(node_exe: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(node_dir) = node_exe.parent() else {
        return;
    };
    let mut dirs = vec![node_dir.to_path_buf()];
    if let Ok(appdata) = env::var("APPDATA") {
        let trimmed = appdata.trim();
        if !trimmed.is_empty() {
            let npm_global = PathBuf::from(trimmed).join("npm");
            let _ = fs::create_dir_all(&npm_global);
            dirs.push(npm_global);
        }
    }
    prepend_dirs_to_user_path(&dirs);
    let npm_hint = match probe_npm_version(node_dir) {
        Some(v) => format!("Node.js & npm ({v}) im User-PATH registriert"),
        None => "Node.js/npm-Pfad im User-PATH registriert".to_string(),
    };
    on_progress(85, &format!("✔ {npm_hint}: {}", node_dir.display()));
}

#[cfg(windows)]
fn install_python_for_console(on_progress: &mut dyn FnMut(u8, &str)) {
    if detect_python().is_none() {
        let _ = run_winget_install(
            "Python.Python.3.14",
            "Python 3.14 (Konsole & Plugins)",
            on_progress,
        );
    }
    if detect_python().is_none() {
        on_progress(
            81,
            "⏳ Lade offiziellen Python 3.14.10 Installer (python.org) herunter...",
        );
        let script = "$ErrorActionPreference = 'Stop'; \
                      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                      $exe = Join-Path $env:TEMP 'python-3.14.10-amd64.exe'; \
                      Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.14.10/python-3.14.10-amd64.exe' -OutFile $exe; \
                      $sig = Get-AuthenticodeSignature -FilePath $exe; \
                      if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') { \
                          Remove-Item $exe -Force -ErrorAction SilentlyContinue; \
                          throw 'Python installer Authenticode signature verification failed'; \
                      }; \
                      Start-Process -FilePath $exe -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_pip=1' -Wait; \
                      Remove-Item $exe -Force -ErrorAction SilentlyContinue";
        let _ = spawn_silent_command("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
            .stdin(std::process::Stdio::null())
            .status();
    }
    if let Some((py_exe, ver)) = detect_python() {
        ensure_python_on_user_path(&py_exe, on_progress);
        on_progress(
            81,
            &format!("✔ Python für Konsole bereit: {ver} ({})", py_exe.display()),
        );
    } else {
        on_progress(
            81,
            "⚠ Python konnte nicht automatisch installiert werden (bitte Python 3 manuell installieren).",
        );
    }
}

#[cfg(windows)]
fn install_node_for_console(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    if detect_node(state_root).is_none() {
        let _ = run_winget_install(
            "OpenJS.NodeJS.LTS",
            "Node.js LTS (npm/npx)",
            on_progress,
        );
    }
    if detect_node(state_root).is_none() {
        let dest = state_root.join("tools").join("nodejs");
        let ps_dest = escape_ps_single_quoted(&dest.to_string_lossy());
        on_progress(
            85,
            &format!(
                "⏳ Lade portables Node.js LTS (nodejs.org) nach {}...",
                dest.display()
            ),
        );
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
             $ver = 'v26.13.1'; \
             try {{ \
                 $rel = Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json' -Headers @{{'User-Agent'='RustyHermesInstaller'}}; \
                 $lts = $rel | Where-Object {{ $_.lts -and $_.lts -ne $false }} | Select-Object -First 1; \
                 if ($lts -and $lts.version -and ([string]$lts.version -match '^v\\d+\\.\\d+\\.\\d+$')) {{ $ver = [string]$lts.version }} \
             }} catch {{}}; \
             $zip = Join-Path $env:TEMP ('node-' + $ver + '-win-x64.zip'); \
             $tmp = Join-Path $env:TEMP ('hermes-node-' + [guid]::NewGuid().ToString('N')); \
             $dest = '{ps_dest}'; \
             try {{ \
                 $archiveName = 'node-' + $ver + '-win-x64.zip'; \
                 Write-Host ('Lade ' + $archiveName + ' & SHASUMS256.txt herunter...'); \
                 $sums = (Invoke-WebRequest -Uri ('https://nodejs.org/dist/' + $ver + '/SHASUMS256.txt') -UseBasicParsing).Content; \
                 $expectedLine = ($sums -split '\\r?\\n') | Where-Object {{ $_ -match ('^([0-9a-fA-F]{{64}})\\s+\\*?' + [regex]::Escape($archiveName) + '\\s*$') }} | Select-Object -First 1; \
                 if (-not $expectedLine) {{ throw ('SHA-256 Eintrag fehlt fuer ' + $archiveName) }}; \
                 $expectedHash = ($expectedLine -split '\\s+')[0].Trim().ToLower(); \
                 Invoke-WebRequest -Uri ('https://nodejs.org/dist/' + $ver + '/' + $archiveName) -OutFile $zip; \
                 $actualHash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower(); \
                 if ($actualHash -ne $expectedHash) {{ throw ('Node.js SHA-256 Pruefung fehlgeschlagen: ' + $actualHash + ' != ' + $expectedHash) }}; \
                 Expand-Archive -Path $zip -DestinationPath $tmp -Force; \
                 $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1; \
                 if (-not $inner) {{ throw 'Entpacktes Node.js-Verzeichnis fehlt' }}; \
                 $parent = Split-Path -Parent $dest; \
                 if ($parent) {{ New-Item -ItemType Directory -Path $parent -Force | Out-Null }}; \
                 if (Test-Path $dest) {{ Remove-Item -Path $dest -Recurse -Force }}; \
                 Move-Item -Path $inner.FullName -Destination $dest -Force; \
             }} finally {{ \
                 Remove-Item $zip -Force -ErrorAction SilentlyContinue; \
                 Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue; \
             }}"
        );
        let _ = spawn_silent_command("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .status();
    }
    if let Some((node_exe, ver)) = detect_node(state_root) {
        ensure_node_on_user_path(&node_exe, on_progress);
        on_progress(
            86,
            &format!("✔ Node.js für Konsole & MCP bereit: {ver} ({})", node_exe.display()),
        );
    } else {
        on_progress(
            86,
            "⚠ Node.js konnte nicht automatisch installiert werden (bitte Node.js LTS von nodejs.org installieren).",
        );
    }
}

pub(crate) fn voice_venv_dir(state_root: &Path) -> PathBuf {
    state_root.join("venv")
}

pub(crate) fn voice_venv_python(state_root: &Path) -> PathBuf {
    let vdir = voice_venv_dir(state_root);
    if cfg!(windows) {
        vdir.join("Scripts").join("python.exe")
    } else {
        vdir.join("bin").join("python3")
    }
}

fn resolve_win_system_tool(program: &std::ffi::OsStr) -> PathBuf {
    let raw = program.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    let sys_root = env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let sys32 = PathBuf::from(sys_root).join("System32");
    let candidate = match lower.as_str() {
        "powershell" | "powershell.exe" => sys32.join("WindowsPowerShell").join("v1.0").join("powershell.exe"),
        "where" | "where.exe" => sys32.join("where.exe"),
        "cmd" | "cmd.exe" => sys32.join("cmd.exe"),
        _ => return PathBuf::from(program),
    };
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from(program)
    }
}

fn spawn_silent_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let resolved = resolve_win_system_tool(program.as_ref());
        let mut cmd = Command::new(resolved);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

pub(crate) fn detect_voice_venv(state_root: &Path) -> Option<PathBuf> {
    let py = voice_venv_python(state_root);
    if !py.is_file() {
        return None;
    }
    let ok = spawn_silent_command(&py)
        .args(["-c", "import faster_whisper, edge_tts"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok { Some(py) } else { None }
}

pub(crate) fn graphify_venv_bin(state_root: &Path) -> PathBuf {
    let vdir = voice_venv_dir(state_root);
    if cfg!(windows) {
        vdir.join("Scripts").join("graphify.exe")
    } else {
        vdir.join("bin").join("graphify")
    }
}

pub(crate) fn detect_graphify(state_root: &Path) -> Option<PathBuf> {
    let venv_bin = graphify_venv_bin(state_root);
    if venv_bin.is_file() {
        return Some(venv_bin);
    }
    #[cfg(windows)]
    {
        for p in windows_where_paths("graphify.exe") {
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        which_unix("graphify")
    }
}

fn ensure_hermes_venv(
    state_root: &Path,
    feature_label: &str,
    on_progress: &mut dyn FnMut(u8, &str),
) -> Option<PathBuf> {
    let py_exe = if let Some((exe, _)) = detect_python() {
        exe
    } else {
        #[cfg(windows)]
        {
            install_python_for_console(on_progress);
            match detect_python() {
                Some((exe, _)) => exe,
                None => {
                    on_progress(
                        83,
                        &format!("⚠ {feature_label} übersprungen (kein Python 3 verfügbar)."),
                    );
                    return None;
                }
            }
        }
        #[cfg(not(windows))]
        {
            let hint = linux_pkg_install_hint("python3 python3-pip python3-venv", "python3 python3-pip", "python python-pip");
            on_progress(
                83,
                &format!("⚠ {feature_label} übersprungen (Python 3 fehlt). Paket-Befehl:\n  {hint}"),
            );
            return None;
        }
    };

    let vdir = voice_venv_dir(state_root);
    let venv_py = voice_venv_python(state_root);
    if !venv_py.is_file() {
        on_progress(
            82,
            &format!("⏳ Erstelle Python-Umgebung (venv) in {}...", vdir.display()),
        );
        let mk = spawn_silent_command(&py_exe)
            .args(["-m", "venv"])
            .arg(&vdir)
            .stdin(std::process::Stdio::null())
            .output();
        match mk {
            Ok(out) if out.status.success() && venv_py.is_file() => {
                on_progress(82, "✔ Hermes-venv erstellt.");
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                on_progress(
                    83,
                    &format!("⚠ python -m venv fehlgeschlagen (ggf. python3-venv installieren): {err}"),
                );
                return None;
            }
            Err(e) => {
                on_progress(83, &format!("⚠ venv konnte nicht gestartet werden: {e}"));
                return None;
            }
        }
    }
    let _ = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "pip",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Some(venv_py)
}

fn install_voice_venv(state_root: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let Some(venv_py) = ensure_hermes_venv(state_root, "Sprachpaket", on_progress) else {
        return;
    };

    on_progress(
        83,
        "⏳ Installiere Whisper (faster-whisper) & Edge-TTS in Hermes-venv...",
    );
    let pip_core = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "faster-whisper",
            "edge-tts",
        ])
        .status();
    match pip_core {
        Ok(st) if st.success() => {
            on_progress(83, "✔ faster-whisper & edge-tts im Hermes-venv installiert.");
        }
        Ok(st) => {
            on_progress(
                83,
                &format!("⚠ faster-whisper / edge-tts Installation beendet mit Status {st} (Internet erforderlich)."),
            );
            return;
        }
        Err(e) => {
            on_progress(83, &format!("⚠ pip-Aufruf fehlgeschlagen: {e}"));
            return;
        }
    }

    // Best-effort Offline-TTS via Piper (falls ein Wheel für das Plattform/Python-ABI existiert)
    on_progress(84, "⏳ Prüfe optionales Offline-TTS (piper-tts)...");
    let piper_ok = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "piper-tts",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if piper_ok {
        on_progress(84, "✔ piper-tts im Hermes-venv installiert.");
    }

    // Whisper base-Modell vorab laden
    let whisper_root = state_root.join("models").join("whisper");
    let _ = fs::create_dir_all(&whisper_root);
    if !whisper_root.join("models--Systran--faster-whisper-base").exists() {
        on_progress(84, "⏳ Lade Whisper 'base'-Sprachmodell offline vor...");
        let dl = spawn_silent_command(&venv_py)
            .args([
                "-c",
                "import sys; from faster_whisper import WhisperModel; WhisperModel('base', device='cpu', compute_type='int8', download_root=sys.argv[1])",
            ])
            .arg(&whisper_root)
            .output();
        match dl {
            Ok(out) if out.status.success() => {
                on_progress(84, &format!("✔ Whisper 'base'-Modell bereit in {}", whisper_root.display()));
            }
            _ => {
                on_progress(84, "ℹ Whisper 'base'-Modell wird beim ersten Mikrofon-Start automatisch geladen.");
            }
        }
    } else {
        on_progress(84, "✔ Whisper 'base'-Modell bereits vorhanden.");
    }

    // Deutsche Offline-Piper-Stimme best-effort herunterladen (falls piper-tts aktiv ist)
    let has_piper_pkg = piper_ok
        || spawn_silent_command(&venv_py)
            .args(["-c", "import piper"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if has_piper_pkg {
        let voices_dir = state_root.join("voices");
        let _ = fs::create_dir_all(&voices_dir);
        let dl_py = "import hashlib, json, os, sys, urllib.request; \
                     expected = sys.argv[3].strip().lower(); \
                     req = urllib.request.Request(sys.argv[1], headers={'User-Agent': 'RustyHermesInstaller'}); \
                     tmp = sys.argv[2] + '.part'; \
                     h = hashlib.sha256(); \
                     total = 0; \
                     with urllib.request.urlopen(req, timeout=45) as r, open(tmp, 'wb') as f: \
                         while True: \
                             chunk = r.read(65536); \
                             if not chunk: break; \
                             h.update(chunk); \
                             f.write(chunk); \
                             total += len(chunk); \
                     if total == 0: \
                         os.remove(tmp); sys.exit('Empty download'); \
                     actual = h.hexdigest().lower(); \
                     if actual != expected: \
                         os.remove(tmp); sys.exit(f'SHA-256 mismatch: {actual} != {expected}'); \
                     if sys.argv[2].endswith('.json'): \
                         with open(tmp, 'r', encoding='utf-8') as jf: json.load(jf); \
                     os.replace(tmp, sys.argv[2])";
        let files = [
            (
                "https://huggingface.co/rhasspy/piper-voices/resolve/main/de/de_DE/thorsten/medium/de_DE-thorsten-medium.onnx",
                voices_dir.join("de_DE-thorsten-medium.onnx"),
                PIPER_VOICE_ONNX_SHA256,
            ),
            (
                "https://huggingface.co/rhasspy/piper-voices/resolve/main/de/de_DE/thorsten/medium/de_DE-thorsten-medium.onnx.json",
                voices_dir.join("de_DE-thorsten-medium.onnx.json"),
                PIPER_VOICE_JSON_SHA256,
            ),
        ];
        let mut downloaded_all = true;
        for (url, dest, expected_sha256) in files {
            if dest.is_file() {
                continue;
            }
            let ok = spawn_silent_command(&venv_py)
                .args(["-c", dl_py, url])
                .arg(&dest)
                .arg(expected_sha256)
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                downloaded_all = false;
                break;
            }
        }
        if downloaded_all {
            on_progress(84, "✔ Deutsche Offline-Stimme (de_DE-thorsten-medium) für Piper bereit.");
        }
    }
}

fn install_graphify_pkg(
    state_root: &Path,
    install_dir: &Path,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let Some(venv_py) = ensure_hermes_venv(state_root, "Graphify", on_progress) else {
        return;
    };
    on_progress(
        85,
        "⏳ Installiere Graphify (graphifyy & mcp) in Hermes-venv...",
    );
    let pip = spawn_silent_command(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--upgrade",
            "graphifyy",
            "mcp",
        ])
        .stdin(std::process::Stdio::null())
        .status();
    match pip {
        Ok(st) if st.success() => {
            #[cfg(windows)]
            {
                let _ = install_dir;
                let scripts_dir = voice_venv_dir(state_root).join("Scripts");
                prepend_dirs_to_user_path(&[scripts_dir]);
            }
            #[cfg(not(windows))]
            {
                let gbin = graphify_venv_bin(state_root);
                let link_dest = install_dir.join("graphify");
                let existing = fs::symlink_metadata(&link_dest);
                let skip_existing = matches!(existing, Ok(ref m) if !m.file_type().is_symlink());
                if gbin.is_file() && !skip_existing {
                    let _ = fs::remove_file(&link_dest);
                    let _ = std::os::unix::fs::symlink(&gbin, &link_dest);
                }
            }
            on_progress(
                85,
                &format!(
                    "✔ Graphify (Knowledge Graph CLI & MCP) bereit: {}",
                    graphify_venv_bin(state_root).display()
                ),
            );
        }
        Ok(st) => {
            on_progress(
                85,
                &format!("⚠ Graphify-Installation beendet mit Status {st} (Internet erforderlich)."),
            );
        }
        Err(e) => {
            on_progress(85, &format!("⚠ Graphify-pip-Aufruf fehlgeschlagen: {e}"));
        }
    }
}

#[cfg(windows)]
fn setup_optional_tools(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    if cfg.no_extras {
        return;
    }

    prepend_dirs_to_user_path(&[install_dir.to_path_buf()]);
    on_progress(
        80,
        &format!(
            "✔ Hermes-CLI im User-PATH registriert: {}",
            install_dir.display()
        ),
    );

    if let Some((py_exe, ver)) = detect_python() {
        ensure_python_on_user_path(&py_exe, on_progress);
        on_progress(
            81,
            &format!("✔ Python für Konsole erkannt: {ver} ({})", py_exe.display()),
        );
    } else if cfg.with_python
        || (cfg.interactive_extras && ask_yes_no("Optional: Python 3.14 für Konsole & Python-Plugins installieren?"))
    {
        install_python_for_console(on_progress);
    } else {
        on_progress(81, "• Python übersprungen.");
    }

    if let Some(venv_py) = detect_voice_venv(state_root) {
        on_progress(
            84,
            &format!("✔ Sprachpaket (Whisper STT & Edge/Piper TTS) erkannt: {}", venv_py.display()),
        );
    } else if cfg.with_voice
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Sprachpaket (Whisper STT + Edge/Piper TTS in Python-venv) einrichten?"))
    {
        install_voice_venv(state_root, on_progress);
    } else {
        on_progress(84, "• Sprachpaket (Whisper/TTS) übersprungen.");
    }

    if let Some(gbin) = detect_graphify(state_root) {
        if gbin.starts_with(voice_venv_dir(state_root)) {
            prepend_dirs_to_user_path(&[voice_venv_dir(state_root).join("Scripts")]);
        }
        on_progress(
            85,
            &format!("✔ Graphify (Knowledge Graph) erkannt: {}", gbin.display()),
        );
    } else if cfg.with_graphify
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Graphify (Codebase Knowledge Graph CLI & MCP) im Hermes-venv einrichten?"))
    {
        install_graphify_pkg(state_root, install_dir, on_progress);
    } else {
        on_progress(85, "• Graphify übersprungen.");
    }

    if let Some((node_exe, ver)) = detect_node(state_root) {
        ensure_node_on_user_path(&node_exe, on_progress);
        on_progress(
            86,
            &format!("✔ Node.js (npm/npx) erkannt: {ver} ({})", node_exe.display()),
        );
    } else if cfg.with_node
        || (cfg.interactive_extras && ask_yes_no("Optional: Node.js LTS (npm/npx für MCP-Server & Plugins) installieren?"))
    {
        install_node_for_console(state_root, on_progress);
    } else {
        on_progress(86, "• Node.js übersprungen.");
    }

    if let Some(tshark) = detect_tshark() {
        on_progress(88, &format!("✔ Wireshark (tshark) erkannt: {}", tshark.display()));
    } else if cfg.with_wireshark || (cfg.interactive_extras && ask_yes_no("Optional: Wireshark (tshark) für Netzwerk-Analyse installieren?")) {
        let _ = run_winget_install("WiresharkFoundation.Wireshark", "Wireshark", on_progress);
    } else {
        on_progress(88, "• Wireshark übersprungen.");
    }

    if let Some(gdir) = detect_ghidra_dir(state_root) {
        on_progress(94, &format!("✔ Ghidra erkannt: {}", gdir.display()));
    } else if cfg.with_ghidra || (cfg.interactive_extras && ask_yes_no("Optional: Ghidra SRE + Temurin JDK 21 für Reverse Engineering installieren?")) {
        install_ghidra_bundle(state_root, on_progress);
    } else {
        on_progress(94, "• Ghidra übersprungen.");
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn upsert_shell_path_block(existing: &str, export_dirs: &[PathBuf]) -> String {
    const START_MARK: &str = "# >>> rusty-hermes PATH >>>";
    const END_MARK: &str = "# <<< rusty-hermes PATH <<<";

    let mut kept_lines: Vec<String> = Vec::new();
    let mut skipping = false;
    for line in existing.replace("\r\n", "\n").lines() {
        let trimmed = line.trim();
        if trimmed == START_MARK {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed == END_MARK {
                skipping = false;
            }
            continue;
        }
        kept_lines.push(line.to_string());
    }
    while kept_lines.last().is_some_and(|l| l.trim().is_empty()) {
        kept_lines.pop();
    }

    let mut unique_dirs: Vec<String> = Vec::new();
    for dir in export_dirs {
        let s = dir.to_string_lossy().trim().to_string();
        if !s.is_empty() && !unique_dirs.iter().any(|u| u == &s) {
            unique_dirs.push(s);
        }
    }

    let mut out = kept_lines.join("\n");
    if !unique_dirs.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(START_MARK);
        out.push('\n');
        for d in unique_dirs {
            let clean: String = d
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
                .collect();
            let escaped = clean
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
                .replace('`', "\\`");
            out.push_str(&format!(
                "case \":$PATH:\" in\n    *:\"{escaped}\":*) ;;\n    *) export PATH=\"{escaped}:$PATH\" ;;\nesac\n"
            ));
        }
        out.push_str(END_MARK);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(not(windows))]
fn link_node_tools_into_install_dir(bin_dir: &Path, install_dir: &Path) {
    for tool in ["node", "npm", "npx"] {
        let src = bin_dir.join(tool);
        let link_dest = install_dir.join(tool);
        let existing = fs::symlink_metadata(&link_dest);
        let skip_existing = matches!(existing, Ok(ref m) if !m.file_type().is_symlink());
        if src.exists() && !skip_existing {
            let _ = fs::remove_file(&link_dest);
            let _ = std::os::unix::fs::symlink(&src, &link_dest);
        }
    }
}

#[cfg(not(windows))]
fn register_linux_runtime_paths(
    install_dir: &Path,
    state_root: &Path,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    let tools_node_bin = state_root.join("tools").join("nodejs").join("bin");
    if tools_node_bin.join("node").is_file() {
        link_node_tools_into_install_dir(&tools_node_bin, install_dir);
    }

    let mut dirs: Vec<PathBuf> = vec![install_dir.to_path_buf()];
    if let Some((py_exe, _)) = detect_python()
        && let Some(py_dir) = py_exe.parent()
    {
        dirs.push(py_dir.to_path_buf());
    }
    if let Some((node_exe, _)) = detect_node(state_root)
        && let Some(node_dir) = node_exe.parent()
    {
        dirs.push(node_dir.to_path_buf());
    }
    if graphify_venv_bin(state_root).is_file() {
        dirs.push(voice_venv_dir(state_root).join("bin"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        let npm_global = PathBuf::from(home.trim()).join(".npm-global").join("bin");
        if npm_global.is_dir() {
            dirs.push(npm_global);
        }
    }

    let mut custom_dirs: Vec<PathBuf> = Vec::new();
    for d in dirs {
        let s = d.to_string_lossy();
        if s == "/usr/bin" || s == "/bin" || s == "/usr/sbin" || s == "/sbin" {
            continue;
        }
        if !custom_dirs.iter().any(|x| x == &d) {
            custom_dirs.push(d);
        }
    }
    if custom_dirs.is_empty() {
        return;
    }

    // Update current installer process PATH as well
    let current_path = env::var("PATH").unwrap_or_default();
    let mut current_parts: Vec<String> = current_path
        .split(':')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    for d in custom_dirs.iter().rev() {
        let s = d.to_string_lossy().to_string();
        if !current_parts.iter().any(|p| p == &s) {
            current_parts.insert(0, s);
        }
    }
    unsafe {
        env::set_var("PATH", current_parts.join(":"));
    }

    let mut updated_rc: Vec<String> = Vec::new();
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        let home_dir = PathBuf::from(home.trim());
        let shell_name = env::var("SHELL").unwrap_or_default();
        let candidates = [
            (".profile", true),
            (".bashrc", home_dir.join(".bashrc").exists() || shell_name.contains("bash")),
            (".zshrc", home_dir.join(".zshrc").exists() || shell_name.contains("zsh")),
        ];
        for (name, should_update) in candidates {
            if !should_update {
                continue;
            }
            let rc_path = home_dir.join(name);
            let existing = fs::read_to_string(&rc_path).unwrap_or_default();
            let updated = upsert_shell_path_block(&existing, &custom_dirs);
            if updated != existing && fs::write(&rc_path, updated).is_ok() {
                updated_rc.push(format!("~/{name}"));
            }
        }
    }

    if !updated_rc.is_empty() {
        on_progress(
            95,
            &format!(
                "✔ Runtime-Pfade (Hermes, Python, Node/npm) registriert in: {}",
                updated_rc.join(", ")
            ),
        );
    }
}

#[cfg(not(windows))]
fn linux_pkg_install_hint(apt_pkg: &str, dnf_pkg: &str, pacman_pkg: &str) -> String {
    if which_unix("apt-get").is_some() {
        format!("sudo apt-get update && sudo apt-get install -y {apt_pkg}")
    } else if which_unix("dnf").is_some() {
        format!("sudo dnf install -y {dnf_pkg}")
    } else if which_unix("pacman").is_some() {
        format!("sudo pacman -S --noconfirm {pacman_pkg}")
    } else {
        format!("Distro-Paket installieren ({apt_pkg} / {dnf_pkg} / {pacman_pkg})")
    }
}

#[cfg(not(windows))]
fn install_node_linux(state_root: &Path, install_dir: &Path, on_progress: &mut dyn FnMut(u8, &str)) {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    };
    let dest = state_root.join("tools").join("nodejs");
    on_progress(
        85,
        &format!(
            "⏳ Lade offizielles Node.js LTS (linux-{arch}) nach {}...",
            dest.display()
        ),
    );
    let script = r#"
        set -eu
        FETCH=""
        if command -v curl >/dev/null 2>&1; then
            FETCH="curl"
        elif command -v wget >/dev/null 2>&1; then
            FETCH="wget"
        else
            exit 1
        fi
        fetch_to_stdout() {
            if [ "$FETCH" = "curl" ]; then
                curl -fsSL "$1"
            else
                wget -qO- "$1"
            fi
        }
        fetch_to_file() {
            if [ "$FETCH" = "curl" ]; then
                curl -fsSL "$1" -o "$2"
            else
                wget -qO "$2" "$1"
            fi
        }
        VER="$(fetch_to_stdout 'https://nodejs.org/dist/index.json' 2>/dev/null | tr '}' '\n' | grep '"lts":"' | head -n1 | sed -n 's/.*"version":"\([^"]*\)".*/\1/p' || true)"
        if ! printf '%s\n' "$VER" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
            VER="v26.13.1"
        fi
        TMP_DIR="$(mktemp -d)"
        cleanup() { rm -rf "$TMP_DIR"; }
        trap cleanup EXIT
        TAR_NAME="node-${VER}-linux-${HERMES_NODE_ARCH}.tar.xz"
        TAR_PATH="$TMP_DIR/node.tar.xz"
        SUM_PATH="$TMP_DIR/SHASUMS256.txt"
        fetch_to_file "https://nodejs.org/dist/${VER}/SHASUMS256.txt" "$SUM_PATH"
        EXPECTED_HASH="$(awk -v tar="$TAR_NAME" '$2 == tar || $2 == ("*" tar) { print tolower($1); exit }' "$SUM_PATH")"
        if ! printf '%s\n' "$EXPECTED_HASH" | grep -Eq '^[0-9a-f]{64}$'; then
            echo "Node.js SHA-256 entry missing for $TAR_NAME" >&2
            exit 1
        fi
        fetch_to_file "https://nodejs.org/dist/${VER}/${TAR_NAME}" "$TAR_PATH"
        if command -v sha256sum >/dev/null 2>&1; then
            ACTUAL_HASH="$(sha256sum "$TAR_PATH" | awk '{print tolower($1)}')"
        else
            ACTUAL_HASH="$(shasum -a 256 "$TAR_PATH" | awk '{print tolower($1)}')"
        fi
        if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
            echo "Node.js SHA-256 mismatch: $ACTUAL_HASH != $EXPECTED_HASH" >&2
            exit 1
        fi
        mkdir -p "$TMP_DIR/extract"
        tar --no-same-owner -xJf "$TAR_PATH" -C "$TMP_DIR/extract"
        INNER="$(find "$TMP_DIR/extract" -mindepth 1 -maxdepth 1 -type d | head -n1)"
        if [ -z "$INNER" ] || [ ! -x "$INNER/bin/node" ]; then
            exit 1
        fi
        mkdir -p "$(dirname "$HERMES_NODE_DEST")"
        rm -rf "$HERMES_NODE_DEST"
        mv "$INNER" "$HERMES_NODE_DEST"
    "#;
    let _ = Command::new("sh")
        .arg("-c")
        .arg(script)
        .env("HERMES_NODE_ARCH", arch)
        .env("HERMES_NODE_DEST", &dest)
        .status();

    if let Some((node_exe, ver)) = detect_node(state_root) {
        if let Some(bin_dir) = node_exe.parent() {
            link_node_tools_into_install_dir(bin_dir, install_dir);
        }
        on_progress(
            86,
            &format!("✔ Node.js LTS eingerichtet: {ver} ({})", node_exe.display()),
        );
    } else {
        let hint = linux_pkg_install_hint("nodejs npm", "nodejs npm", "nodejs npm");
        on_progress(
            86,
            &format!(
                "⚠ Node.js LTS konnte nicht automatisch geladen werden — Alternative via Paketmanager:\n  {hint}"
            ),
        );
    }
}

#[cfg(not(windows))]
fn setup_optional_tools(
    state_root: &Path,
    install_dir: &Path,
    cfg: &InstallConfig,
    on_progress: &mut dyn FnMut(u8, &str),
) {
    if cfg.no_extras {
        return;
    }

    if let Some((py_exe, ver)) = detect_python() {
        on_progress(
            81,
            &format!("✔ Python für Konsole erkannt: {ver} ({})", py_exe.display()),
        );
    } else if cfg.with_python || (cfg.interactive_extras && ask_yes_no("Optional: Paket-Befehl für Python 3 anzeigen?")) {
        let hint = linux_pkg_install_hint("python3 python3-pip python3-venv", "python3 python3-pip", "python python-pip");
        on_progress(81, &format!("ℹ Python 3 nicht gefunden — Installation via:\n  {hint}"));
    } else {
        on_progress(81, "• Python übersprungen.");
    }

    if let Some(venv_py) = detect_voice_venv(state_root) {
        on_progress(
            84,
            &format!("✔ Sprachpaket (Whisper STT & Edge/Piper TTS) erkannt: {}", venv_py.display()),
        );
    } else if cfg.with_voice
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Sprachpaket (Whisper STT + Edge/Piper TTS in ~/.hermes/venv) einrichten?"))
    {
        install_voice_venv(state_root, on_progress);
    } else {
        on_progress(84, "• Sprachpaket (Whisper/TTS) übersprungen.");
    }

    if let Some(gbin) = detect_graphify(state_root) {
        on_progress(
            85,
            &format!("✔ Graphify (Knowledge Graph) erkannt: {}", gbin.display()),
        );
    } else if cfg.with_graphify
        || (cfg.interactive_extras
            && ask_yes_no("Optional: Graphify (Codebase Knowledge Graph CLI & MCP) in ~/.hermes/venv einrichten?"))
    {
        install_graphify_pkg(state_root, install_dir, on_progress);
    } else {
        on_progress(85, "• Graphify übersprungen.");
    }

    if let Some((node_exe, ver)) = detect_node(state_root) {
        on_progress(
            86,
            &format!("✔ Node.js (npm/npx) erkannt: {ver} ({})", node_exe.display()),
        );
    } else if cfg.with_node
        || (cfg.interactive_extras && ask_yes_no("Optional: Node.js LTS (npm/npx für MCP-Server) nach ~/.hermes/tools installieren?"))
    {
        install_node_linux(state_root, install_dir, on_progress);
    } else {
        on_progress(86, "• Node.js übersprungen.");
    }

    if let Some(tshark) = detect_tshark() {
        on_progress(88, &format!("✔ Wireshark (tshark) erkannt: {}", tshark.display()));
    } else if cfg.with_wireshark || (cfg.interactive_extras && ask_yes_no("Optional: Paket-Befehl für tshark anzeigen?")) {
        let hint = linux_pkg_install_hint("tshark", "wireshark-cli", "wireshark-cli");
        on_progress(88, &format!("ℹ tshark nicht gefunden — Installation via:\n  {hint}"));
    } else {
        on_progress(88, "• Wireshark übersprungen.");
    }

    if let Some(gdir) = detect_ghidra_dir(state_root) {
        on_progress(94, &format!("✔ Ghidra erkannt: {}", gdir.display()));
    } else if cfg.with_ghidra || (cfg.interactive_extras && ask_yes_no("Optional: Einrichtungshinweis für Ghidra anzeigen?")) {
        on_progress(
            94,
            &format!(
                "ℹ Ghidra nicht gefunden — OpenJDK 21 installieren und offizielles ZIP nach {} entpacken (oder GHIDRA_INSTALL_DIR setzen).",
                state_root.join("tools").display()
            ),
        );
    } else {
        on_progress(94, "• Ghidra übersprungen.");
    }

    register_linux_runtime_paths(install_dir, state_root, on_progress);
}

// ── WP-7.1b: unit tests for the extracted pure logic ──────────────────────────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;

    fn args(v: impl IntoIterator<Item = &'static str>) -> Vec<String> {
        v.into_iter().map(|s| s.to_string()).collect()
    }

    /// parse_args: alle drei Flags werden extrahiert.
    #[test]
    fn parse_args_extracts_all_flags() {
        let a = parse_args(&args([
            "prog",
            "--remote-token",
            "tok123",
            "--server",
            "http://x:9",
            "--dir",
            r"C:\out",
        ]));
        assert_eq!(a.remote_token.as_deref(), Some("tok123"));
        assert_eq!(a.server.as_deref(), Some("http://x:9"));
        assert_eq!(a.install_dir, Some(PathBuf::from(r"C:\out")));
    }

    /// parse_args: unbekannte Flags werden ignoriert; ein abschließendes Flag ohne Wert fällt weg.
    #[test]
    fn parse_args_ignores_unknown_and_trailing_flags() {
        let a = parse_args(&args(["prog", "--unknown", "value", "--dir"]));
        assert_eq!(a.remote_token, None);
        assert_eq!(a.server, None);
        assert_eq!(a.install_dir, None, "abschließendes --dir ohne Wert muss fallen");

        let b = parse_args(&args(["prog", "--remote-token", "tok"]));
        assert_eq!(b.remote_token.as_deref(), Some("tok"));
        assert_eq!(b.server, None);
    }

    /// state_dest: state.db → hermes.db-Saat; plugins/* neben den Binaries; Rest unter State-Root.
    #[test]
    fn state_dest_routing() {
        let root = Path::new("state_dir");
        let bin = Path::new("bin_dir");

        assert_eq!(
            state_dest("state.db", root, bin),
            root.join("hermes.db"),
            "Config-Saat wird zur Standard-StateDb"
        );
        assert_eq!(
            state_dest("plugins/foo/plugin.json", root, bin),
            bin.join("plugins").join("foo/plugin.json"),
            "plugins/* liegen neben den Binaries (Gateway-Scan)"
        );
        assert_eq!(
            state_dest("skills/x/SKILL.md", root, bin),
            root.join("skills/x/SKILL.md")
        );
        assert_eq!(state_dest("AGENTS.md", root, bin), root.join("AGENTS.md"));
        assert_eq!(
            state_dest("profiles/Blacky/AGENTS.md", root, bin),
            root.join("profiles/Blacky/AGENTS.md")
        );
    }

    #[test]
    fn platform_defaults_and_desktop_entry_formatting() {
        assert!(!default_install_dir().as_os_str().is_empty());
        assert!(!default_state_root().as_os_str().is_empty());
        let entry = render_linux_desktop_entry(
            Path::new("/usr/bin/hermes-desktop"),
            Path::new("/usr/bin"),
            "rusty-hermes",
        );
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Exec=\"/usr/bin/hermes-desktop\" %U"));
        assert!(entry.contains("Icon=rusty-hermes"));
    }

    #[test]
    fn reinstall_overwrite_policy_preserves_user_state() {
        assert!(should_overwrite_on_reinstall("plugins/weather/plugin.json"));
        assert!(should_overwrite_on_reinstall("skills/x/SKILL.md"));
        assert!(should_overwrite_on_reinstall("optional-mcps/ghidra/ghidra_mcp_server.py"));
        assert!(should_overwrite_on_reinstall("capability-seed.json"));
        assert!(!should_overwrite_on_reinstall("state.db"));
        assert!(!should_overwrite_on_reinstall("profiles.json"));
        assert!(!should_overwrite_on_reinstall("profiles/default/hermes.db"));
        assert!(!should_overwrite_on_reinstall("SOUL.md"));
        assert!(!should_overwrite_on_reinstall("AGENTS.md"));
        assert!(!should_overwrite_on_reinstall("profiles/Blacky/SOUL.md"));
        assert!(!should_overwrite_on_reinstall("profiles/Blacky/AGENTS.md"));
    }

    #[test]
    fn embedded_state_contains_updated_defaults_and_portable_skills() {
        let find_bytes = |rel_path: &str| -> &'static [u8] {
            EMBEDDED_STATE
                .iter()
                .find(|(rel, _)| *rel == rel_path)
                .map(|(_, bytes)| *bytes)
                .unwrap_or_else(|| panic!("missing embedded default-state file: {rel_path}"))
        };

        let soul = std::str::from_utf8(find_bytes("SOUL.md")).expect("SOUL.md UTF-8");
        assert!(soul.contains("Code Reading & Input-Token Discipline"));

        let agents = std::str::from_utf8(find_bytes("AGENTS.md")).expect("AGENTS.md UTF-8");
        assert!(agents.contains("graphify"));
        assert!(!agents.to_ascii_lowercase().contains("histamin"));

        for prof in ["Blacky", "Blacky-fast", "Blacky_Master"] {
            let p_soul = std::str::from_utf8(find_bytes(&format!("profiles/{prof}/SOUL.md")))
                .expect("profile SOUL.md UTF-8");
            assert_eq!(p_soul, soul);
            let p_agents = std::str::from_utf8(find_bytes(&format!("profiles/{prof}/AGENTS.md")))
                .expect("profile AGENTS.md UTF-8");
            assert_eq!(p_agents, agents);
        }

        let required_skill_files = [
            "optional-mcps/graphify/graphify_server.py",
            "optional-mcps/graphify/manifest.yaml",
            "skills/struktur-analyse/SKILL.md",
            "skills/struktur-analyse/scripts/generate_structure_reports.py",
            "skills/weather-visualizer/SKILL.md",
            "skills/weather-visualizer/cat-widget.js",
            "skills/weather-visualizer/template.html",
            "skills/weather-visualizer/cat-generator.mjs",
            "skills/subagent-delegation/SKILL.md",
            "skills/hermes-rust-port/SKILL.md",
        ];
        for req in required_skill_files {
            let bytes = find_bytes(req);
            assert!(!bytes.is_empty(), "empty embedded skill file: {req}");
        }

        let is_tl = option_env!("HERMES_BUILD_VARIANT") == Some("tl");
        if is_tl {
            for req in [
                "skills/timeline-13-coding/SKILL.md",
                "skills/timeline-13-coding/scripts/kb_query.py",
            ] {
                assert!(!find_bytes(req).is_empty(), "empty TL embedded skill file: {req}");
            }
        } else {
            assert!(
                !EMBEDDED_STATE.iter().any(|(rel, _)| rel.starts_with("skills/timeline-")),
                "standard release must not embed private timeline-* skills"
            );
        }

        let graphify_srv = std::str::from_utf8(find_bytes("optional-mcps/graphify/graphify_server.py"))
            .expect("graphify_server.py UTF-8");
        assert!(!graphify_srv.contains("mcp_servers._compat"));
        assert!(!graphify_srv.contains("/app/data/"));

        let checked_prefixes = [
            "SOUL.md",
            "AGENTS.md",
            "profiles/",
            "skills/struktur-analyse/",
            "skills/timeline-13-coding/",
            "skills/weather-visualizer/",
            "skills/subagent-delegation/",
            "skills/hermes-rust-port/",
        ];
        let forbidden = ["c:\\users\\unloa", "c:/users/unloa", "c:\\ai\\", "c:/ai/", "histamin"];
        for (rel, bytes) in EMBEDDED_STATE {
            if !checked_prefixes.iter().any(|p| rel.starts_with(p)) {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                let lower = text.to_ascii_lowercase();
                for needle in forbidden {
                    assert!(
                        !lower.contains(needle),
                        "forbidden local reference {needle:?} found in embedded {rel}"
                    );
                }
            }
        }
    }

    #[test]
    fn parse_args_supports_optional_tool_flags() {
        let a = parse_args(&args([
            "prog",
            "--dir",
            r"C:\out",
            "--with-python",
            "--with-node",
            "--with-voice",
            "--with-graphify",
            "--with-wireshark",
            "--with-ghidra",
        ]));
        assert!(a.with_python);
        assert!(a.with_node);
        assert!(a.with_voice);
        assert!(a.with_graphify);
        assert!(a.with_wireshark);
        assert!(a.with_ghidra);
        assert!(!a.no_extras);

        let b = parse_args(&args(["prog", "--with-whisper", "--no-extras"]));
        assert!(b.with_voice);
        assert!(b.no_extras);
    }

    #[test]
    fn voice_venv_paths_match_platform() {
        let root = Path::new("hermes_root");
        assert_eq!(voice_venv_dir(root), root.join("venv"));
        let py = voice_venv_python(root);
        if cfg!(windows) {
            assert_eq!(py, root.join("venv").join("Scripts").join("python.exe"));
            assert_eq!(
                graphify_venv_bin(root),
                root.join("venv").join("Scripts").join("graphify.exe")
            );
        } else {
            assert_eq!(py, root.join("venv").join("bin").join("python3"));
            assert_eq!(
                graphify_venv_bin(root),
                root.join("venv").join("bin").join("graphify")
            );
        }
    }

    #[test]
    fn parse_node_version_accepts_semver_and_rejects_noise() {
        assert_eq!(parse_node_version_output("v22.14.0\n").as_deref(), Some("v22.14.0"));
        assert_eq!(parse_node_version_output("  v24.13.1\r\n").as_deref(), Some("v24.13.1"));
        assert_eq!(parse_node_version_output(""), None);
        assert_eq!(parse_node_version_output("Python 3.12.8"), None);
        assert_eq!(parse_node_version_output("node: command not found"), None);
        assert_eq!(parse_node_version_output("vnext"), None);
    }

    #[test]
    fn upsert_shell_path_block_inserts_and_updates_idempotently() {
        let initial = "export EDITOR=nano\n";
        let first = upsert_shell_path_block(
            initial,
            &[PathBuf::from("/home/user/.local/bin"), PathBuf::from("/home/user/.hermes/tools/nodejs/bin")],
        );
        assert!(first.contains("export EDITOR=nano"));
        assert!(first.contains("# >>> rusty-hermes PATH >>>"));
        assert!(first.contains("export PATH=\"/home/user/.local/bin:$PATH\""));
        assert!(first.contains("export PATH=\"/home/user/.hermes/tools/nodejs/bin:$PATH\""));
        assert!(first.contains("# <<< rusty-hermes PATH <<<"));

        // Re-running updates block cleanly without duplicating markers or user lines
        let second = upsert_shell_path_block(
            &first,
            &[PathBuf::from("/home/user/.local/bin")],
        );
        assert_eq!(second.matches("# >>> rusty-hermes PATH >>>").count(), 1);
        assert_eq!(second.matches("export EDITOR=nano").count(), 1);
        assert!(!second.contains("/home/user/.hermes/tools/nodejs/bin"));
    }

    #[test]
    fn strip_windows_verbatim_prefix_normalizes_drive_and_unc() {
        if cfg!(windows) {
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\demo\bin")),
                PathBuf::from(r"C:\Users\demo\bin")
            );
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\bin")),
                PathBuf::from(r"\\server\share\bin")
            );
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from(r"C:\Users\demo\bin")),
                PathBuf::from(r"C:\Users\demo\bin")
            );
        } else {
            assert_eq!(
                strip_windows_verbatim_prefix(PathBuf::from("/usr/local/bin")),
                PathBuf::from("/usr/local/bin")
            );
        }
    }

    #[test]
    fn parse_args_supports_version_flag() {
        assert!(parse_args(&args(["prog", "--version"])).show_version);
        assert!(parse_args(&args(["prog", "-V"])).show_version);
        assert!(!parse_args(&args(["prog", "--cli"])).show_version);
    }

    #[test]
    fn piper_voice_hashes_are_pinned_64_hex() {
        for sha in [PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256] {
            assert_eq!(sha.len(), 64);
            assert!(
                sha.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
        }
        assert_ne!(PIPER_VOICE_ONNX_SHA256, PIPER_VOICE_JSON_SHA256);
    }

    #[test]
    fn remote_url_token_and_escaping_guards() {
        assert!(validate_remote_server_url("https://hermes.example.com:8443/").is_ok());
        assert!(validate_remote_server_url("https://[::1]:8443").is_ok());
        assert!(validate_remote_server_url("http://127.0.0.1:8808").is_ok());
        assert!(validate_remote_server_url("http://localhost:8808").is_ok());
        assert!(validate_remote_server_url("http://remote.example.com:8808").is_err());
        assert!(validate_remote_server_url("https://user@hermes.example.com").is_err());
        assert!(validate_remote_server_url("https://x';calc;#").is_err());
        // C-2: Reject ALL Unicode smart quotes (U+2018..U+201F), parens, braces, backslashes & non-ASCII
        for smart in [
            "\u{2018}", "\u{2019}", "\u{201a}", "\u{201b}", "\u{201c}", "\u{201d}", "\u{201e}",
            "\u{201f}", "(", ")", "{", "}", "\\", "#", "&",
        ] {
            let payload = format!("https://hermes.example.com/{smart}calc");
            assert!(
                validate_remote_server_url(&payload).is_err(),
                "expected URL character {smart:?} to be rejected: {payload}"
            );
        }

        assert!(validate_remote_token("tok_abc-123.XYZ").is_ok());
        assert!(validate_remote_token("bad';calc").is_err());
        assert!(validate_remote_token("bad\u{2019}calc").is_err());
        assert!(validate_remote_token("").is_err());

        assert_eq!(escape_ps_single_quoted("a'b''c"), "a''b''''c");
        assert_eq!(
            escape_ps_single_quoted("x\u{2018}y\u{2019}z\u{201a}w\u{201b}q"),
            "x\u{2018}\u{2018}y\u{2019}\u{2019}z\u{201a}\u{201a}w\u{201b}\u{201b}q"
        );

        #[cfg(windows)]
        {
            let prev_ghidra = std::env::var("GHIDRA_INSTALL_DIR").ok();
            unsafe { std::env::remove_var("GHIDRA_INSTALL_DIR") };
            let tmp = std::env::temp_dir().join(format!(
                "hermes_ghidra_detect_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&tmp);
            let gdir = tmp.join("tools").join("ghidra_11.3_PUBLIC");
            fs::create_dir_all(&gdir).expect("mkdir ghidra test dir");
            fs::write(gdir.join("ghidraRun.bat"), "@echo off\r\n").expect("write ghidraRun.bat");
            let detected = detect_ghidra_dir(&tmp);
            if let Some(prev) = prev_ghidra {
                unsafe { std::env::set_var("GHIDRA_INSTALL_DIR", prev) };
            }
            let _ = fs::remove_dir_all(&tmp);
            assert_eq!(detected.as_deref(), Some(gdir.as_path()));
        }

        let entry = render_linux_desktop_entry(
            Path::new("/tmp/bin\nExec=evil"),
            Path::new("/tmp/work\r\nX=1"),
            "icon\nName=bad",
        );
        assert!(!entry.lines().any(|l| l.starts_with("Exec=evil") || l.starts_with("X=1") || l.starts_with("Name=bad")));
        assert!(!entry.contains('\r'));

        let path_block = upsert_shell_path_block("", &[PathBuf::from("/opt/$HOME/`id`\"/bin\nrm -rf /")]);
        assert!(!path_block.contains("\nrm -rf /"));
        assert!(path_block.contains("\\$HOME"));
        assert!(path_block.contains("\\`id\\`"));
    }
}
