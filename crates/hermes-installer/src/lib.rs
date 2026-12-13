//! Core hardening, path-safety, atomic commit, backup, SHA-256 verification, and CLI parsing
//! primitives for `hermes-installer`.
//!
//! Kept free of heavy embedded binary payloads so integration tests can exercise the real
//! installer logic directly against isolated temporary directories.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Pinned SHA-256 checksums for the bundled German offline Piper voice model (`de_DE-thorsten-medium`).
pub const PIPER_VOICE_ONNX_SHA256: &str =
    "fd270eb3d1ebf91d763f8a0f949b1b1bebdfefaea18c3aaf8577dd34536e064f";
pub const PIPER_VOICE_JSON_SHA256: &str =
    "e5bb7410dcbbcc0be6f4544f6bc66612b315ab5cb3099ec44bb46d860bc7cca9";

/// Normalizes `--prompt-guard-variant` (`22m`, `86m`, `both`; default `86m`).
pub fn normalize_prompt_guard_variant(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "22m" | "small" | "fast" => "22m",
        "both" | "all" => "both",
        _ => "86m",
    }
}

/// Normalizes `--security-profile` (`standard` | `strict`; default `standard`).
pub fn normalize_security_profile(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "strict" | "high" | "paranoid" | "enterprise" | "secure" => "strict",
        _ => "standard",
    }
}

/// Normalizes `--experience-mode` (`easy` | `developer`; default `easy`).
pub fn normalize_experience_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "developer" | "dev" | "pro" | "expert" | "advanced" => "developer",
        _ => "easy",
    }
}

/// Concise German explanation of the selected Experience Mode for the Setup Wizard.
pub fn describe_experience_mode_choice(mode_id: &str) -> &'static str {
    match mode_id {
        "keep" => {
            "Behält deinen bisherigen Benutzermodus und dein Layout in hermes.db unverändert bei. Perfekt für schnelle Updates ohne Änderungen an deiner gewohnten Oberfläche."
        }
        "developer" => {
            "Developer-Modus (Alle Optionen): Zeigt sämtliche Einstellungen (Sandbox-Feinjustierung, Guardrails, MCP, KV-Cache, Terminal-Backend) und das vollständige 5-Schritte-Onboarding. Empfohlen für Power-User & Entwickler."
        }
        _ => {
            "Easy-Modus (Empfohlen für den Einstieg): Startet mit ruhigem Chat-Layout ohne offene Konsole, aufgeräumten Kern-Einstellungen und einem kurzen 3-Schritte-Schnellstart. Alle Developer-Optionen lassen sich jederzeit mit 1 Klick in den Einstellungen freischalten."
        }
    }
}

/// Normalizes `--sandbox-backend` (`auto` | `os` | `wsl_bwrap` | `bwrap` | `docker` | `podman`; default `auto`).
pub fn normalize_sandbox_backend(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "os" | "native" | "local" => "os",
        "wsl_bwrap" | "wsl-bwrap" => "wsl_bwrap",
        "bwrap" | "bubblewrap" => "bwrap",
        "docker" => "docker",
        "podman" => "podman",
        _ => "auto",
    }
}

/// Detected host security & sandbox isolation readiness used to guide installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSecurityReadiness {
    pub os: String,
    pub wsl2_available: bool,
    pub wsl_bwrap_available: bool,
    pub bwrap_available: bool,
    pub docker_available: bool,
    pub podman_available: bool,
    pub landlock_available: bool,
    pub prompt_guard_22m_installed: bool,
    pub prompt_guard_86m_installed: bool,
}

impl HostSecurityReadiness {
    /// Returns the strongest sandbox backend immediately usable on this host.
    pub fn recommended_sandbox_backend(&self) -> &'static str {
        if self.os.eq_ignore_ascii_case("windows") {
            if self.wsl_bwrap_available {
                "wsl_bwrap"
            } else if self.docker_available {
                "docker"
            } else if self.podman_available {
                "podman"
            } else {
                "os"
            }
        } else if self.bwrap_available {
            "bwrap"
        } else if self.docker_available {
            "docker"
        } else if self.podman_available {
            "podman"
        } else {
            "os"
        }
    }

    /// True if a full filesystem + network namespace/container sandbox is already ready.
    pub fn has_namespace_isolation(&self) -> bool {
        if self.os.eq_ignore_ascii_case("windows") {
            self.wsl_bwrap_available || self.docker_available || self.podman_available
        } else {
            self.bwrap_available || self.docker_available || self.podman_available
        }
    }

    /// Compact German host-readiness status line for Win32 GUI & CLI setup banner.
    pub fn summary_line(&self) -> String {
        let rec = self.recommended_sandbox_backend();
        let pg = if self.prompt_guard_86m_installed {
            "Prompt Guard 2 (86M) ✔"
        } else if self.prompt_guard_22m_installed {
            "Prompt Guard 2 (22M) ✔"
        } else {
            "Prompt Guard 2: optional"
        };
        if self.os.eq_ignore_ascii_case("windows") {
            let wsl = if self.wsl_bwrap_available {
                "WSL2+bwrap ✔"
            } else if self.wsl2_available {
                "WSL2 ✔ (bwrap fehlt)"
            } else {
                "WSL2 –"
            };
            let docker = if self.docker_available {
                "Docker ✔"
            } else if self.podman_available {
                "Podman ✔"
            } else {
                "Docker –"
            };
            format!("Host-Check: {wsl} · {docker} · {pg} → Empfehlung: {rec}")
        } else {
            let ll = if self.landlock_available {
                "Landlock ✔"
            } else {
                "Landlock –"
            };
            let bw = if self.bwrap_available {
                "bwrap ✔"
            } else {
                "bwrap –"
            };
            let docker = if self.docker_available {
                "Docker ✔"
            } else if self.podman_available {
                "Podman ✔"
            } else {
                "Docker –"
            };
            format!("Host-Check: {ll} · {bw} · {docker} · {pg} → Empfehlung: {rec}")
        }
    }
}

/// Declarative security setup plan applied non-destructively during installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySetupPlan {
    pub configure_sandbox: bool,
    pub profile: String,
    pub sandbox_backend: String,
    pub prompt_guard_fail_closed: bool,
    pub allow_session_live_lease: bool,
    pub setup_wsl_bwrap: bool,
    pub build_sandbox_image: bool,
    pub windows_restricted_token: bool,
}

impl Default for SecuritySetupPlan {
    fn default() -> Self {
        Self {
            configure_sandbox: true,
            profile: "standard".to_string(),
            sandbox_backend: "auto".to_string(),
            prompt_guard_fail_closed: false,
            allow_session_live_lease: false,
            setup_wsl_bwrap: false,
            build_sandbox_image: false,
            windows_restricted_token: true,
        }
    }
}

impl SecuritySetupPlan {
    /// Resolves `auto` to the strongest ready sandbox backend on `readiness`.
    pub fn resolved_backend(&self, readiness: &HostSecurityReadiness) -> String {
        let norm = normalize_sandbox_backend(&self.sandbox_backend);
        if norm == "auto" {
            readiness.recommended_sandbox_backend().to_string()
        } else {
            norm.to_string()
        }
    }

    /// Returns `(effective_profile, warning_if_downgraded)`: prevents leaving a host bricked in
    /// `strict` mode when only `os` backend is available, while giving an exact upgrade hint.
    pub fn effective_profile(
        &self,
        readiness: &HostSecurityReadiness,
    ) -> (&'static str, Option<String>) {
        let req = normalize_security_profile(&self.profile);
        let backend = self.resolved_backend(readiness);
        if req == "strict" && backend == "os" {
            let rec = if readiness.os.eq_ignore_ascii_case("windows") {
                "wsl_bwrap oder docker"
            } else {
                "bwrap oder docker"
            };
            return (
                "standard",
                Some(format!(
                    "Strict-Profil benötigt ein Namespace-Backend ({rec}), aktuell ist nur 'os' bereit — setze vorerst 'standard'. Nach Einrichtung von {rec} aktivieren mit: rusty_hermes config set security.profile strict"
                )),
            );
        }
        (req, None)
    }

    /// Returns `(effective_fail_closed, warning_if_deferred)`: avoids bricking offline installs
    /// when no local Prompt Guard 2 model weights exist yet, emitting exact activation commands.
    pub fn effective_fail_closed(
        &self,
        readiness: &HostSecurityReadiness,
    ) -> (bool, Option<String>) {
        let (profile, _) = self.effective_profile(readiness);
        let wanted = self.prompt_guard_fail_closed || profile == "strict";
        let has_pg = readiness.prompt_guard_86m_installed || readiness.prompt_guard_22m_installed;
        if wanted && !has_pg {
            return (
                false,
                Some(
                    "Prompt Guard Fail-Closed vorerst zurückgestellt, da kein lokales Prompt-Guard-2-Modell vorhanden ist (offline/übersprungen). Später aktivieren mit: rusty_hermes security prompt-guard download && rusty_hermes config set security.prompt_guard.fail_closed true".to_string(),
                ),
            );
        }
        (wanted, None)
    }

    /// Generates the exact `(key, value)` config updates persisted via `rusty_hermes config set`.
    pub fn config_pairs(&self, readiness: &HostSecurityReadiness) -> Vec<(&'static str, String)> {
        let backend = self.resolved_backend(readiness);
        let (profile, _) = self.effective_profile(readiness);
        let (fail_closed, _) = self.effective_fail_closed(readiness);
        let mut pairs = Vec::new();
        if self.configure_sandbox || profile == "strict" {
            pairs.push(("permissions.sandbox_mode", "project".to_string()));
            pairs.push(("permissions.sandbox_backend", backend.clone()));
            if readiness.os.eq_ignore_ascii_case("windows") {
                pairs.push((
                    "permissions.windows_restricted_token",
                    if self.windows_restricted_token {
                        "true"
                    } else {
                        "false"
                    }
                    .to_string(),
                ));
            }
            if backend != "os" {
                pairs.push(("mcp.sandbox_backend", backend));
            }
        }
        pairs.push(("security.profile", profile.to_string()));
        pairs.push((
            "security.prompt_guard.fail_closed",
            if fail_closed { "true" } else { "false" }.to_string(),
        ));
        if profile == "strict" || self.allow_session_live_lease {
            pairs.push((
                "security.allow_session_live_lease",
                if self.allow_session_live_lease {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
            ));
        }
        pairs
    }

    /// Produces a clear German Security Setup summary for installer logs & CLI output.
    pub fn format_security_setup_report(
        &self,
        readiness: &HostSecurityReadiness,
        applied_count: usize,
        wsl_note: Option<&str>,
    ) -> Vec<String> {
        self.format_security_setup_report_with_image(readiness, applied_count, wsl_note, None)
    }

    /// Extended German Security Setup summary including optional Docker/Podman sandbox image build status.
    pub fn format_security_setup_report_with_image(
        &self,
        readiness: &HostSecurityReadiness,
        applied_count: usize,
        wsl_note: Option<&str>,
        sandbox_image_note: Option<&str>,
    ) -> Vec<String> {
        let backend = self.resolved_backend(readiness);
        let (profile, downgrade_warn) = self.effective_profile(readiness);
        let (fail_closed, fc_warn) = self.effective_fail_closed(readiness);
        let lease_suffix = if profile == "strict" {
            if self.allow_session_live_lease {
                " · Live-PC-Lease: ERLAUBT (Opt-In)"
            } else {
                " · Live-PC-Lease: gesperrt (nur 1-Shot)"
            }
        } else {
            ""
        };
        let mut lines = vec![
            "── Sicherheits-Einrichtungsbericht ──".to_string(),
            format!("  • {}", readiness.summary_line()),
            format!(
                "  • Profil: {profile} · Sandbox-Backend: {} · Prompt Guard Fail-Closed: {}{lease_suffix}",
                if self.configure_sandbox || profile == "strict" {
                    format!("{backend} (Modus: project)")
                } else {
                    "unverändert".to_string()
                },
                if fail_closed { "AKTIV" } else { "Aus (Standard)" }
            ),
        ];
        if let Some(note) = wsl_note {
            lines.push(format!("  • WSL2-bwrap: {note}"));
        }
        if let Some(note) = sandbox_image_note {
            lines.push(format!("  • Sandbox-Image: {note}"));
        }
        if let Some(warn) = downgrade_warn {
            lines.push(format!("  ⚠ {warn}"));
        }
        if let Some(warn) = fc_warn {
            lines.push(format!("  ⚠ {warn}"));
        }
        if applied_count > 0 {
            lines.push(format!(
                "  ✔ {applied_count} Sicherheits-Einstellungen zerstörungsfrei in hermes.db gespeichert."
            ));
        }
        if readiness.os.eq_ignore_ascii_case("windows") && backend == "os" {
            lines.push(
                "  ℹ Tipp (stärkere Isolation unter Windows): WSL2 + bubblewrap (`wsl -u root apt-get update && wsl -u root apt-get install -y bubblewrap`) oder Docker installieren, dann: rusty_hermes config set permissions.sandbox_backend wsl_bwrap".to_string(),
            );
        }
        lines.push("  ℹ Status jederzeit prüfen: rusty_hermes security audit".to_string());
        lines
    }
}

/// Concise German explanation of the selected security profile + sandbox backend so users
/// can make an informed choice during installation without reading long docs.
pub fn describe_security_profile_choice(
    preset_id: &str,
    backend_choice: &str,
    readiness: &HostSecurityReadiness,
) -> String {
    if preset_id == "keep" {
        return "Behält dein bestehendes Sicherheitsprofil, Sandbox-Backend und Live-PC-Einstellungen in hermes.db unverändert bei. Wähle oben ein Profil, falls du sie jetzt neu setzen möchtest.".to_string();
    }
    let profile_text = match preset_id {
        "strict_lease" => {
            "Profil Strict + Live-Lease: Maximale Sandbox-Isolation (Namespace-Sandbox Pflicht, Prompt Guard Fail-Closed, keine stillen Allowlist-Bypässe). Bei Bedarf darfst du im Chat manuell einen zeitlichen Live-PC-Lease (1–720 Min. / max. 12 h) für direkten Host-Zugriff öffnen."
        }
        "strict" => {
            "Profil Strict / Zero-Trust: Maximale Isolation — Namespace-Sandbox Pflicht, Prompt Guard Fail-Closed, keine Allowlist-Auto-Approvals und keine zeitlichen Live-PC-Leases (Host-Befehle nur als rote 1-Shot-Einzelfreigabe)."
        }
        _ => {
            "Profil Standard (Alltag): Arbeitet im Projektordner + Scratch. Freigabemodus (Auto/Smart/Manuell), Allowlist und zeitliche Live-PC-Leases sind flexibel nutzbar — guter Mittelweg aus Schutz und Tempo."
        }
    };
    let rec = readiness.recommended_sandbox_backend();
    let norm_b = normalize_sandbox_backend(backend_choice);
    let backend_text = match norm_b {
        "auto" => format!(
            "Sandbox Auto: nutzt automatisch das stärkste verfügbare Backend auf diesem PC (aktuell: {rec})."
        ),
        "wsl_bwrap" => {
            if readiness.wsl_bwrap_available {
                "Sandbox WSL2 bubblewrap: schnelle Datei- & Netzwerk-Isolation unter Windows ohne Docker-Overhead (bereit ✔).".to_string()
            } else if readiness.wsl2_available {
                "Sandbox WSL2 bubblewrap: schnelle Datei- & Netzwerk-Isolation unter Windows — `bubblewrap` wird bei Bedarf direkt in WSL2 eingerichtet.".to_string()
            } else {
                "Sandbox WSL2 bubblewrap: benötigt WSL2 (aktuell nicht erkannt — erst `wsl --install` ausführen oder Docker/OS wählen).".to_string()
            }
        }
        "bwrap" => {
            "Sandbox bubblewrap: schnelle native Linux-Namespace-Isolation für Dateisystem & Netzwerk."
                .to_string()
        }
        "docker" => {
            if readiness.docker_available {
                "Sandbox Docker: vollständige Container-Isolation (Docker erkannt ✔ — optional direkt mit vorbestücktem Dev-Image hermes-sandbox:dev: bash, git, python3, node, npm, gcc, make, jq, rg).".to_string()
            } else {
                "Sandbox Docker: vollständige Container-Isolation (Docker aktuell nicht im PATH erkannt; später `rusty_hermes sandbox build-image --activate`).".to_string()
            }
        }
        "podman" => "Sandbox Podman: rootless Container-Isolation für Shell-Befehle (optional direkt mit hermes-sandbox:dev).".to_string(),
        _ => {
            if matches!(preset_id, "strict" | "strict_lease") {
                "Sandbox OS-Standard: keine Namespace-Isolation — mit Strict nicht kompatibel (fällt automatisch sicher auf Standard zurück, bis WSL2 bwrap oder Docker aktiv ist).".to_string()
            } else {
                "Sandbox OS-Standard: sofort einsatzbereit ohne WSL/Docker, aber ohne Netzwerk-Namespace-Isolation (unter Windows greift RH-001 Manual-Floor in der Sandbox).".to_string()
            }
        }
    };
    format!("{profile_text}\r\n{backend_text}")
}

/// Detects whether Llama Prompt Guard 2 (`22M`, `86M`) Safetensors weights & tokenizer files
/// are already installed under `<state_root>/models/prompt-guard-2-{22m,86m}`.
pub fn detect_prompt_guard_models(state_root: &Path) -> (bool, bool) {
    let check_dir = |subdir: &str| -> bool {
        let dir = state_root.join("models").join(subdir);
        let weights_ok = fs::metadata(dir.join("model.safetensors"))
            .is_ok_and(|m| m.is_file() && m.len() > 1024);
        let tok_ok = fs::metadata(dir.join("tokenizer.json"))
            .is_ok_and(|m| m.is_file() && m.len() > 100);
        let cfg_ok = fs::metadata(dir.join("config.json"))
            .is_ok_and(|m| m.is_file() && m.len() > 20);
        weights_ok && tok_ok && cfg_ok
    };
    (
        check_dir("prompt-guard-2-22m"),
        check_dir("prompt-guard-2-86m"),
    )
}

/// Parsed installer CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerArgs {
    pub remote_token: Option<String>,
    pub server: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub with_python: bool,
    pub with_node: bool,
    pub with_voice: bool,
    pub with_graphify: bool,
    pub with_prompt_guard: bool,
    pub prompt_guard_variant: String,
    pub experience_mode: Option<String>,
    pub security_profile: Option<String>,
    pub sandbox_backend: Option<String>,
    pub prompt_guard_fail_closed: bool,
    pub allow_session_live_lease: bool,
    pub setup_wsl_bwrap: bool,
    pub build_sandbox_image: bool,
    pub no_security_setup: bool,
    pub with_wireshark: bool,
    pub with_ghidra: bool,
    pub no_extras: bool,
    pub no_shortcut: bool,
    pub wait_pid: Option<u32>,
    pub restart_desktop: bool,
    pub cli_mode: bool,
    pub gui_mode: bool,
    pub show_version: bool,
    pub uninstall: bool,
    pub purge_data: bool,
    pub assume_yes: bool,
}

/// Parses the flat flag list (`--remote-token`/`--server`/`--dir`/`--with-python`/`--with-node`/`--with-voice`/`--with-whisper`/`--with-graphify`/`--with-prompt-guard`/`--prompt-guard-variant`/`--with-wireshark`/`--with-ghidra`/`--no-extras`/`--no-shortcut`/`--wait-pid`/`--restart-desktop`/`--cli`/`--gui`/`--uninstall`/`--purge-data`/`--yes`/`-y`/`--version`).
/// Automatically enables `uninstall = true` when invoked via an executable named `*uninstaller*`.
pub fn parse_args(args: &[String]) -> InstallerArgs {
    let mut remote_token = None;
    let mut remote_server = None;
    let mut install_dir_flag: Option<PathBuf> = None;
    let mut with_python = false;
    let mut with_node = false;
    let mut with_voice = false;
    let mut with_graphify = false;
    let mut with_prompt_guard = false;
    let mut prompt_guard_variant = "86m".to_string();
    let mut experience_mode: Option<String> = None;
    let mut security_profile: Option<String> = None;
    let mut sandbox_backend: Option<String> = None;
    let mut prompt_guard_fail_closed = false;
    let mut allow_session_live_lease = false;
    let mut setup_wsl_bwrap = false;
    let mut build_sandbox_image = false;
    let mut no_security_setup = false;
    let mut with_wireshark = false;
    let mut with_ghidra = false;
    let mut no_extras = false;
    let mut no_shortcut = false;
    let mut wait_pid: Option<u32> = None;
    let mut restart_desktop = false;
    let mut cli_mode = false;
    let mut gui_mode = false;
    let mut show_version = false;
    let mut uninstall = args
        .first()
        .and_then(|p| Path::new(p).file_stem())
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem.to_ascii_lowercase().contains("uninstaller"));
    let mut purge_data = false;
    let mut assume_yes = false;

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
        } else if args[i] == "--wait-pid" && i + 1 < args.len() {
            wait_pid = args[i + 1].trim().parse::<u32>().ok().filter(|p| *p > 0);
            i += 1;
        } else if args[i] == "--with-python" {
            with_python = true;
        } else if args[i] == "--with-node" {
            with_node = true;
        } else if args[i] == "--with-voice" || args[i] == "--with-whisper" {
            with_voice = true;
        } else if args[i] == "--with-graphify" {
            with_graphify = true;
        } else if args[i] == "--with-prompt-guard" {
            with_prompt_guard = true;
        } else if args[i] == "--prompt-guard-variant" && i + 1 < args.len() {
            with_prompt_guard = true;
            prompt_guard_variant = normalize_prompt_guard_variant(&args[i + 1]).to_string();
            i += 1;
        } else if let Some(val) = args[i].strip_prefix("--prompt-guard-variant=") {
            with_prompt_guard = true;
            prompt_guard_variant = normalize_prompt_guard_variant(val).to_string();
        } else if args[i] == "--experience-mode" && i + 1 < args.len() {
            experience_mode = Some(normalize_experience_mode(&args[i + 1]).to_string());
            i += 1;
        } else if let Some(val) = args[i].strip_prefix("--experience-mode=") {
            experience_mode = Some(normalize_experience_mode(val).to_string());
        } else if args[i] == "--easy-mode" {
            experience_mode = Some("easy".to_string());
        } else if args[i] == "--developer-mode" || args[i] == "--dev-mode" {
            experience_mode = Some("developer".to_string());
        } else if args[i] == "--security-profile" && i + 1 < args.len() {
            security_profile = Some(normalize_security_profile(&args[i + 1]).to_string());
            i += 1;
        } else if let Some(val) = args[i].strip_prefix("--security-profile=") {
            security_profile = Some(normalize_security_profile(val).to_string());
        } else if args[i] == "--sandbox-backend" && i + 1 < args.len() {
            sandbox_backend = Some(normalize_sandbox_backend(&args[i + 1]).to_string());
            i += 1;
        } else if let Some(val) = args[i].strip_prefix("--sandbox-backend=") {
            sandbox_backend = Some(normalize_sandbox_backend(val).to_string());
        } else if args[i] == "--prompt-guard-fail-closed" {
            prompt_guard_fail_closed = true;
        } else if args[i] == "--allow-live-lease" || args[i] == "--allow-session-live-lease" {
            allow_session_live_lease = true;
        } else if args[i] == "--setup-wsl-bwrap" {
            setup_wsl_bwrap = true;
        } else if args[i] == "--build-sandbox-image" {
            build_sandbox_image = true;
        } else if args[i] == "--no-build-sandbox-image" {
            build_sandbox_image = false;
        } else if args[i] == "--no-security-setup" {
            no_security_setup = true;
        } else if args[i] == "--with-wireshark" {
            with_wireshark = true;
        } else if args[i] == "--with-ghidra" {
            with_ghidra = true;
        } else if args[i] == "--no-extras" {
            no_extras = true;
        } else if args[i] == "--no-shortcut" {
            no_shortcut = true;
        } else if args[i] == "--restart-desktop" {
            restart_desktop = true;
        } else if args[i] == "--cli" {
            cli_mode = true;
        } else if args[i] == "--gui" {
            gui_mode = true;
        } else if args[i] == "--uninstall" || args[i] == "uninstall" {
            uninstall = true;
        } else if args[i] == "--purge-data" || args[i] == "--purge" {
            purge_data = true;
        } else if args[i] == "--yes" || args[i] == "-y" {
            assume_yes = true;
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
        with_prompt_guard,
        prompt_guard_variant,
        experience_mode,
        security_profile,
        sandbox_backend,
        prompt_guard_fail_closed,
        allow_session_live_lease,
        setup_wsl_bwrap,
        build_sandbox_image,
        no_security_setup,
        with_wireshark,
        with_ghidra,
        no_extras,
        no_shortcut,
        wait_pid,
        restart_desktop,
        cli_mode,
        gui_mode,
        show_version,
        uninstall,
        purge_data,
        assume_yes,
    }
}

/// Target path for one embedded state file: `state.db` → the standard StateDb seed (hermes.db),
/// `plugins/*` next to the EXEs (the gateway scans `<exe_dir>\plugins`), everything else under
/// the state root.
pub fn state_dest(rel: &str, state_root: &Path, install_dir: &Path) -> PathBuf {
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
pub fn should_overwrite_on_reinstall(rel: &str) -> bool {
    rel == "capability-seed.json"
        || rel.starts_with("plugins/")
        || rel.starts_with("skills/")
        || rel.starts_with("optional-mcps/")
}

/// Never ship user/agent artifacts, media, screenshots, workspace outputs,
/// SQLite lock/WAL sidecars, or personal memory files via installer.
pub fn should_skip_bundled_artifact(rel: &str) -> bool {
    let fname_lower = rel
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel)
        .to_ascii_lowercase();
    rel.starts_with("artifacts/")
        || rel.starts_with("media/")
        || rel.starts_with("screenshots/")
        || rel.starts_with("workspace/")
        || rel.starts_with("backups/")
        || rel.ends_with(".db-shm")
        || rel.ends_with(".db-wal")
        || rel.ends_with(".db-journal")
        || matches!(
            fname_lower.as_str(),
            "memory.md" | "user.md" | "memory_archive.md" | "folder_memory.md"
        )
}

pub fn desktop_bin_name() -> &'static str {
    if cfg!(windows) {
        "hermes-desktop.exe"
    } else {
        "hermes-desktop"
    }
}

pub fn cli_bin_name() -> &'static str {
    if cfg!(windows) {
        "rusty_hermes.exe"
    } else {
        "rusty_hermes"
    }
}

/// Extracts the executable path from a Windows registry command (`"C:\...\hermes-desktop.exe" "%1"`)
/// or Linux `.desktop` `Exec=` value (`"/home/u/.local/bin/hermes-desktop" %U`).
pub fn extract_exe_from_command_line(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim()
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.split('\'').next().unwrap_or("").trim()
    } else {
        trimmed.split_whitespace().next().unwrap_or("").trim()
    };
    if candidate.is_empty() {
        None
    } else {
        Some(PathBuf::from(candidate))
    }
}

pub fn is_valid_existing_install_dir(dir: &Path) -> bool {
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    if lower.contains(r"\target\") || lower.contains("/target/") {
        return false;
    }
    #[cfg(not(windows))]
    if matches!(lower.as_str(), "/usr/bin" | "/bin" | "/usr/local/bin") {
        return false;
    }
    dir.join(desktop_bin_name()).is_file()
        || dir
            .join(if cfg!(windows) {
                "rusty-hermes-desktop.exe"
            } else {
                "rusty-hermes-desktop"
            })
            .is_file()
        || dir.join(cli_bin_name()).is_file()
        || dir
            .join(if cfg!(windows) {
                "hermes-cli.exe"
            } else {
                "hermes-cli"
            })
            .is_file()
}

/// Removes unlocked legacy/hot-replace `*.old` / `*.old.exe` Hermes binaries left behind by prior updates.
pub fn cleanup_stale_old_binaries(install_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(install_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let is_old_backup = fname.ends_with(".old") || fname.ends_with(".old.exe");
        let is_hermes_bin = fname.starts_with("hermes")
            || fname.starts_with("rusty-hermes")
            || fname.starts_with("rusty_hermes")
            || fname.starts_with("liblzma-5")
            || fname.starts_with("webview2loader");
        if is_old_backup && is_hermes_bin && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Rejects any symlink or Windows junction/reparse point along `root -> target` so reinstalls
/// never overwrite arbitrary files outside the intended install/state directory.
pub fn ensure_no_symlink_components(root: &Path, target: &Path) -> Result<()> {
    let rel = target.strip_prefix(root).with_context(|| {
        format!(
            "Zielpfad liegt außerhalb des Basisverzeichnisses: {} (Basis: {})",
            target.display(),
            root.display()
        )
    })?;
    let mut cur = root.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur)
        && is_symlink_or_reparse_meta(&meta)
    {
        anyhow::bail!(
            "Symlink/Reparse-Point im Zielpfad aus Sicherheitsgründen abgelehnt: {}",
            cur.display()
        );
    }
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && is_symlink_or_reparse_meta(&meta)
        {
            anyhow::bail!(
                "Symlink/Reparse-Point im Zielpfad aus Sicherheitsgründen abgelehnt: {}",
                cur.display()
            );
        }
    }
    Ok(())
}

pub fn install_timestamp_tag() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

/// Computes the deterministic backup directory path `<state_root>/backups/reinstall-<tag>`.
pub fn make_reinstall_backup_dir(state_root: &Path, timestamp_tag: &str) -> PathBuf {
    let clean_tag: String = timestamp_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let suffix = if clean_tag.is_empty() {
        "0".to_string()
    } else {
        clean_tag
    };
    state_root.join("backups").join(format!("reinstall-{suffix}"))
}

/// Preserves locally modified bundled files under `<state_root>/backups/reinstall-<tag>/<rel>`,
/// rejecting path traversal (`..`) or symlink escapes.
pub fn backup_modified_state_file(
    state_root: &Path,
    backup_tag: &str,
    rel: &str,
    existing_bytes: &[u8],
) -> Result<PathBuf> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || Path::new(rel)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)))
    {
        anyhow::bail!("Unsicherer relativer Backup-Pfad abgelehnt: {rel}");
    }
    let bdir = make_reinstall_backup_dir(state_root, backup_tag);
    let bdest = bdir.join(rel);
    ensure_no_symlink_components(state_root, &bdest)?;
    if let Some(bp) = bdest.parent() {
        fs::create_dir_all(bp)?;
    }
    fs::write(&bdest, existing_bytes)?;
    Ok(bdest)
}

/// Atomically stages and commits all embedded binaries into `install_dir`.
///
/// - Cleans up stale unlocked `*.old` files from prior updates.
/// - Stages every binary to `.name.new.<pid>` BEFORE modifying any existing binary (prevents torn updates).
/// - On Windows, if an existing `.exe`/`.dll` is locked by a running Hermes process (`os error 5` or `32`),
///   renames the locked image to `<name>.<ts>_<pid>.old` and atomically moves the new binary into place.
/// - Rolls back all committed entries if any binary cannot be committed.
pub fn install_binaries_atomic(
    install_dir: &Path,
    items: &[(&str, &[u8])],
    on_progress: &mut dyn FnMut(u8, &str),
) -> Result<(u64, bool, usize)> {
    let cleaned_old = cleanup_stale_old_binaries(install_dir);
    if cleaned_old > 0 {
        on_progress(
            8,
            &format!(
                "✔ {cleaned_old} veraltete .old-Backup-Dateien aus früheren Updates bereinigt."
            ),
        );
    }

    let pid = std::process::id();
    let ts = install_timestamp_tag();
    let total_files = items.len().max(1);

    // Phase 1: Stage every file first so a write failure never leaves a half-updated directory.
    let mut staged: Vec<(&str, PathBuf, PathBuf, usize)> = Vec::with_capacity(items.len());
    for (name, source) in items {
        let dest = install_dir.join(name);
        #[cfg(windows)]
        ensure_no_symlink_components(install_dir, &dest)?;
        let stage_path = install_dir.join(format!(".{name}.new.{pid}"));
        if let Err(err) = fs::write(&stage_path, source) {
            for (_, sp, _, _) in &staged {
                let _ = fs::remove_file(sp);
            }
            let _ = fs::remove_file(&stage_path);
            return Err(err).with_context(|| {
                format!(
                    "Staging fehlgeschlagen ({name}) — keine bestehenden Dateien wurden verändert: {}",
                    stage_path.display()
                )
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o755)) {
                for (_, sp, _, _) in &staged {
                    let _ = fs::remove_file(sp);
                }
                let _ = fs::remove_file(&stage_path);
                return Err(err)
                    .with_context(|| format!("chmod +x fehlgeschlagen: {}", stage_path.display()));
            }
        }
        staged.push((*name, stage_path, dest, source.len()));
    }

    // Phase 2: Commit staged binaries with full rollback on any error.
    let mut committed: Vec<(PathBuf, Option<PathBuf>)> = Vec::with_capacity(staged.len());
    let mut total_bytes: u64 = 0;
    let mut hot_replaced_running = false;

    for (idx, (name, stage_path, dest, size)) in staged.iter().enumerate() {
        let mut moved_old: Option<PathBuf> = None;

        #[cfg(unix)]
        let commit_res: std::io::Result<()> = {
            if let Ok(meta) = fs::symlink_metadata(dest) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::IsADirectory,
                        "Zielpfad ist ein Verzeichnis",
                    ))
                } else if meta.file_type().is_symlink() {
                    fs::remove_file(dest).and_then(|_| fs::rename(stage_path, dest))
                } else {
                    let old_path = install_dir.join(format!("{name}.{ts}_{pid}.old"));
                    match fs::rename(dest, &old_path) {
                        Ok(()) => {
                            moved_old = Some(old_path);
                            fs::rename(stage_path, dest)
                        }
                        Err(_) => fs::remove_file(dest).and_then(|_| fs::rename(stage_path, dest)),
                    }
                }
            } else {
                fs::rename(stage_path, dest)
            }
        };

        #[cfg(windows)]
        let commit_res: std::io::Result<()> = {
            if let Ok(meta) = fs::symlink_metadata(dest)
                && meta.is_dir()
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Zielpfad ist ein Verzeichnis",
                ))
            } else if fs::symlink_metadata(dest).is_ok() {
                let old_path = install_dir.join(format!("{name}.{ts}_{pid}.old"));
                match fs::rename(dest, &old_path) {
                    Ok(()) => {
                        moved_old = Some(old_path);
                        fs::rename(stage_path, dest)
                    }
                    Err(e) => Err(e),
                }
            } else {
                fs::rename(stage_path, dest)
            }
        };

        if let Err(err) = commit_res {
            for (_, sp, _, _) in &staged[idx..] {
                let _ = fs::remove_file(sp);
            }
            if let Some(old) = moved_old {
                let _ = fs::rename(&old, dest);
            }
            for (c_dest, c_old) in committed.into_iter().rev() {
                let _ = fs::remove_file(&c_dest);
                if let Some(old) = c_old {
                    let _ = fs::rename(&old, &c_dest);
                }
            }
            if matches!(err.raw_os_error(), Some(5) | Some(32)) {
                anyhow::bail!(
                    "Datei ist gesperrt ({name} läuft noch oder fehlende Schreibrechte, OS-Fehler {:?}) — alle Änderungen wurden sauber zurückgerollt. Bitte Rusty Hermes schließen oder mit passenden Rechten starten: {}",
                    err.raw_os_error(),
                    dest.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "Atomares Ersetzen fehlgeschlagen ({name}) — vorheriger Stand wurde wiederhergestellt: {}",
                    dest.display()
                )
            });
        }

        committed.push((dest.clone(), moved_old));
        total_bytes += *size as u64;
        let pct = 10 + (((idx + 1) * 55) / total_files) as u8;
        on_progress(
            pct,
            &format!(
                "✔ Kopiert (aus Installer): {}  [{:.1} MB]",
                name,
                *size as f64 / 1_048_576.0
            ),
        );
    }

    for (_, old_opt) in committed {
        if let Some(old) = old_opt
            && fs::remove_file(&old).is_err()
        {
            hot_replaced_running = true;
        }
    }

    if hot_replaced_running {
        on_progress(
            66,
            "ℹ Laufende Rusty-Hermes-Instanz erkannt — Binaries wurden unterbrechungsfrei aktualisiert (Neustart aktiviert die neue Version).",
        );
    }

    Ok((total_bytes, hot_replaced_running, cleaned_old))
}

/// Strips Windows verbatim path prefixes (`\\?\C:\...` -> `C:\...`, `\\?\UNC\srv\share` -> `\\srv\share`)
/// so install paths written to `PATH`, `.lnk` shortcuts, and logs remain normal Win32 paths.
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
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

pub fn canonicalize_install_dir(install_dir: PathBuf) -> Result<PathBuf> {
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

pub fn validate_remote_server_url(raw: &str) -> Result<String> {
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

pub fn validate_remote_token(raw: &str) -> Result<String> {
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

pub fn escape_ps_single_quoted(raw: &str) -> String {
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

pub fn sanitize_desktop_field(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
        .collect()
}

pub fn render_linux_desktop_entry(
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

/// Validates `node --version` output and returns the first trimmed version line (e.g. `"v22.14.0"`).
pub fn parse_node_version_output(raw: &str) -> Option<String> {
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

pub fn voice_venv_dir(state_root: &Path) -> PathBuf {
    state_root.join("venv")
}

pub fn voice_venv_python(state_root: &Path) -> PathBuf {
    let vdir = voice_venv_dir(state_root);
    if cfg!(windows) {
        vdir.join("Scripts").join("python.exe")
    } else {
        vdir.join("bin").join("python3")
    }
}

pub fn graphify_venv_bin(state_root: &Path) -> PathBuf {
    let vdir = voice_venv_dir(state_root);
    if cfg!(windows) {
        vdir.join("Scripts").join("graphify.exe")
    } else {
        vdir.join("bin").join("graphify")
    }
}

pub fn upsert_shell_path_block(existing: &str, export_dirs: &[PathBuf]) -> String {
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

/// Returns true iff `raw` is a valid 64-character lowercase or uppercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

/// Computes lowercase hex-encoded SHA-256 digest of `bytes`.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Fail-closed SHA-256 verification of raw payload bytes against an expected 64-hex digest.
pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        anyhow::bail!("Ungültige erwartete SHA-256-Prüfsumme: {expected_hex:?}");
    }
    let actual = compute_sha256_hex(bytes);
    if actual != expected {
        anyhow::bail!("SHA-256-Prüfung fehlgeschlagen: erwartet {expected}, erhalten {actual}");
    }
    Ok(())
}

/// Parses standard `SHASUMS256.txt` lines (`<64-hex>  <filename>` or `<64-hex> *<filename>`)
/// and returns the lowercase digest for `artifact_name` if valid.
pub fn parse_shasums256_entry(manifest: &str, artifact_name: &str) -> Option<String> {
    let target = artifact_name.trim();
    if target.is_empty() || target.contains("..") || target.contains('/') || target.contains('\\') {
        return None;
    }
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name_token) = parts.next() else {
            continue;
        };
        let cleaned_name = name_token.strip_prefix('*').unwrap_or(name_token);
        if cleaned_name == target && is_valid_sha256_hex(hash) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Verifies an artifact file inside `dir` against a `SHASUMS256.txt` manifest (fail-closed:
/// rejects path traversal, symlinks, missing manifest entries, and hash mismatches).
pub fn verify_manifest_file(dir: &Path, manifest: &str, artifact_name: &str) -> Result<String> {
    let expected = parse_shasums256_entry(manifest, artifact_name)
        .with_context(|| format!("Kein gültiger SHA-256-Eintrag im Manifest für {artifact_name}"))?;
    let target = dir.join(artifact_name);
    ensure_no_symlink_components(dir, &target)?;
    let bytes = fs::read(&target)
        .with_context(|| format!("Artefakt nicht lesbar: {}", target.display()))?;
    verify_sha256_bytes(&bytes, &expected)?;
    Ok(expected)
}

/// Binary filename for the installed uninstaller copy.
pub const fn uninstaller_bin_name() -> &'static str {
    if cfg!(windows) {
        "hermes-uninstaller.exe"
    } else {
        "hermes-uninstaller"
    }
}

/// Known filenames installed into `install_dir` that the uninstaller is permitted to delete.
pub const KNOWN_UNINSTALL_FILES: &[&str] = &[
    "hermes-desktop.exe",
    "rusty-hermes-desktop.exe",
    "hermes-cli.exe",
    "rusty_hermes.exe",
    "hermes-installer.exe",
    "hermes-uninstaller.exe",
    "hermes-remote-agent.exe",
    "hermes-dev-tools.exe",
    "WebView2Loader.dll",
    "liblzma-5.dll",
    "hermes-desktop",
    "rusty-hermes-desktop",
    "hermes-cli",
    "rusty_hermes",
    "hermes-installer",
    "hermes-uninstaller",
    "hermes-remote-agent",
    "hermes-dev-tools",
];

fn normalize_path_for_compare(p: &Path) -> String {
    let raw = strip_windows_verbatim_prefix(p.to_path_buf())
        .to_string_lossy()
        .replace('/', "\\");
    let trimmed = raw.trim_end_matches('\\');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        p.to_string_lossy().trim_end_matches('/').to_string()
    }
}

/// Safety guard: refuses root, OS system directories, or top-level user profile / AppData folders
/// so `--uninstall --dir <path>` can never damage system or unrelated user directories.
pub fn is_safe_uninstall_dir(dir: &Path) -> bool {
    let clean = strip_windows_verbatim_prefix(dir.to_path_buf());
    let raw = clean.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Split on BOTH '/' and '\\' so Windows paths are parsed identically on Linux & Windows hosts.
    let without_drive = if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        &trimmed[2..]
    } else {
        trimmed
    };
    let norm_components: Vec<String> = without_drive
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(ToString::to_string)
        .collect();
    if norm_components.len() < 2 || norm_components.iter().any(|c| c == "..") {
        return false;
    }
    let lowered: Vec<String> = norm_components
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // Block Windows / POSIX system directories
    if matches!(
        lowered[0].as_str(),
        "windows" | "programdata" | "bin" | "sbin" | "etc" | "lib" | "lib64" | "var" | "boot" | "dev" | "proc" | "sys"
    ) {
        return false;
    }
    if (lowered[0] == "program files" || lowered[0] == "program files (x86)")
        && lowered.len() < 2
    {
        return false;
    }
    if lowered[0] == "usr" && lowered.len() <= 2 {
        return false;
    }

    // Refuse direct user profile, Desktop, Documents, AppData, or LocalAppData roots
    let dir_key = normalize_path_for_compare(&clean);
    for env_key in ["USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA", "ProgramFiles", "SystemRoot"] {
        if let Ok(val) = env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let env_path = PathBuf::from(trimmed);
                if normalize_path_for_compare(&env_path) == dir_key {
                    return false;
                }
                for protected_sub in ["Desktop", "Documents", "Downloads", "AppData", "Local"] {
                    if normalize_path_for_compare(&env_path.join(protected_sub)) == dir_key {
                        return false;
                    }
                }
            }
        }
    }

    true
}

/// Stricter safety guard for `--purge-data` on `state_root`: requires `is_safe_uninstall_dir`
/// AND requires the folder name (or parent) to clearly identify a Hermes state directory.
pub fn is_safe_purge_state_dir(dir: &Path) -> bool {
    if !is_safe_uninstall_dir(dir) {
        return false;
    }
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    lower.contains("hermes")
}

/// Removes the managed `# >>> rusty-hermes PATH >>> ... # <<< rusty-hermes PATH <<<` block from shell RC text.
pub fn remove_shell_path_block(existing: &str) -> String {
    upsert_shell_path_block(existing, &[])
}

/// Removes `target` from a PATH string delimited by `sep` (`';'` on Windows, `':'` on Unix).
/// Returns `(new_path, changed)`.
pub fn remove_dir_from_path_list(path_env: &str, target: &Path, sep: char) -> (String, bool) {
    let target_norm = if sep == ';' {
        strip_windows_verbatim_prefix(target.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .trim()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    } else {
        target
            .to_string_lossy()
            .trim()
            .trim_end_matches('/')
            .to_string()
    };

    let mut kept: Vec<&str> = Vec::new();
    let mut changed = false;
    for raw_part in path_env.split(sep) {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let cmp = if sep == ';' {
            part.replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        } else {
            part.trim_end_matches('/').to_string()
        };
        if cmp == target_norm {
            changed = true;
            continue;
        }
        kept.push(part);
    }
    (kept.join(&sep.to_string()), changed)
}
