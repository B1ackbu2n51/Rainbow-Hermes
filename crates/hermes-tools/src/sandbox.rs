//! OS-Kernel Sandboxing & Container-Isolation für Kindprozesse.
//!
//! - **Windows:** Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, optionale Memory-/Prozess-Limits),
//!   sodass Kindprozesse inkl. sämtlicher Enkelprozesse bei Timeout, Abort oder Drop atomar enden.
//! - **Unix / Linux:** Eigene Process-Groups (`setpgid(0, 0)` + `killpg(-pid, SIGKILL)`),
//!   optionales `RLIMIT_AS` sowie direkte **Linux Landlock LSM**-Syscalls (ABI >= 1).
//! - **Backend-Wrapper:** Optionale Isolation via `bubblewrap` (`bwrap`), `docker` oder `podman`
//!   über `permissions.sandbox_backend`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Parst `permissions.sandbox_mode` strikt und fail-closed.
///
/// Erlaubte Werte:
/// - leer / fehlend / `"project"` / UI-Label mit `"Projektordner"` → `Ok("project")`
/// - `"home"` / UI-Label mit `"Benutzerprofil"` → `Ok("home")`
/// - `"unrestricted"` / UI-Label mit `"Uneingeschränkt"` oder `"Unbeschränkt"` → `Ok("unrestricted")`
/// - Jeder unbekannte Wert (z. B. Tippfehler `"projct"`) → `Err(...)` (NIEMALS stiller Fallback auf `"unrestricted"`!).
pub fn parse_sandbox_mode(raw: &str) -> Result<&'static str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("project")
        || trimmed.to_ascii_lowercase().contains("projektordner")
    {
        return Ok("project");
    }
    if trimmed.eq_ignore_ascii_case("home")
        || trimmed.to_ascii_lowercase().contains("benutzerprofil")
    {
        return Ok("home");
    }
    if trimmed.eq_ignore_ascii_case("unrestricted")
        || trimmed.contains("Uneingeschränkt")
        || trimmed.contains("uneingeschränkt")
        || trimmed.contains("Unbeschränkt")
        || trimmed.contains("unbeschränkt")
        || trimmed.to_ascii_lowercase().contains("uneingeschraenkt")
        || trimmed.to_ascii_lowercase().contains("unbeschraenkt")
    {
        return Ok("unrestricted");
    }
    Err(format!(
        "Ungültiger permissions.sandbox_mode '{}' — erlaubt sind: project, home, unrestricted (Fail-Closed: Ausführung abgelehnt)",
        trimmed
    ))
}

/// Optionale Ressourcen-Limits & OS-Sandbox-Konfiguration für Kindprozesse.
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    pub max_memory_mb: Option<u64>,
    pub max_processes: Option<u32>,
    /// `"project"` | `"home"` | `"unrestricted"` — steuert Linux Landlock LSM in `pre_exec`.
    /// Ein unbekannter Konfigurationswert wird als `"invalid:<wert>"` gespeichert und von
    /// `validate()` / `execute_sandboxed_command()` fail-closed abgelehnt (niemals `"unrestricted"`).
    pub sandbox_mode: Option<String>,
    /// Projektverzeichnis für `sandbox_mode == "project"`.
    pub project_dir: Option<PathBuf>,
    /// Zusätzliche allgemein freigegebene Arbeitsverzeichnisse (`terminal.workspace_dirs`, v0.5.7).
    pub extra_workspace_dirs: Vec<PathBuf>,
    /// v0.5.11: Isoliertes Read-Only-Ablageverzeichnis für Chat-Anhänge der aktiven (oder Eltern-)
    /// Session. Wird in Docker/Podman/bwrap/wsl_bwrap als `/attachments:ro` eingebunden, in
    /// Linux-Landlock als RO-Regel registriert und im OS-Backend als `$HERMES_ATTACHMENTS_DIR` übergeben.
    pub session_attachments_dir: Option<PathBuf>,
    /// v0.5.13: Isoliertes persistentes RW-Sandbox-Verzeichnis der aktiven Session (`/sandbox:rw`,
    /// `$HERMES_SANDBOX_DIR`).
    pub session_sandbox_dir: Option<PathBuf>,
    /// v0.5.13: Optional geerbtes schreibgeschütztes Sandbox-Verzeichnis einer authentischen
    /// Eltern-Session (`/parent-sandbox:ro` für Subagenten).
    pub parent_sandbox_dir: Option<PathBuf>,
    /// v0.5.13: Wenn `true` (Normalfall im Sandbox-Modus ohne Lease), werden `project_dir` und
    /// `extra_workspace_dirs` standardmäßig schreibgeschützt (`:ro` / `--ro-bind` / Landlock RO)
    /// eingebunden — Ausnahmen nur für Ordner in `writable_workspace_dirs` (oder per Lease).
    pub workspace_readonly: bool,
    /// v0.5.13: Explizit je Ordner auch im Sandbox-Modus ohne Lease schreibbare Arbeitsverzeichnisse
    /// (`terminal.sandbox_writable_dirs`).
    pub writable_workspace_dirs: Vec<PathBuf>,
    /// v0.5.13: Optionaler dedizierter Immer-Mount-Ordner (`/shared`, `terminal.sandbox_always_mount_dir`).
    pub always_mount_dir: Option<PathBuf>,
    /// v0.5.13: Modus des optionalen Immer-Mounts (`"off"` | `"ro"` | `"rw"`).
    pub always_mount_mode: String,
    /// v0.5.16: Schreibgeschütztes Skill-Verzeichnis (`/skills:ro`, `$HERMES_SKILLS_DIR`) für
    /// Container-/bwrap-/Landlock-/OS-Sandboxes.
    pub skills_dir: Option<PathBuf>,
    /// v0.5.16: Bereinigte Zeitzone (`TZ`) für Container-/bwrap-Sandboxes (z. B. `Europe/Berlin`
    /// oder POSIX-Fallback `LOC-1`), damit Zeitstempel im Container zur lokalen Uhrzeit passen.
    pub container_tz: Option<String>,
    /// v0.5.16 (Audit M4): `true`, wenn `container_tz` explizit per Config (`timezone`), Host-Env
    /// (`TZ`) oder Builder gesetzt wurde — natives Linux-`bwrap` lässt sonst `/etc/localtime` wirken.
    pub container_tz_explicit: bool,
    /// v0.5.13 (Audit H6): Konfigurierte `permissions.blocked_paths` (zusätzlich zu den Defaults),
    /// damit auch Container-/Landlock-Mounts (z. B. `/shared`) kundenspezifische Sperrpfade respektieren.
    pub blocked_paths: Vec<String>,
    /// RH-007: Steuert, ob Netzwerkzugriff in der Sandbox erlaubt ist (`permissions.sandbox_allow_network`).
    /// Standardmäßig `false` im Strict-Profil (`security.profile = strict`), sonst `true`.
    /// Bei `false` blockiert Linux Landlock ABI >= 4 sämtliche TCP-Connect-/Bind-Syscalls im Kernel.
    pub allow_network: bool,
    /// RH-007: Bei `true` (`permissions.sandbox_require_network_isolation = true` oder `security.profile = strict`)
    /// wird Shell-Ausführung fail-closed abgelehnt, wenn das aktive Backend keine vollständige
    /// Netzwerk-Namespace-Isolation (`bwrap`, `wsl_bwrap`, `docker`, `podman`) garantiert.
    pub require_network_isolation: bool,
    /// Spiegelt strikte Sicherheitsprofile (`strict` | `high` | `paranoid` | `enterprise` | `secure`).
    pub strict_profile: bool,
    /// RH-001 (Windows): Startet direkte Windows-`os`-Shell-Prozesse per `CreateRestrictedToken` +
    /// `CreateProcessAsUserW` (deaktivierte Privilegien + deaktivierte Administrators-SID +
    /// `CREATE_SUSPENDED` -> `ChildJobGuard` vor `ResumeThread`). Standardmäßig `true` im `project`-Modus.
    pub windows_restricted_token: bool,
    /// RH-001 (Windows): Setzt zusätzlich das Low Mandatory Integrity Level (`S-1-16-4096`)
    /// auf dem Restricted Token (`permissions.windows_low_integrity=true`). Blockiert im Kernel
    /// Schreibzugriffe auf Medium-/High-Integrity-Host-Objekte.
    pub windows_low_integrity: bool,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: None,
            max_processes: None,
            sandbox_mode: None,
            project_dir: None,
            extra_workspace_dirs: Vec::new(),
            session_attachments_dir: None,
            session_sandbox_dir: None,
            parent_sandbox_dir: None,
            workspace_readonly: false,
            writable_workspace_dirs: Vec::new(),
            always_mount_dir: None,
            always_mount_mode: "off".to_string(),
            skills_dir: None,
            container_tz: None,
            container_tz_explicit: false,
            blocked_paths: Vec::new(),
            allow_network: true,
            require_network_isolation: false,
            strict_profile: false,
            windows_restricted_token: false,
            windows_low_integrity: false,
        }
    }
}

pub fn is_strict_security_profile_value(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "strict" | "high" | "paranoid" | "enterprise" | "secure"
    )
}

/// v0.5.13 (Audit H7): Einheitliche Single-Source-of-Truth-Prüfung für Strict-Profile
/// (berücksichtigt `HERMES_SECURITY_PROFILE` + `security.profile` inkl. Aliase).
pub fn is_strict_security_profile_active(configs: &HashMap<String, String>) -> bool {
    std::env::var("HERMES_SECURITY_PROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .as_deref()
        .or_else(|| configs.get("security.profile").map(String::as_str))
        .is_some_and(is_strict_security_profile_value)
}

impl SandboxLimits {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let max_memory_mb = configs
            .get("permissions.sandbox_max_memory_mb")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0);
        let max_processes = configs
            .get("permissions.sandbox_max_processes")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&v| v > 0);
        let raw_sandbox = configs
            .get("permissions.sandbox_mode")
            .map(|s| s.trim())
            .unwrap_or("");
        let sandbox_mode = match parse_sandbox_mode(raw_sandbox) {
            Ok(mode) => Some(mode.to_string()),
            Err(_) => Some(format!("invalid:{raw_sandbox}")),
        };
        let project_dir = configs
            .get("terminal.cwd")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let extra_workspace_dirs = configs
            .get("terminal.workspace_dirs")
            .map(|v| {
                crate::guardrails::parse_workspace_dirs(v)
                    .into_iter()
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        let workspace_readonly = configs
            .get("permissions.sandbox_workspace_readonly")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off"))
            .unwrap_or(true);
        let writable_workspace_dirs = configs
            .get("terminal.sandbox_writable_dirs")
            .map(|v| {
                crate::guardrails::parse_workspace_dirs(v)
                    .into_iter()
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        let always_mount_dir = configs
            .get("terminal.sandbox_always_mount_dir")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let always_mount_mode = configs
            .get("terminal.sandbox_always_mount_mode")
            .map(|s| crate::guardrails::parse_always_mount_mode(s).to_string())
            .unwrap_or_else(|| "off".to_string());
        let (container_tz, container_tz_explicit) = resolve_effective_container_tz_with_source(configs);
        let blocked_paths = crate::guardrails::GuardrailConfig::from_configs(configs).blocked_paths;
        let strict_profile = is_strict_security_profile_active(configs);
        let allow_network = configs
            .get("permissions.sandbox_allow_network")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(!strict_profile);
        let require_network_isolation = configs
            .get("permissions.sandbox_require_network_isolation")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(strict_profile);
        let is_project_mode = sandbox_mode.as_deref() == Some("project");
        let windows_restricted_token = configs
            .get("permissions.windows_restricted_token")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(is_project_mode);
        let windows_low_integrity = configs
            .get("permissions.windows_low_integrity")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self {
            max_memory_mb,
            max_processes,
            sandbox_mode,
            project_dir,
            extra_workspace_dirs,
            session_attachments_dir: None,
            session_sandbox_dir: None,
            parent_sandbox_dir: None,
            workspace_readonly,
            writable_workspace_dirs,
            always_mount_dir,
            always_mount_mode,
            skills_dir: None,
            container_tz,
            container_tz_explicit,
            blocked_paths,
            allow_network,
            require_network_isolation,
            strict_profile,
            windows_restricted_token,
            windows_low_integrity,
        }
    }

    /// Prüft fail-closed, ob der konfigurierte `sandbox_mode` gültig ist und `project_dir`
    /// nicht im isolierten Chat-Anhangsverzeichnis (`/attachments`) bzw. im `project`-Modus auf
    /// einem Überordner davon liegt (Audit Round 3 Fail-Closed).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref mode) = self.sandbox_mode {
            let raw = mode.strip_prefix("invalid:").unwrap_or(mode.as_str());
            if mode.starts_with("invalid:") {
                return Err(format!(
                    "Ungültiger permissions.sandbox_mode '{}' — erlaubt sind: project, home, unrestricted (Fail-Closed: Ausführung abgelehnt)",
                    raw
                ));
            }
            parse_sandbox_mode(mode)?;
        }
        if let Some(ref pdir) = self.project_dir {
            let p_str = pdir.to_string_lossy();
            if !p_str.trim().is_empty() {
                let target_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(&p_str);
                if crate::guardrails::GuardrailConfig::is_virtual_attachment_path(&p_str)
                    || crate::guardrails::GuardrailConfig::path_in_any_attachments_root(&target_real)
                {
                    return Err(
                        "Fail-Closed: Arbeitsverzeichnis darf nicht im schreibgeschützten Chat-Anhangsverzeichnis (/attachments) liegen."
                            .to_string(),
                    );
                }
                if self.sandbox_mode.as_deref() == Some("project")
                    && crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(&p_str)
                {
                    return Err(
                        "Fail-Closed: Arbeitsverzeichnis im Modus 'project' darf kein Überordner des isolierten Chat-Anhangsverzeichnisses (/attachments) sein (bitte ein konkretes Projektverzeichnis wählen)."
                            .to_string(),
                    );
                }
                if crate::guardrails::GuardrailConfig::path_in_any_sandboxes_root(&target_real)
                    && self.session_sandbox_dir.as_ref().is_none_or(|own| {
                        let own_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(
                            &own.to_string_lossy(),
                        );
                        !crate::guardrails::GuardrailConfig::path_within_root(&target_real, &own_real)
                    })
                {
                    return Err(
                        "Fail-Closed: Arbeitsverzeichnis darf nicht im Sandbox-Ordner einer anderen Session liegen."
                            .to_string(),
                    );
                }
                if matches!(self.sandbox_mode.as_deref(), Some("project" | "home"))
                    && crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(&p_str)
                    && self.session_sandbox_dir.as_ref().is_none_or(|own| {
                        let own_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(
                            &own.to_string_lossy(),
                        );
                        !crate::guardrails::GuardrailConfig::path_within_root(&target_real, &own_real)
                    })
                {
                    return Err(
                        "Fail-Closed: Arbeitsverzeichnis darf kein Überordner fremder Session-Sandboxes (/sandboxes) sein (bitte ein konkretes Projektverzeichnis wählen)."
                            .to_string(),
                    );
                }
                if self.path_overlaps_skills(&p_str) {
                    return Err(
                        "Fail-Closed: Arbeitsverzeichnis darf sich nicht mit dem schreibgeschützten Skill-Verzeichnis (/skills) überlappen."
                            .to_string(),
                    );
                }
            }
        }
        // Audit M7 + v0.5.16 C2: Auch `extra_workspace_dirs` fail-closed gegen Attachments-/Sandboxes-/Skills-Überlappungen prüfen.
        for ex in &self.extra_workspace_dirs {
            let ex_str = ex.to_string_lossy();
            if ex_str.trim().is_empty() {
                continue;
            }
            if crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(&ex_str) {
                return Err(
                    "Fail-Closed: Zusatz-Arbeitsverzeichnis darf sich nicht mit dem Chat-Anhangsverzeichnis (/attachments) überlappen."
                        .to_string(),
                );
            }
            if crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(&ex_str) {
                return Err(
                    "Fail-Closed: Zusatz-Arbeitsverzeichnis darf sich nicht mit isolierten Session-Sandboxes (/sandboxes) überlappen."
                        .to_string(),
                );
            }
            if self.path_overlaps_skills(&ex_str) {
                return Err(
                    "Fail-Closed: Zusatz-Arbeitsverzeichnis darf sich nicht mit dem schreibgeschützten Skill-Verzeichnis (/skills) überlappen."
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    pub(crate) fn path_overlaps_skills(&self, raw: &str) -> bool {
        if crate::guardrails::GuardrailConfig::path_overlaps_any_skills_root(raw) {
            return true;
        }
        if let Some(ref sk) = self.skills_dir
            && let Some(sk_s) = sk.to_str().map(str::trim).filter(|s| !s.is_empty())
        {
            let cand_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(raw);
            let sk_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(sk_s);
            if !crate::guardrails::GuardrailConfig::is_unsafe_skills_mount_candidate(sk_s, &sk_real)
                && (crate::guardrails::GuardrailConfig::path_within_root(&cand_real, &sk_real)
                    || crate::guardrails::GuardrailConfig::path_within_root(&sk_real, &cand_real))
            {
                return true;
            }
        }
        false
    }

    /// RH-007 / RH-001 (Fail-Closed): Validiert zusätzlich zum `sandbox_mode`, ob das gewählte
    /// `SandboxBackend` die geforderte Netzwerk-/Host-Isolation erfüllt.
    pub fn validate_for_backend(&self, backend: &SandboxBackend) -> Result<(), String> {
        self.validate()?;
        let backend_has_network_ns = matches!(
            backend,
            SandboxBackend::Bwrap
                | SandboxBackend::WslBwrap
                | SandboxBackend::Docker(_)
                | SandboxBackend::Podman(_)
        );
        if cfg!(windows) && self.strict_profile && matches!(backend, SandboxBackend::Os) {
            return Err(
                "Fail-Closed (RH-001/RH-007): Windows-Standardmodus 'os' bietet im Strict-Profil (security.profile=strict) keine vollständige Dateisystem- und Netzwerk-Namespace-Isolation unter derselben Benutzer-SID. Bitte permissions.sandbox_backend auf wsl_bwrap oder docker setzen."
                    .to_string(),
            );
        }
        if self.require_network_isolation && !backend_has_network_ns {
            let rec = if cfg!(windows) {
                "wsl_bwrap oder docker"
            } else {
                "bwrap oder docker"
            };
            return Err(format!(
                "Fail-Closed (RH-007): Netzwerk-Namespace-Isolation ist erforderlich (security.profile=strict oder permissions.sandbox_require_network_isolation=true), aber aktives Backend 'os' bietet keine vollständige Netzwerk-Namespace-Isolation (TCP+UDP+DNS). Bitte permissions.sandbox_backend auf {rec} setzen."
            ));
        }
        Ok(())
    }

    pub fn with_network_allowed(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self
    }

    pub fn with_require_network_isolation(mut self, required: bool) -> Self {
        self.require_network_isolation = required;
        self
    }

    pub fn with_strict_profile(mut self, strict: bool) -> Self {
        self.strict_profile = strict;
        if strict {
            self.allow_network = false;
            self.require_network_isolation = true;
            self.windows_restricted_token = true;
        }
        self
    }

    pub fn with_windows_restricted_token(mut self, enabled: bool) -> Self {
        self.windows_restricted_token = enabled;
        self
    }

    pub fn with_windows_low_integrity(mut self, enabled: bool) -> Self {
        self.windows_low_integrity = enabled;
        if enabled {
            self.windows_restricted_token = true;
        }
        self
    }

    /// v0.5.13 (Stufe-1-Lease): Öffnet alle konfigurierten Arbeitsverzeichnisse zum Schreiben (`rw`),
    /// behält jedoch Container-/Namespace-/Pfad-Isolation für den Rest des PCs bei!
    pub fn with_workspace_lease(mut self) -> Self {
        self.workspace_readonly = false;
        self
    }

    /// Aktiviert explizit vom Menschen freigegebene Live-PC-Ausführung (1-Shot oder zeitlich
    /// begrenzter Stufe-2-Live-PC-Lease). Hebt das Sandbox-Strict-/Namespace-Gate, Restricted-Token/
    /// Landlock-Projektzaun sowie das isolierte Sandbox-RAM-Limit (`sandbox_max_memory_mb`, v0.6.0)
    /// für diesen direkten Host-Aufruf auf (`blocked_paths`, `prevent_destructive`,
    /// `is_credential_store_command`, Audit-Log und Job-Object/Process-Group-Cleanup bleiben bestehen).
    pub fn with_live_host_execution(mut self) -> Self {
        self.strict_profile = false;
        self.require_network_isolation = false;
        self.allow_network = true;
        self.windows_restricted_token = false;
        self.windows_low_integrity = false;
        self.workspace_readonly = false;
        self.max_memory_mb = None;
        self.sandbox_mode = Some("unrestricted".to_string());
        self
    }

    /// Ergänzt/überschreibt das effektive Arbeitsverzeichnis (für Landlock `project`-Modus).
    pub fn with_working_dir(mut self, dir: Option<&str>) -> Self {
        if let Some(d) = dir.map(str::trim).filter(|s| !s.is_empty()) {
            self.project_dir = Some(PathBuf::from(d));
        } else if self.project_dir.is_none() {
            self.project_dir = std::env::current_dir().ok();
        }
        self
    }

    /// Ergänzt zusätzliche freigegebene Arbeitsverzeichnisse für `bwrap`/`wsl_bwrap`/`docker`/Landlock.
    pub fn with_extra_workspace_dirs<I, P>(mut self, dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.extra_workspace_dirs = dirs.into_iter().map(Into::into).collect();
        self
    }

    /// v0.5.11: Bindet das isolierte Session-Anhangsverzeichnis schreibgeschützt (`/attachments:ro`)
    /// für Container-/bwrap-/Landlock-/OS-Sandboxes ein.
    pub fn with_session_attachments_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.session_attachments_dir = dir.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// v0.5.13: Bindet das isolierte RW-Sandbox-Verzeichnis der aktiven Session (`/sandbox:rw`) ein.
    pub fn with_session_sandbox_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.session_sandbox_dir = dir.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// v0.5.13: Bindet optional das schreibgeschützte Eltern-Sandbox-Verzeichnis (`/parent-sandbox:ro`) ein.
    pub fn with_parent_sandbox_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.parent_sandbox_dir = dir.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// v0.5.13: Steuert, ob Projekt-/Arbeitsverzeichnisse standardmäßig `:ro` gemountet werden.
    pub fn with_workspace_readonly(mut self, readonly: bool) -> Self {
        self.workspace_readonly = readonly;
        self
    }

    /// v0.5.13: Setzt die explizit auch im Sandbox-Modus schreibbaren Ordner (`terminal.sandbox_writable_dirs`).
    pub fn with_writable_workspace_dirs<I, P>(mut self, dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.writable_workspace_dirs = dirs.into_iter().map(Into::into).collect();
        self
    }

    /// v0.5.13: Setzt den optionalen Immer-Mount (`/shared`, `"off"` | `"ro"` | `"rw"`).
    pub fn with_always_mount(mut self, dir: Option<PathBuf>, mode: &str) -> Self {
        self.always_mount_dir = dir.filter(|p| !p.as_os_str().is_empty());
        self.always_mount_mode = crate::guardrails::parse_always_mount_mode(mode).to_string();
        self
    }

    /// v0.5.16: Bindet das Skill-Verzeichnis strikt schreibgeschützt (`/skills:ro`, `$HERMES_SKILLS_DIR`) ein.
    pub fn with_skills_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.skills_dir = dir.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// v0.5.16: Setzt die bereinigte Container-Zeitzone (`TZ`).
    pub fn with_container_tz(mut self, tz: Option<String>) -> Self {
        let clean = tz.and_then(|v| sanitize_container_tz(&v));
        self.container_tz_explicit = clean.is_some();
        self.container_tz = clean;
        self
    }

    /// Aktiviert explizit `sandbox_mode` + `project_dir` (Builder für Tests & Aufrufer).
    pub fn with_project_sandbox(mut self, mode: &str, dir: PathBuf) -> Self {
        self.sandbox_mode = match parse_sandbox_mode(mode) {
            Ok(norm) => {
                if norm == "project" {
                    self.windows_restricted_token = true;
                }
                Some(norm.to_string())
            }
            Err(_) => Some(format!("invalid:{}", mode.trim())),
        };
        self.project_dir = Some(dir);
        self
    }
}

pub const SANDBOX_DOCKERFILE: &str = include_str!("../../../Dockerfile.sandbox");
pub const DEFAULT_BASE_SANDBOX_IMAGE: &str = "alpine:3.23";
pub const DEFAULT_BUILT_SANDBOX_IMAGE: &str = "hermes-sandbox:dev";
pub const MINIMAL_BUILT_SANDBOX_IMAGE: &str = "hermes-sandbox:minimal";
pub const CONTAINER_SHELL_WRAPPER: &str =
    r#"if command -v bash >/dev/null 2>&1; then exec bash -c -- "$1"; else exec sh -c -- "$1"; fi"#;

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct SandboxImagePreset {
    pub image: &'static str,
    pub label: &'static str,
    pub summary: &'static str,
    pub builtin_variant: Option<&'static str>,
}

const SANDBOX_IMAGE_PRESETS: &[SandboxImagePreset] = &[
    SandboxImagePreset {
        image: DEFAULT_BUILT_SANDBOX_IMAGE,
        label: "Hermes Dev-Sandbox (Empfohlen)",
        summary: "Alpine 3.23 + bash, git, python3, nodejs, npm, gcc/make, jq, ripgrep, fd, patch, sqlite (~350–500 MB)",
        builtin_variant: Some("dev"),
    },
    SandboxImagePreset {
        image: MINIMAL_BUILT_SANDBOX_IMAGE,
        label: "Hermes Minimal-Sandbox",
        summary: "Alpine 3.23 + bash, git, python3, jq, ripgrep, fd, patch, sqlite ohne Node/GCC (~120 MB)",
        builtin_variant: Some("minimal"),
    },
    SandboxImagePreset {
        image: DEFAULT_BASE_SANDBOX_IMAGE,
        label: "Basis Alpine 3.23",
        summary: "Nacktes BusyBox/sh-Minimalimage (kein git/python/node/bash)",
        builtin_variant: None,
    },
    SandboxImagePreset {
        image: "python:3.14-slim",
        label: "Python 3.14 Slim",
        summary: "Debian Slim mit Python 3.14 (für Python-Workloads)",
        builtin_variant: None,
    },
    SandboxImagePreset {
        image: "node:26-alpine",
        label: "Node.js 26 LTS Alpine",
        summary: "Alpine mit Node.js 26 LTS & npm (für JS/TS-Workloads)",
        builtin_variant: None,
    },
    SandboxImagePreset {
        image: "rust:1-bookworm",
        label: "Rust Bookworm",
        summary: "Vollständige Rust-Toolchain (cargo/rustc/gcc, großes Image)",
        builtin_variant: None,
    },
];

pub fn sandbox_image_presets() -> &'static [SandboxImagePreset] {
    SANDBOX_IMAGE_PRESETS
}

#[derive(Debug, Clone)]
pub struct SandboxImageBuildReport {
    pub engine: String,
    pub variant: String,
    pub tag: String,
    pub verified_tools: Vec<String>,
}

/// Normalisiert den Variantennamen für `Dockerfile.sandbox` (`dev` | `minimal`).
pub fn normalize_sandbox_image_variant(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "dev" | "full" | "default" => Ok("dev"),
        "minimal" | "min" | "alpine" | "slim" => Ok("minimal"),
        other => Err(format!(
            "Unbekannte Sandbox-Image-Variante '{other}' — erlaubt sind: dev, minimal"
        )),
    }
}

/// Standard-Tag für eine eingebettete `Dockerfile.sandbox`-Variante.
pub fn default_tag_for_sandbox_variant(variant: &str) -> &'static str {
    if variant.eq_ignore_ascii_case("minimal") {
        MINIMAL_BUILT_SANDBOX_IMAGE
    } else {
        DEFAULT_BUILT_SANDBOX_IMAGE
    }
}

fn spawn_hidden_std_command(bin: &str) -> std::process::Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = std::process::Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Führt einen `std::process::Command` mit hartem Timeout aus, liest stdout/stderr parallel
/// (verhindert Pipe-Deadlocks) und beendet den Kindprozess bei Überschreitung sauber.
fn run_std_command_with_timeout(
    mut cmd: std::process::Command,
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    use std::time::Instant;

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Prozess konnte nicht gestartet werden: {e}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe {
            let _ = r.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            let _ = r.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(format!("Timeout nach {}s überschritten", timeout.as_secs()));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Fehler beim Warten auf Prozess: {e}"));
            }
        }
    };
    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn container_engine_on_path(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    let exe_name = if cfg!(windows) {
        format!("{bin}.exe")
    } else {
        bin.to_string()
    };
    std::env::split_paths(&paths).any(|dir| dir.join(&exe_name).is_file())
}

/// Löst eine Container-Engine strikt auf (`docker` oder `podman` — niemals beliebige Binaries).
pub fn resolve_container_engine(requested: &str) -> Result<&'static str, String> {
    match requested.trim().to_ascii_lowercase().as_str() {
        "docker" => {
            if container_engine_on_path("docker") {
                Ok("docker")
            } else {
                Err("Container-Engine 'docker' wurde nicht auf dem PATH gefunden.".to_string())
            }
        }
        "podman" => {
            if container_engine_on_path("podman") {
                Ok("podman")
            } else {
                Err("Container-Engine 'podman' wurde nicht auf dem PATH gefunden.".to_string())
            }
        }
        "" | "auto" => {
            if container_engine_on_path("docker") {
                Ok("docker")
            } else if container_engine_on_path("podman") {
                Ok("podman")
            } else {
                Err(
                    "Weder 'docker' noch 'podman' wurde auf dem PATH gefunden. Bitte Docker Desktop oder Podman installieren."
                        .to_string(),
                )
            }
        }
        other => Err(format!(
            "Ungültige Container-Engine '{other}' — erlaubt sind: auto, docker, podman"
        )),
    }
}

/// Strukturierte Live-Status-Diagnose für das konfigurierte Sandbox-Backend (`v0.5.18`).
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct SandboxLiveProbe {
    /// Maschineller Status: `ready` | `os_only` | `daemon_error` | `image_missing`
    /// | `engine_missing` | `wsl_missing` | `bwrap_missing` | `timeout` | `unsupported`
    pub state: String,
    /// `true`, wenn das gewählte Backend unmittelbar ausführungsbereit ist.
    pub ok: bool,
    /// `true`, wenn echte Dateisystem-/Container-Namespace-Isolation live aktiv ist.
    pub isolated: bool,
    /// Normalisiertes Backend (`docker` | `podman` | `wsl_bwrap` | `bwrap` | `os`).
    pub backend: String,
    /// Kurzer UI-Anzeigename (z. B. `Docker`, `WSL2 (bwrap)`, `Nur Live-PC (OS)`).
    pub backend_label: String,
    /// Kompakte 1-Zeilen-Statuszusammenfassung für Badge & Tooltip.
    pub summary: String,
    /// Bereinigte, gekürzte Fehlerdetail-Zeile (z. B. Docker-Daemon-Fehler).
    pub error_detail: Option<String>,
    /// Handlungsorientierter Hinweis zur Behebung.
    pub remediation_hint: Option<String>,
    /// Kopierbarer CLI-Befehl zur Behebung (sofern zutreffend).
    pub remediation_cmd: Option<String>,
}

fn sanitize_probe_diagnostic(raw: &str, max_chars: usize) -> Option<String> {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect::<String>();
    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    Some(out)
}

fn decode_wsl_output(bytes: &[u8]) -> String {
    // `wsl.exe --list --quiet` liefert unter Windows häufig UTF-16LE mit NUL-Bytes.
    if bytes.len() >= 2 && bytes.iter().skip(1).step_by(2).take(16).filter(|&&b| b == 0).count() >= 2 {
        let mut u16s = Vec::with_capacity(bytes.len() / 2);
        let start = if bytes.starts_with(&[0xFF, 0xFE]) { 2 } else { 0 };
        for &chunk in bytes[start..].as_chunks::<2>().0 {
            u16s.push(u16::from_le_bytes(chunk));
        }
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn resolve_wsl_exe_path() -> String {
    #[cfg(windows)]
    {
        if let Some(sysroot) = std::env::var_os("SystemRoot") {
            let p = std::path::PathBuf::from(sysroot)
                .join("System32")
                .join("wsl.exe");
            if p.is_file() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    "wsl.exe".to_string()
}

fn wsl_exe_available() -> bool {
    if container_engine_on_path("wsl") {
        return true;
    }
    #[cfg(windows)]
    {
        if let Some(sysroot) = std::env::var_os("SystemRoot") {
            let p = std::path::PathBuf::from(sysroot)
                .join("System32")
                .join("wsl.exe");
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

/// Führt eine echte Live-Prüfung für `docker` oder `podman` inkl. Image-Check & Fehlerdiagnose aus.
pub fn probe_container_engine_live(engine: &str, image: &str) -> SandboxLiveProbe {
    let (safe_engine, label) = match engine.trim().to_ascii_lowercase().as_str() {
        "podman" => ("podman", "Podman"),
        _ => ("docker", "Docker"),
    };
    let trimmed_img = image.trim();
    let candidate_image = if trimmed_img.is_empty() {
        DEFAULT_BASE_SANDBOX_IMAGE
    } else {
        trimmed_img
    };
    // Audit LOW-1: Image-Validierung vor PATH-Check, damit ungültige Image-Namen nicht maskiert werden.
    let Ok(safe_image) = validate_container_image(candidate_image) else {
        return SandboxLiveProbe {
            state: "daemon_error".to_string(),
            ok: false,
            isolated: false,
            backend: safe_engine.to_string(),
            backend_label: label.to_string(),
            summary: format!("{label}: Ungültiger Container-Image-Name"),
            error_detail: Some(format!(
                "Ungültiges Image: '{}'",
                sanitize_probe_diagnostic(candidate_image, 80).unwrap_or_default()
            )),
            remediation_hint: Some(
                "Setze ein gültiges Sandbox-Image oder baue das empfohlene hermes-sandbox:dev Image."
                    .to_string(),
            ),
            remediation_cmd: Some("rusty_hermes sandbox build-image --activate".to_string()),
        };
    };
    if !container_engine_on_path(safe_engine) {
        return SandboxLiveProbe {
            state: "engine_missing".to_string(),
            ok: false,
            isolated: false,
            backend: safe_engine.to_string(),
            backend_label: label.to_string(),
            summary: format!("{label} nicht installiert (nicht auf PATH)"),
            error_detail: Some(format!(
                "'{safe_engine}' wurde nicht auf dem System-PATH gefunden."
            )),
            remediation_hint: Some(if safe_engine == "docker" {
                "Installiere und starte Docker Desktop (oder wechsle per CLI auf wsl_bwrap)."
                    .to_string()
            } else {
                "Installiere Podman und starte die Podman-Machine (oder wechsle per CLI auf docker/wsl_bwrap)."
                    .to_string()
            }),
            remediation_cmd: Some(if cfg!(windows) {
                "rusty_hermes config set permissions.sandbox_backend wsl_bwrap".to_string()
            } else {
                "rusty_hermes config set permissions.sandbox_backend bwrap".to_string()
            }),
        };
    }

    let mut cmd = spawn_hidden_std_command(safe_engine);
    cmd.args(["image", "inspect", "--format", "{{.Id}}", &safe_image]);
    match run_std_command_with_timeout(cmd, std::time::Duration::from_secs(3)) {
        Ok(out) if out.status.success() => SandboxLiveProbe {
            state: "ready".to_string(),
            ok: true,
            isolated: true,
            backend: safe_engine.to_string(),
            backend_label: label.to_string(),
            summary: format!("{label} bereit ({safe_image})"),
            error_detail: None,
            remediation_hint: None,
            remediation_cmd: None,
        },
        Ok(out) => {
            let stderr_raw = String::from_utf8_lossy(&out.stderr);
            let lower = stderr_raw.to_ascii_lowercase();
            let detail = sanitize_probe_diagnostic(&stderr_raw, 220);
            let daemon_down = lower.contains("cannot connect")
                || lower.contains("unable to connect")
                || lower.contains("daemon")
                || lower.contains("pipe")
                || lower.contains("dockerdesktoplinuxengine")
                || lower.contains("connection refused")
                || lower.contains("error during connect")
                || lower.contains("permission denied")
                || lower.contains("podman machine")
                || lower.contains("no such file or directory")
                || lower.contains("is the docker daemon running");
            if daemon_down {
                SandboxLiveProbe {
                    state: "daemon_error".to_string(),
                    ok: false,
                    isolated: false,
                    backend: safe_engine.to_string(),
                    backend_label: label.to_string(),
                    summary: format!("{label}-Daemon nicht erreichbar"),
                    error_detail: detail.or_else(|| {
                        Some(format!(
                            "{label}-Daemon antwortet nicht (Dienst oder Docker Desktop gestoppt)."
                        ))
                    }),
                    remediation_hint: Some(if safe_engine == "docker" {
                        "Starte Docker Desktop (oder den Docker-Dienst) und klicke anschließend auf 'Neu prüfen'."
                            .to_string()
                    } else {
                        "Starte die Podman-Machine (`podman machine start`) und klicke auf 'Neu prüfen'."
                            .to_string()
                    }),
                    remediation_cmd: Some(if safe_engine == "podman" {
                        "podman machine start".to_string()
                    } else {
                        "docker info".to_string()
                    }),
                }
            } else {
                let pull_or_build = if safe_image.starts_with("hermes-sandbox:") {
                    "rusty_hermes sandbox build-image --activate".to_string()
                } else {
                    format!("{safe_engine} pull {safe_image}")
                };
                SandboxLiveProbe {
                    state: "image_missing".to_string(),
                    ok: false,
                    isolated: false,
                    backend: safe_engine.to_string(),
                    backend_label: label.to_string(),
                    summary: format!("{label} läuft, aber Image '{safe_image}' fehlt"),
                    error_detail: detail.or_else(|| {
                        Some(format!(
                            "Image '{safe_image}' wurde lokal nicht gefunden."
                        ))
                    }),
                    remediation_hint: Some(if safe_image.starts_with("hermes-sandbox:") {
                        "Baue das Dev-Sandbox-Image einmalig über die CLI (oder lade es) und prüfe erneut."
                            .to_string()
                    } else {
                        format!(
                            "Lade das konfigurierte Image mit `{safe_engine} pull {safe_image}` oder baue `hermes-sandbox:dev`."
                        )
                    }),
                    remediation_cmd: Some(pull_or_build),
                }
            }
        }
        Err(err) => {
            let is_timeout = err.to_ascii_lowercase().contains("timeout");
            SandboxLiveProbe {
                state: if is_timeout {
                    "timeout".to_string()
                } else {
                    "daemon_error".to_string()
                },
                ok: false,
                isolated: false,
                backend: safe_engine.to_string(),
                backend_label: label.to_string(),
                summary: if is_timeout {
                    format!("{label} antwortet nicht (Timeout nach 3 s)")
                } else {
                    format!("{label}-Prüfung fehlgeschlagen")
                },
                error_detail: sanitize_probe_diagnostic(&err, 220),
                remediation_hint: Some(format!(
                    "Prüfe, ob {label} vollständig gestartet ist (keine hängende Engine) und klicke auf 'Neu prüfen'."
                )),
                remediation_cmd: Some(format!("{safe_engine} info")),
            }
        }
    }
}

/// Führt eine echte Live-Prüfung für `wsl_bwrap` (Windows WSL2 + bubblewrap) aus.
pub fn probe_wsl_bwrap_live() -> SandboxLiveProbe {
    if !cfg!(windows) {
        return SandboxLiveProbe {
            state: "unsupported".to_string(),
            ok: false,
            isolated: false,
            backend: "wsl_bwrap".to_string(),
            backend_label: "WSL2 (bwrap)".to_string(),
            summary: "wsl_bwrap ist nur unter Windows verfügbar".to_string(),
            error_detail: Some(
                "Auf Linux/macOS bitte direkt `bwrap` oder `docker` als Sandbox-Backend nutzen."
                    .to_string(),
            ),
            remediation_hint: Some("Wechsle per CLI auf `bwrap` oder `docker`.".to_string()),
            remediation_cmd: Some(
                "rusty_hermes config set permissions.sandbox_backend bwrap".to_string(),
            ),
        };
    }
    if !wsl_exe_available() {
        return SandboxLiveProbe {
            state: "wsl_missing".to_string(),
            ok: false,
            isolated: false,
            backend: "wsl_bwrap".to_string(),
            backend_label: "WSL2 (bwrap)".to_string(),
            summary: "WSL2 nicht installiert (wsl.exe fehlt)".to_string(),
            error_detail: Some("`wsl.exe` wurde nicht gefunden.".to_string()),
            remediation_hint: Some(
                "Installiere WSL2 (`wsl --install`) oder nutze Docker als Sandbox-Backend."
                    .to_string(),
            ),
            remediation_cmd: Some("wsl --install".to_string()),
        };
    }
    let wsl_bin = resolve_wsl_exe_path();
    let mut list_cmd = spawn_hidden_std_command(&wsl_bin);
    list_cmd.args(["--list", "--quiet"]);
    match run_std_command_with_timeout(list_cmd, std::time::Duration::from_secs(2)) {
        Ok(out) if out.status.success() => {
            let decoded = decode_wsl_output(&out.stdout);
            let has_distro = decoded
                .lines()
                .map(|l| l.trim().trim_matches('\u{feff}'))
                .any(|l| !l.is_empty());
            if !has_distro {
                return SandboxLiveProbe {
                    state: "wsl_missing".to_string(),
                    ok: false,
                    isolated: false,
                    backend: "wsl_bwrap".to_string(),
                    backend_label: "WSL2 (bwrap)".to_string(),
                    summary: "WSL2 aktiv, aber keine Linux-Distribution installiert".to_string(),
                    error_detail: Some(
                        "`wsl.exe --list --quiet` meldet keine installierte Distro.".to_string(),
                    ),
                    remediation_hint: Some(
                        "Installiere eine WSL2-Distribution (z. B. Ubuntu) und danach `bubblewrap`."
                            .to_string(),
                    ),
                    remediation_cmd: Some("wsl --install -d Ubuntu".to_string()),
                };
            }
        }
        Ok(out) => {
            let detail = sanitize_probe_diagnostic(&decode_wsl_output(&out.stderr), 220)
                .or_else(|| sanitize_probe_diagnostic(&decode_wsl_output(&out.stdout), 220));
            return SandboxLiveProbe {
                state: "wsl_missing".to_string(),
                ok: false,
                isolated: false,
                backend: "wsl_bwrap".to_string(),
                backend_label: "WSL2 (bwrap)".to_string(),
                summary: "WSL2 nicht einsatzbereit".to_string(),
                error_detail: detail.or_else(|| {
                    Some("`wsl.exe --list --quiet` meldete einen Fehler.".to_string())
                }),
                remediation_hint: Some(
                    "Prüfe WSL2 (`wsl --status`) oder wechsle auf Docker.".to_string(),
                ),
                remediation_cmd: Some("wsl --status".to_string()),
            };
        }
        Err(err) => {
            return SandboxLiveProbe {
                state: "timeout".to_string(),
                ok: false,
                isolated: false,
                backend: "wsl_bwrap".to_string(),
                backend_label: "WSL2 (bwrap)".to_string(),
                summary: "WSL2 antwortet nicht (Timeout nach 2 s)".to_string(),
                error_detail: sanitize_probe_diagnostic(&err, 220),
                remediation_hint: Some(
                    "Starte die WSL2-Distro einmalig (`wsl --status`) und klicke auf 'Neu prüfen'."
                        .to_string(),
                ),
                remediation_cmd: Some("wsl --status".to_string()),
            };
        }
    }

    let mut bwrap_cmd = spawn_hidden_std_command(&wsl_bin);
    bwrap_cmd.args(["--exec", "sh", "-c", "command -v bwrap"]);
    match run_std_command_with_timeout(bwrap_cmd, std::time::Duration::from_secs(2)) {
        Ok(out) if out.status.success() => SandboxLiveProbe {
            state: "ready".to_string(),
            ok: true,
            isolated: true,
            backend: "wsl_bwrap".to_string(),
            backend_label: "WSL2 (bwrap)".to_string(),
            summary: "WSL2 + bubblewrap bereit (FS & Netzwerk isoliert)".to_string(),
            error_detail: None,
            remediation_hint: None,
            remediation_cmd: None,
        },
        Ok(out) => SandboxLiveProbe {
            state: "bwrap_missing".to_string(),
            ok: false,
            isolated: false,
            backend: "wsl_bwrap".to_string(),
            backend_label: "WSL2 (bwrap)".to_string(),
            summary: "WSL2 bereit, aber `bubblewrap` (bwrap) fehlt".to_string(),
            error_detail: sanitize_probe_diagnostic(&decode_wsl_output(&out.stderr), 220)
                .or_else(|| Some("`command -v bwrap` in WSL2 fand kein `bwrap`-Binary.".to_string())),
            remediation_hint: Some(
                "Installiere `bubblewrap` in deiner WSL2-Distribution und klicke auf 'Neu prüfen'."
                    .to_string(),
            ),
            remediation_cmd: Some(
                "wsl -e sh -c \"sudo apt-get update && sudo apt-get install -y bubblewrap\""
                    .to_string(),
            ),
        },
        Err(err) => SandboxLiveProbe {
            state: "timeout".to_string(),
            ok: false,
            isolated: false,
            backend: "wsl_bwrap".to_string(),
            backend_label: "WSL2 (bwrap)".to_string(),
            summary: "WSL2 bwrap-Prüfung abgelaufen (Timeout)".to_string(),
            error_detail: sanitize_probe_diagnostic(&err, 220),
            remediation_hint: Some("Klicke auf 'Neu prüfen', sobald WSL2 hochgefahren ist.".to_string()),
            remediation_cmd: Some("wsl --exec sh -c \"command -v bwrap\"".to_string()),
        },
    }
}

/// Führt eine Live-Prüfung für natives `bwrap` (Linux) aus.
pub fn probe_native_bwrap_live() -> SandboxLiveProbe {
    if cfg!(windows) {
        return SandboxLiveProbe {
            state: "unsupported".to_string(),
            ok: false,
            isolated: false,
            backend: "bwrap".to_string(),
            backend_label: "Bubblewrap".to_string(),
            summary: "Natives bwrap existiert nur unter Linux (nutze wsl_bwrap)".to_string(),
            error_detail: Some(
                "Unter Windows wird `wsl_bwrap` oder `docker` benötigt.".to_string(),
            ),
            remediation_hint: Some("Wechsle per CLI auf `wsl_bwrap` oder `docker`.".to_string()),
            remediation_cmd: Some(
                "rusty_hermes config set permissions.sandbox_backend wsl_bwrap".to_string(),
            ),
        };
    }
    if container_engine_on_path("bwrap") {
        SandboxLiveProbe {
            state: "ready".to_string(),
            ok: true,
            isolated: true,
            backend: "bwrap".to_string(),
            backend_label: "Bubblewrap".to_string(),
            summary: "Bubblewrap (bwrap) bereit (FS & Netzwerk isoliert)".to_string(),
            error_detail: None,
            remediation_hint: None,
            remediation_cmd: None,
        }
    } else {
        SandboxLiveProbe {
            state: "bwrap_missing".to_string(),
            ok: false,
            isolated: false,
            backend: "bwrap".to_string(),
            backend_label: "Bubblewrap".to_string(),
            summary: "Bubblewrap (`bwrap`) ist nicht installiert".to_string(),
            error_detail: Some("`bwrap` wurde nicht auf dem PATH gefunden.".to_string()),
            remediation_hint: Some(
                "Installiere das Paket `bubblewrap` über deinen Paketmanager und prüfe erneut."
                    .to_string(),
            ),
            remediation_cmd: Some("sudo apt-get install -y bubblewrap".to_string()),
        }
    }
}

/// Liefert den ehrlichen Live-Probe für das `os`-Backend (ohne externe Spawns).
pub fn probe_os_backend_live() -> SandboxLiveProbe {
    if cfg!(target_os = "linux") {
        let abi = linux_landlock_abi_version();
        let summary = match abi {
            Some(v) => format!("Linux OS-Sandbox aktiv (Landlock ABI v{v})"),
            None => "Linux OS-Sandbox aktiv (Prozess-/RLIMIT-Guardrails)".to_string(),
        };
        SandboxLiveProbe {
            state: "ready".to_string(),
            ok: true,
            isolated: abi.is_some(),
            backend: "os".to_string(),
            backend_label: "Linux (OS)".to_string(),
            summary,
            error_detail: None,
            remediation_hint: if abi.is_none() {
                Some(
                    "Für vollständige Dateisystem- & Netzwerk-Isolation empfiehlt sich `bwrap` oder `docker`."
                        .to_string(),
                )
            } else {
                None
            },
            remediation_cmd: if abi.is_none() {
                Some("rusty_hermes config set permissions.sandbox_backend bwrap".to_string())
            } else {
                None
            },
        }
    } else if cfg!(windows) {
        SandboxLiveProbe {
            state: "os_only".to_string(),
            ok: true,
            isolated: false,
            backend: "os".to_string(),
            backend_label: "Nur Live-PC (OS)".to_string(),
            summary: "Ohne Container-/WSL-Sandbox — Ausführung auf lokalem PC (nur Guardrails & Job Objects)".to_string(),
            error_detail: None,
            remediation_hint: Some(
                "Für echte Dateisystem- & Netzwerk-Isolation aktiviere WSL2 (`wsl_bwrap`) oder Docker per CLI."
                    .to_string(),
            ),
            remediation_cmd: Some(
                "rusty_hermes config set permissions.sandbox_backend docker".to_string(),
            ),
        }
    } else {
        SandboxLiveProbe {
            state: "os_only".to_string(),
            ok: true,
            isolated: false,
            backend: "os".to_string(),
            backend_label: "Nur Live-PC (OS)".to_string(),
            summary: "Ohne Container-Sandbox — Ausführung über OS-Guardrails".to_string(),
            error_detail: None,
            remediation_hint: Some(
                "Für echte Container-Isolation wechsle per CLI auf `docker` oder `podman`."
                    .to_string(),
            ),
            remediation_cmd: Some(
                "rusty_hermes config set permissions.sandbox_backend docker".to_string(),
            ),
        }
    }
}

type LiveProbeCache = HashMap<(String, String), (std::time::Instant, SandboxLiveProbe)>;
static SANDBOX_LIVE_PROBE_CACHE: std::sync::LazyLock<std::sync::Mutex<LiveProbeCache>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

pub fn invalidate_sandbox_live_probe_cache() {
    if let Ok(mut map) = SANDBOX_LIVE_PROBE_CACHE.lock() {
        map.clear();
    }
}

/// Führt die strukturierte Live-Statusprüfung für jedes Sandbox-Backend aus (15 s TTL Cache,
/// per `force_refresh = true` sofort neu abfragbar).
pub fn probe_sandbox_backend_live(
    backend: &str,
    configured_image: Option<&str>,
    force_refresh: bool,
) -> SandboxLiveProbe {
    use std::time::{Duration, Instant};

    let normalized = match backend.trim().to_ascii_lowercase().as_str() {
        "bwrap" | "bubblewrap" => "bwrap",
        "wsl-bwrap" | "wsl_bwrap" => "wsl_bwrap",
        "docker" => "docker",
        "podman" => "podman",
        _ => "os",
    };
    if normalized == "os" {
        return probe_os_backend_live();
    }
    let candidate_image = configured_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BASE_SANDBOX_IMAGE)
        .to_string();
    let key = (normalized.to_string(), candidate_image.clone());
    let now = Instant::now();
    if !force_refresh
        && let Ok(map) = SANDBOX_LIVE_PROBE_CACHE.lock()
        && let Some((ts, cached)) = map.get(&key)
        && now.duration_since(*ts) < Duration::from_secs(15)
    {
        return cached.clone();
    }
    let fresh = match normalized {
        "docker" => probe_container_engine_live("docker", &candidate_image),
        "podman" => probe_container_engine_live("podman", &candidate_image),
        "wsl_bwrap" => probe_wsl_bwrap_live(),
        "bwrap" => probe_native_bwrap_live(),
        _ => probe_os_backend_live(),
    };
    if let Ok(mut map) = SANDBOX_LIVE_PROBE_CACHE.lock() {
        if map.len() > 32 {
            map.clear();
        }
        map.insert(key, (now, fresh.clone()));
    }
    fresh
}

/// Prüft lesend via `<engine> image inspect <image>`, ob ein Container-Image lokal vorhanden ist.
/// Liefert `Some(true)` wenn vorhanden, `Some(false)` wenn der Daemon läuft aber das Image fehlt,
/// oder `None` wenn Engine/Daemon nicht erreichbar ist.
pub fn probe_container_image_present(engine: &str, image: &str) -> Option<bool> {
    let probe = probe_container_engine_live(engine, image);
    match probe.state.as_str() {
        "ready" => Some(true),
        "image_missing" => Some(false),
        _ => None,
    }
}

type ImageProbeCache = HashMap<(String, String), (std::time::Instant, Option<bool>)>;
static IMAGE_PROBE_CACHE: std::sync::LazyLock<std::sync::Mutex<ImageProbeCache>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn invalidate_image_probe_cache(engine: &str, image: &str) {
    if let Ok(mut map) = IMAGE_PROBE_CACHE.lock() {
        map.remove(&(engine.trim().to_ascii_lowercase(), image.trim().to_string()));
    }
    invalidate_sandbox_live_probe_cache();
}

/// Gecachte Variante (15s TTL) für Gateway-Statusendpunkte, um häufige `image inspect`-Spawns zu vermeiden.
pub fn probe_container_image_present_cached(engine: &str, image: &str) -> Option<bool> {
    use std::time::{Duration, Instant};

    let key = (
        engine.trim().to_ascii_lowercase(),
        image.trim().to_string(),
    );
    let now = Instant::now();
    if let Ok(map) = IMAGE_PROBE_CACHE.lock()
        && let Some((ts, cached)) = map.get(&key)
        && now.duration_since(*ts) < Duration::from_secs(15)
    {
        return *cached;
    }
    let fresh = probe_container_image_present(&key.0, &key.1);
    if let Ok(mut map) = IMAGE_PROBE_CACHE.lock() {
        if map.len() > 32 {
            map.clear();
        }
        map.insert(key, (now, fresh));
    }
    fresh
}

/// Prüft ein Container-Image im echten gehärteten Offline-Read-Only-Modus (`--network=none`,
/// `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=65534:65534`)
/// und liefert die erkannten Werkzeuge zurück.
pub fn smoke_test_container_image(
    engine: &str,
    image: &str,
    required_tools: &[&str],
) -> Result<Vec<String>, String> {
    let safe_engine = resolve_container_engine(engine)?;
    let safe_image = validate_container_image(image)?;
    let probe_script = r#"
for t in bash sh git python3 jq rg fd patch diff sed awk grep file tree sqlite3 node npm gcc g++ make; do
  if command -v "$t" >/dev/null 2>&1; then
    printf "%s\n" "$t"
  fi
done
"#;
    let mut smoke_cmd = spawn_hidden_std_command(safe_engine);
    smoke_cmd.args([
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--pids-limit=64",
        "--memory=512m",
        "-e",
        "HOME=/tmp",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        &safe_image,
        "sh",
        "-c",
        probe_script,
    ]);
    let out = run_std_command_with_timeout(smoke_cmd, std::time::Duration::from_secs(30))
        .map_err(|e| format!("Smoke-Test mit '{safe_engine}' fehlgeschlagen: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "Container-Smoke-Test für '{safe_image}' fehlgeschlagen (Exit {:?}): {}",
            out.status.code(),
            stderr
        ));
    }
    let found: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let missing: Vec<&str> = required_tools
        .iter()
        .copied()
        .filter(|req| !found.iter().any(|f| f == req))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "Smoke-Test für '{safe_image}' bestanden, aber erwartete Tools fehlen: {}",
            missing.join(", ")
        ));
    }
    Ok(found)
}

/// Baut das fest eingebettete `Dockerfile.sandbox` reproduzierbar (ohne Repo-Clone nötig)
/// und führt direkt einen gehärteten Offline-Read-Only-Smoke-Test gegen das gebaute Image aus.
pub fn build_embedded_sandbox_image(
    requested_engine: &str,
    requested_variant: &str,
    custom_tag: Option<&str>,
) -> Result<SandboxImageBuildReport, String> {
    let engine = resolve_container_engine(requested_engine)?;
    let variant = normalize_sandbox_image_variant(requested_variant)?;
    let tag = match custom_tag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => validate_container_image(t)?,
        None => default_tag_for_sandbox_variant(variant).to_string(),
    };

    let ctx_dir = std::env::temp_dir().join(format!(
        "hermes-sandbox-ctx-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut dir_builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir_builder.mode(0o700);
        }
        dir_builder
            .create(&ctx_dir)
            .map_err(|e| format!("Temporärer Build-Kontext konnte nicht exklusiv erstellt werden: {e}"))?;
    }

    struct CleanDir(PathBuf);
    impl Drop for CleanDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = CleanDir(ctx_dir.clone());

    let dockerfile_path = ctx_dir.join("Dockerfile.sandbox");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&dockerfile_path).map_err(|e| {
            format!("Eingebettetes Dockerfile.sandbox konnte nicht exklusiv erstellt werden: {e}")
        })?;
        f.write_all(SANDBOX_DOCKERFILE.as_bytes()).map_err(|e| {
            format!("Eingebettetes Dockerfile.sandbox konnte nicht geschrieben werden: {e}")
        })?;
    }

    let mut cmd = spawn_hidden_std_command(engine);
    cmd.arg("build")
        .arg("--target")
        .arg(variant)
        .arg("-t")
        .arg(&tag)
        .arg("-f")
        .arg(&dockerfile_path)
        .arg(&ctx_dir);
    let out = run_std_command_with_timeout(cmd, std::time::Duration::from_secs(300))
        .map_err(|e| format!("Aufruf von '{engine} build' fehlgeschlagen: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .or_else(|| stdout.lines().rev().find(|l| !l.trim().is_empty()))
            .unwrap_or("unbekannter Build-Fehler");
        return Err(format!(
            "Build von '{tag}' ({engine}, Variante '{variant}') fehlgeschlagen (Exit {:?}): {}",
            out.status.code(),
            tail.trim()
        ));
    }

    let required: &[&str] = if variant == "dev" {
        &["bash", "git", "python3", "jq", "rg", "node", "npm", "gcc", "make"]
    } else {
        &["bash", "git", "python3", "jq", "rg"]
    };
    let verified_tools = smoke_test_container_image(engine, &tag, required)?;
    invalidate_image_probe_cache(engine, &tag);
    Ok(SandboxImageBuildReport {
        engine: engine.to_string(),
        variant: variant.to_string(),
        tag,
        verified_tools,
    })
}

/// Ergänzt bei Docker/Podman-Fehlern wegen lokal fehlendem Sandbox-Image oder nicht gestarteter
/// Container-Engine einen klaren, handlungsorientierten Hinweis.
pub fn append_missing_container_image_hint(
    backend: &SandboxBackend,
    exit_code: i32,
    output: String,
) -> String {
    if exit_code == 0 {
        return output;
    }
    let (engine, engine_label, image) = match backend {
        SandboxBackend::Docker(img) => ("docker", "Docker Desktop / den Docker-Daemon", img.as_str()),
        SandboxBackend::Podman(img) => ("podman", "Podman / die Podman-Machine", img.as_str()),
        _ => return output,
    };
    let lower = output.to_ascii_lowercase();
    let daemon_down = lower.contains("dockerdesktoplinuxengine")
        || lower.contains("cannot connect to the docker daemon")
        || lower.contains("is the docker daemon running")
        || lower.contains("failed to connect to the docker api")
        || lower.contains("error during connect")
        || lower.contains("cannot connect to podman")
        || lower.contains("podman machine")
        || (lower.contains("pipe/") && lower.contains("cannot find the file"));
    if daemon_down {
        let hint = format!(
            "\n[Hinweis] Die Container-Engine '{engine}' ist aktuell nicht erreichbar bzw. nicht gestartet \
             (kein dauerhafter Policy-Block). Bitte starte {engine_label} oder prüfe den Status per CLI: \
             rusty_hermes sandbox status"
        );
        return if output.is_empty() {
            hint.trim_start().to_string()
        } else {
            format!("{output}{hint}")
        };
    }
    let missing = lower.contains("unable to find image")
        || lower.contains("no such image")
        || lower.contains("pull access denied")
        || lower.contains("image not known")
        || lower.contains("manifest unknown")
        || lower.contains("short-name resolution enforced");
    if !missing {
        return output;
    }
    let hint = format!(
        "\n[Hinweis] Das konfigurierte Sandbox-Image '{image}' ist lokal nicht vorhanden. \
         Baue das vorkonfigurierte Dev-Sandbox-Image mit: rusty_hermes sandbox build-image --activate"
    );
    if output.is_empty() {
        hint.trim_start().to_string()
    } else {
        format!("{output}{hint}")
    }
}

/// Konfigurierbares Ausführungs-Backend für `terminal_exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxBackend {
    Os,
    Bwrap,
    WslBwrap,
    Docker(String),
    Podman(String),
}

/// Prüft `permissions.sandbox_image` strikt (keine Flags, keine Metazeichen, keine leeren Strings).
/// Schlägt geschlossen (`Err`) fehl, damit `tool_dispatch` / `shell_session` ungültige Images hart ablehnen können.
pub fn validate_container_image(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let safe = !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && !trimmed.contains("..")
        && trimmed.len() <= 256
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'));
    if safe {
        Ok(trimmed.to_string())
    } else {
        Err(format!(
            "Ungültiges Container-Image in permissions.sandbox_image: '{trimmed}'"
        ))
    }
}

pub(crate) fn sanitize_container_image(raw: &str) -> String {
    match validate_container_image(raw) {
        Ok(valid) => valid,
        Err(_) => {
            tracing::warn!(
                target: "hermes_tools.sandbox",
                image = raw.trim(),
                "Ungültiges Container-Image in permissions.sandbox_image — Fallback auf alpine:3.23"
            );
            DEFAULT_BASE_SANDBOX_IMAGE.to_string()
        }
    }
}

impl SandboxBackend {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let raw = configs
            .get("permissions.sandbox_backend")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let image = configs
            .get("permissions.sandbox_image")
            .map(|s| sanitize_container_image(s))
            .unwrap_or_else(|| DEFAULT_BASE_SANDBOX_IMAGE.to_string());
        match raw.as_str() {
            "bwrap" | "bubblewrap" => Self::Bwrap,
            "wsl-bwrap" | "wsl_bwrap" => Self::WslBwrap,
            "docker" => Self::Docker(image),
            "podman" => Self::Podman(image),
            "auto" => {
                #[cfg(target_os = "linux")]
                {
                    // v0.5.8 (Audit F4/F5): Auf Linux bevorzugt `auto` `bwrap` (echter PID-/Mount-/Net-Namespace),
                    // sobald `bwrap` auf PATH verfügbar ist.
                    static BWRAP_ON_PATH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                    let has_bwrap = *BWRAP_ON_PATH.get_or_init(|| {
                        std::env::var_os("PATH").is_some_and(|paths| {
                            std::env::split_paths(&paths).any(|dir| dir.join("bwrap").is_file())
                        })
                    });
                    if has_bwrap {
                        return Self::Bwrap;
                    }
                }
                Self::Os
            }
            _ => Self::Os,
        }
    }
}

fn strip_verbatim_prefix(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc)
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.to_string()
    }
}

/// Löst `project_dir` zu einem absoluten (wenn möglich kanonisierten) Pfad auf — niemals relatives `"."`.
fn resolve_absolute_sandbox_dir(project_dir: Option<&str>) -> Option<String> {
    let raw = project_dir.map(str::trim).filter(|s| !s.is_empty());
    let candidate: PathBuf = match raw {
        Some(s) if s != "." => {
            if s.contains('\0')
                || s.contains('\n')
                || s.contains('\r')
                || crate::guardrails::GuardrailConfig::is_unc_or_nt_device_path(s)
            {
                return None;
            }
            let p = PathBuf::from(s);
            if p.is_absolute() || s.starts_with('/') {
                p
            } else {
                std::env::current_dir().ok()?.join(p)
            }
        }
        _ => std::env::current_dir().ok()?,
    };
    let cand_str = candidate.to_string_lossy();
    if crate::guardrails::GuardrailConfig::is_unc_or_nt_device_path(&cand_str) {
        return None;
    }
    let resolved = std::fs::canonicalize(&candidate).unwrap_or(candidate);
    let text = strip_verbatim_prefix(&resolved);
    if text.is_empty()
        || text == "."
        || text.contains('\0')
        || text.contains('\n')
        || crate::guardrails::GuardrailConfig::is_unc_or_nt_device_path(&text)
    {
        return None;
    }
    Some(text)
}

/// Konvertiert einen Windows-Laufwerkspfad (z. B. `C:\foo\bar`) sauber in einen WSL2-Mountpfad (`/mnt/c/foo/bar`).
/// Bereits gültige POSIX-Pfade (`/mnt/...`, `/tmp/...`) werden unverändert durchgereicht;
/// leere, UNC- oder Steuerzeichen-behaftete Pfade schlagen geschlossen (`None`) fehl.
pub fn windows_path_to_wsl(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains(['\0', '\n', '\r']) {
        return None;
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        if rest.starts_with("UNC\\") || rest.starts_with("unc\\") {
            return None;
        }
        rest
    } else {
        trimmed
    };
    if stripped.starts_with(r"\\") {
        return None;
    }
    if stripped.starts_with('/') {
        return Some(stripped.to_string());
    }
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest_raw = &stripped[2..];
        // Laufwerksrelative Pfade wie `C:foo` ablehnen (muss `C:`, `C:\...` oder `C:/...` sein)
        if !rest_raw.is_empty() && !rest_raw.starts_with(['\\', '/']) {
            return None;
        }
        let rest_posix = rest_raw.replace('\\', "/");
        let rest_clean = rest_posix.trim_start_matches('/').trim_end_matches('/');
        if rest_clean.is_empty() {
            Some(format!("/mnt/{drive}"))
        } else {
            Some(format!("/mnt/{drive}/{rest_clean}"))
        }
    } else {
        None
    }
}

/// RH43-01: Minimale, explizite Read-Only-Laufzeitpfade für `bwrap` / `wsl_bwrap`.
/// Ersetzt pauschales `--ro-bind / /`, sodass `/mnt`, `/media`, `/run`, `/var`, `/opt`,
/// `/home`, `/root`, `/etc/shadow`, `/etc/ssh` usw. in der Sandbox unsichtbar bleiben.
pub const MINIMAL_BWRAP_RO_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/group",
    "/etc/mime.types",
    "/nix/store",
];

/// RH43-01: Minimale Read-Only-Pfade für Linux-Landlock-Sandboxes (kein `/run`, `/opt`,
/// `/mnt`, `/media`, `/var`, `/home`, `/root` und kein pauschales `/etc`).
pub const MINIMAL_LINUX_LANDLOCK_RO_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/group",
    "/etc/mime.types",
    "/proc",
    "/sys",
    "/nix/store",
];

/// RH43-01: Hängt Least-Privilege-`bwrap`-Namespace- und Minimal-Rootfs-Argumente an.
/// Bindet NIEMALS `/` pauschal ein; `/etc/resolv.conf` wird nur bei `allow_network == true` gemountet.
pub fn append_minimal_bwrap_fs_args(args: &mut Vec<String>, allow_network: bool) {
    if allow_network {
        args.extend([
            "--unshare-user".to_string(),
            "--unshare-pid".to_string(),
            "--unshare-ipc".to_string(),
            "--unshare-uts".to_string(),
            "--unshare-cgroup-try".to_string(),
        ]);
    } else {
        args.push("--unshare-all".to_string());
    }
    args.extend([
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
    ]);
    for path in MINIMAL_BWRAP_RO_PATHS {
        args.extend([
            "--ro-bind-try".to_string(),
            (*path).to_string(),
            (*path).to_string(),
        ]);
    }
    if allow_network {
        args.extend([
            "--ro-bind-try".to_string(),
            "/etc/resolv.conf".to_string(),
            "/etc/resolv.conf".to_string(),
        ]);
    }
    args.extend([
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--tmpfs".to_string(),
        "/home".to_string(),
        "--tmpfs".to_string(),
        "/root".to_string(),
    ]);
}

/// RH43-01: Ermittelt für eine explizite Nicht-System-Laufzeit (z. B. Python-venv oder nvm-Node)
/// das engste notwendige Read-Only-Verzeichnis, ohne jemals breite System-/User-Wurzeln
/// (`/`, `/home`, `/root`, `/mnt`, `/media`, `/opt`, `/var`, `/run`, `/etc`, `/tmp`) freizugeben.
pub fn bwrap_runtime_ro_root(executable: &std::path::Path) -> Option<PathBuf> {
    let raw_s = executable.to_string_lossy();
    if !executable.is_absolute() && !raw_s.starts_with('/') {
        return None;
    }
    let resolved = std::fs::canonicalize(executable).unwrap_or_else(|_| executable.to_path_buf());
    let s = resolved.to_string_lossy();
    for covered in [
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/lib32/",
        "/nix/store/",
    ] {
        if s.starts_with(covered) {
            return None;
        }
    }
    let parent = resolved.parent()?;
    let candidate = if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    let cand_str = candidate.to_string_lossy();
    let trimmed = cand_str.trim_end_matches('/');
    const FORBIDDEN_BROAD_ROOTS: &[&str] = &[
        "", "/", "/home", "/root", "/mnt", "/media", "/opt", "/var", "/run", "/etc", "/tmp",
        "/srv",
    ];
    if FORBIDDEN_BROAD_ROOTS.contains(&trimmed) {
        return None;
    }
    let components: Vec<&str> = trimmed.split('/').filter(|c| !c.is_empty()).collect();
    if components.len() <= 2
        && matches!(
            components.first().copied(),
            Some("home" | "mnt" | "media" | "run")
        )
    {
        return None;
    }
    Some(candidate.to_path_buf())
}

fn is_broad_forbidden_extra_mount(posix_or_win: &str) -> bool {
    crate::guardrails::GuardrailConfig::is_broad_forbidden_workspace_root(posix_or_win)
}

/// Baut eine gehärtete Wrapper-Kommandozeile für `bwrap`, `wsl-bwrap`, `docker` oder `podman`.
pub fn wrap_command_for_backend(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
) -> Option<(String, Vec<String>)> {
    wrap_command_for_backend_with_extras(backend, cmd, project_dir, &[])
}

fn relative_subpath_if_strict_ancestor(ancestor: &str, child: &str) -> Option<String> {
    let norm = |s: &str| {
        s.trim()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string()
    };
    let a = norm(ancestor);
    let c = norm(child);
    if a.is_empty() || c.len() <= a.len() {
        return None;
    }
    let a_cmp = if cfg!(windows) {
        a.to_ascii_lowercase()
    } else {
        a.clone()
    };
    let c_cmp = if cfg!(windows) {
        c.to_ascii_lowercase()
    } else {
        c.clone()
    };
    let prefix = format!("{a_cmp}/");
    if c_cmp.starts_with(&prefix) {
        let rel = c[a.len() + 1..].trim_start_matches('/');
        if !rel.is_empty() {
            return Some(rel.to_string());
        }
    }
    None
}

/// v0.5.11 (Audit Minor #3): Validiert das isolierte Session-Anhangsverzeichnis vor dem Read-Only-Mount in
/// Docker/Podman/bwrap/wsl_bwrap/Landlock oder Env-Übergabe im OS-Backend.
/// Lehnt Symlinks (auch auf Elternordnern im Anhangsbaum), fremde Unix-UIDs, breite Host-Wurzeln
/// und unsichere `:`-Zeichen ab.
pub(crate) fn resolve_safe_attachment_mount_dir(att_dir: Option<&Path>) -> Option<String> {
    let p = att_dir?;
    let meta = std::fs::symlink_metadata(p).ok()?;
    if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(p, &meta) || !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return None;
        }
        // Prüfe Elternordner (<profile> und <attachments_root>), falls im Anhangsbaum
        let mut cur = p.parent();
        for _ in 0..2 {
            let Some(anc) = cur else { break };
            let Ok(ameta) = std::fs::symlink_metadata(anc) else {
                return None;
            };
            if ameta.file_type().is_symlink() || !ameta.is_dir() {
                return None;
            }
            cur = anc.parent();
        }
    }
    #[cfg(not(unix))]
    {
        let mut cur = p.parent();
        for _ in 0..2 {
            let Some(anc) = cur else { break };
            let Ok(ameta) = std::fs::symlink_metadata(anc) else {
                return None;
            };
            if ameta.file_type().is_symlink() || !ameta.is_dir() {
                return None;
            }
            cur = anc.parent();
        }
    }
    let raw = p.to_str()?;
    let abs = resolve_absolute_sandbox_dir(Some(raw))?;
    if is_broad_forbidden_extra_mount(&abs) {
        return None;
    }
    #[cfg(windows)]
    {
        if abs.get(2..).is_some_and(|rest| rest.contains(':')) {
            return None;
        }
    }
    #[cfg(not(windows))]
    {
        if abs.contains(':') {
            return None;
        }
    }
    if !Path::new(&abs).is_dir() {
        return None;
    }
    Some(abs)
}

/// v0.5.13 (Audit H6): Validiert den optionalen Immer-Mount (`/shared`) vor dem Mount in Docker/Podman/bwrap/Landlock.
/// Lehnt Symlinks, breite System-/Laufwerkswurzeln, Default- UND kundenspezifische `blocked_paths`,
/// Anhangs-/Sandbox-Überlappungen und unsichere `:`-Zeichen ab.
pub(crate) fn resolve_safe_shared_mount_dir(
    shared_dir: Option<&Path>,
    mode: &str,
    blocked_paths: &[String],
) -> Option<(String, &'static str)> {
    let norm_mode = crate::guardrails::parse_always_mount_mode(mode);
    if norm_mode == "off" {
        return None;
    }
    let p = shared_dir?;
    let meta = std::fs::symlink_metadata(p).ok()?;
    if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(p, &meta) || !meta.is_dir() {
        return None;
    }
    let raw = p.to_str()?;
    let abs = resolve_absolute_sandbox_dir(Some(raw))?;
    if is_broad_forbidden_extra_mount(&abs)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(&abs)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(&abs)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_skills_root(&abs)
    {
        return None;
    }
    let mut guard = crate::guardrails::GuardrailConfig::default();
    for bp in blocked_paths {
        let t = bp.trim();
        if !t.is_empty() && !guard.blocked_paths.iter().any(|e| e == t) {
            guard.blocked_paths.push(t.to_string());
        }
    }
    if guard.path_blocked(raw) || guard.path_blocked(&abs) {
        return None;
    }
    #[cfg(windows)]
    {
        if abs.get(2..).is_some_and(|rest| rest.contains(':')) {
            return None;
        }
    }
    #[cfg(not(windows))]
    {
        if abs.contains(':') {
            return None;
        }
    }
    if !Path::new(&abs).is_dir() {
        return None;
    }
    Some((abs, norm_mode))
}

/// v0.5.16 (Audit L2): Validiert eine Zeitzonenangabe (`TZ`) strikt gegen Injection,
/// Pfad-Traversal (`..`, `./`, `/.`), doppelte/abschließende Slashes und absolute Pfade.
pub fn sanitize_container_tz(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 64
        || !t.as_bytes()[0].is_ascii_alphabetic()
        || t.ends_with('/')
        || t.contains("..")
        || t.contains("//")
        || t.contains("./")
        || t.contains("/.")
    {
        return None;
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '+' | '-' | ':' | ',' | '.'))
    {
        return None;
    }
    Some(t.to_string())
}

/// v0.5.16 (Audit M4): Formatiert einen Host-UTC-Offset (`local_minus_utc` in Sekunden) als
/// POSIX-`TZ`-Wert mit invertiertem Vorzeichen und neutralem Präfix `LOC` bei Nicht-Null-Offset
/// (z. B. `0` -> `UTC0`, `+3600` -> `LOC-1`, `+19800` -> `LOC-5:30`, `-18000` -> `LOC+5`), damit
/// `date +%Z` niemals fälschlich `UTC` meldet. Funktioniert auch in Alpine-Images ohne `tzdata`.
pub fn format_posix_tz_from_offset_secs(local_minus_utc: i32) -> String {
    let clamped = local_minus_utc.clamp(-86_399, 86_399);
    let abs = clamped.unsigned_abs();
    let hours = abs / 3600;
    let mins = (abs % 3600) / 60;
    if hours == 0 && mins == 0 {
        return "UTC0".to_string();
    }
    let sign = if clamped > 0 { "-" } else { "+" };
    if mins == 0 {
        format!("LOC{sign}{hours}")
    } else {
        format!("LOC{sign}{hours}:{mins:02}")
    }
}

/// v0.5.16: Ermittelt die effektive Container-Zeitzone sowie ob sie explizit konfiguriert wurde
/// (Priorität: `configs["timezone"]` -> Host-Env `TZ` -> Host-Offset als POSIX-`TZ`).
pub(crate) fn resolve_effective_container_tz_with_source(
    configs: &HashMap<String, String>,
) -> (Option<String>, bool) {
    if let Some(cfg_tz) = configs.get("timezone").and_then(|v| sanitize_container_tz(v)) {
        return (Some(cfg_tz), true);
    }
    if let Ok(env_tz) = std::env::var("TZ")
        && let Some(clean) = sanitize_container_tz(&env_tz)
    {
        return (Some(clean), true);
    }
    (
        Some(format_posix_tz_from_offset_secs(
            chrono::Local::now().offset().local_minus_utc(),
        )),
        false,
    )
}

/// v0.5.16: Ermittelt die effektive Container-Zeitzone (Priorität: `configs["timezone"]` ->
/// Host-Env `TZ` -> aktueller Host-Offset als POSIX-`TZ`).
pub fn resolve_effective_container_tz(configs: &HashMap<String, String>) -> Option<String> {
    resolve_effective_container_tz_with_source(configs).0
}

fn is_bare_alpine_image_without_tzdata(safe_image: &str) -> bool {
    let lower = safe_image.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "alpine" | "library/alpine" | "docker.io/library/alpine"
    ) || lower.starts_with("alpine:")
        || lower.starts_with("alpine@")
        || lower.starts_with("library/alpine:")
        || lower.starts_with("library/alpine@")
        || lower.starts_with("docker.io/library/alpine:")
        || lower.starts_with("docker.io/library/alpine@")
}

/// v0.5.16 (Audit C1 + M1 + F2): Validiert das Skill-Verzeichnis vor dem Read-Only-Mount (`/skills:ro`)
/// in Docker/Podman/bwrap/Landlock. Lehnt UNC-Pfade (VOR `symlink_metadata`, kein SMB-Leak), Symlinks,
/// breite Wurzeln, Hermes-State-Roots, `blocked_paths`, State-/Secret-Marker, Anhangs-/Sandbox-Überlappungen
/// und unsichere `:`-Zeichen ab.
pub(crate) fn resolve_safe_skills_mount_dir(
    skills_dir: Option<&Path>,
    blocked_paths: &[String],
) -> Option<String> {
    let p = skills_dir?;
    let raw = p.to_str()?;
    // Audit F2: UNC-/System-Kandidaten VOR `symlink_metadata` ablehnen (verhindert SMB-Outbound-Leak).
    if crate::guardrails::GuardrailConfig::is_unsafe_skills_mount_candidate(raw, raw) {
        return None;
    }
    let meta = std::fs::symlink_metadata(p).ok()?;
    if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(p, &meta) || !meta.is_dir() {
        return None;
    }
    let abs = resolve_absolute_sandbox_dir(Some(raw))?;
    if is_broad_forbidden_extra_mount(&abs)
        || crate::guardrails::GuardrailConfig::is_unsafe_skills_mount_candidate(raw, &abs)
    {
        return None;
    }
    let mut guard = crate::guardrails::GuardrailConfig::default();
    for bp in blocked_paths {
        let t = bp.trim();
        if !t.is_empty() && !guard.blocked_paths.iter().any(|e| e == t) {
            guard.blocked_paths.push(t.to_string());
        }
    }
    if guard.path_blocked(raw) || guard.path_blocked(&abs) {
        return None;
    }
    #[cfg(windows)]
    {
        if abs.get(2..).is_some_and(|rest| rest.contains(':')) {
            return None;
        }
    }
    #[cfg(not(windows))]
    {
        if abs.contains(':') {
            return None;
        }
    }
    if !Path::new(&abs).is_dir() {
        return None;
    }
    Some(abs)
}

fn is_mount_dir_writable(mount_dir: &str, limits: &SandboxLimits) -> bool {
    if limits.path_overlaps_skills(mount_dir)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(mount_dir)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(mount_dir)
    {
        return false;
    }
    if !limits.workspace_readonly {
        return true;
    }
    let mount_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(mount_dir);
    limits.writable_workspace_dirs.iter().any(|w| {
        let Some(ws) = w.to_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        if is_broad_forbidden_extra_mount(ws)
            || crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(ws)
            || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(ws)
            || limits.path_overlaps_skills(ws)
        {
            return false;
        }
        let w_real = crate::guardrails::GuardrailConfig::canonical_or_normalized(ws);
        crate::guardrails::GuardrailConfig::path_within_root(&mount_real, &w_real)
    })
}

/// Wie [`wrap_command_for_backend`], bindet jedoch zusätzlich explizit freigegebene
/// Mehrfach-Arbeitsverzeichnisse (`extra_dirs`) gehärtet ein (ohne breite Host-/Systemwurzeln).
/// Läuft ein Befehl in einem Unterordner eines erlaubten Arbeitsverzeichnisses, wird die volle
/// Workspace-Wurzel gemountet (alle Unterordner & Geschwister bleiben erreichbar) und per
/// `--chdir`/`-w` direkt in den Unterordner gewechselt.
pub fn wrap_command_for_backend_with_extras(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
    extra_dirs: &[PathBuf],
) -> Option<(String, Vec<String>)> {
    let limits = SandboxLimits {
        extra_workspace_dirs: extra_dirs.to_vec(),
        ..SandboxLimits::default()
    };
    wrap_command_for_backend_with_limits(backend, cmd, project_dir, &limits)
}

/// Wie [`wrap_command_for_backend_with_extras`], reicht aber zusätzlich konfigurierte
/// Speicher-/Prozess-Limits (`max_memory_mb`, `max_processes`), das isolierte
/// Session-Sandbox-Verzeichnis (`/sandbox:rw`), Per-Ordner-RO/RW-Rechte, optionalen Immer-Mount
/// (`/shared`) und das Read-Only-Anhangsverzeichnis (`/attachments:ro`) durch.
pub fn wrap_command_for_backend_with_limits(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
    limits: &SandboxLimits,
) -> Option<(String, Vec<String>)> {
    wrap_command_for_backend_inner(backend, cmd, project_dir, limits)
}

struct ResolvedSandboxMounts {
    abs_dir: String,
    mount_root: String,
    workdir_rel: Option<String>,
    resolved_extras: Vec<String>,
    primary_rw: bool,
    att_mount: Option<String>,
    sandbox_mount: Option<String>,
    parent_sandbox_mount: Option<String>,
    shared_mount: Option<(String, &'static str)>,
    skills_mount: Option<String>,
    safe_tz: Option<String>,
}

fn has_forbidden_mount_colon(abs_path: &str) -> bool {
    if cfg!(windows) {
        let bytes = abs_path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            abs_path[2..].contains(':')
        } else {
            abs_path.contains(':')
        }
    } else {
        abs_path.contains(':')
    }
}

fn resolve_sandbox_mounts_inner(
    project_dir: Option<&str>,
    limits: &SandboxLimits,
) -> Option<ResolvedSandboxMounts> {
    let abs_dir = resolve_absolute_sandbox_dir(project_dir)?;
    // Audit Round-2 Finding 4: Standard-`blocked_paths` (`~/.ssh`, `~/.aws`, `C:\Windows`, ...)
    // stets beibehalten und um explizite `limits.blocked_paths` ergänzen (analog `resolve_safe_shared_mount_dir`).
    let mut blocked_guard = crate::guardrails::GuardrailConfig::default();
    for bp in &limits.blocked_paths {
        let trimmed = bp.trim();
        if !trimmed.is_empty()
            && !blocked_guard
                .blocked_paths
                .iter()
                .any(|e| e.eq_ignore_ascii_case(trimmed))
        {
            blocked_guard.blocked_paths.push(trimmed.to_string());
        }
    }
    let is_disallowed_workspace_mount = |p: &str| -> bool {
        crate::guardrails::GuardrailConfig::is_unc_or_nt_device_path(p)
            || has_forbidden_mount_colon(p)
            || is_broad_forbidden_extra_mount(p)
            || blocked_guard.path_blocked(p)
            || crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(p)
            || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(p)
            || limits.path_overlaps_skills(p)
    };
    // Audit M3 + Round 2 #1 + v0.5.17 HIGH-2 (Fail-Closed): Chat-Anhangsverzeichnisse,
    // fremde Session-Sandboxes, Skills, `blocked_paths`, breite Host-Wurzeln sowie `:` im Pfad
    // dürfen NIEMALS als Workspace (`project_dir` oder `extra_dirs`) gemountet werden.
    if is_disallowed_workspace_mount(&abs_dir) {
        return None;
    }
    let att_mount = resolve_safe_attachment_mount_dir(limits.session_attachments_dir.as_deref());
    let sandbox_mount = resolve_safe_attachment_mount_dir(limits.session_sandbox_dir.as_deref());
    let parent_sandbox_mount = resolve_safe_attachment_mount_dir(limits.parent_sandbox_dir.as_deref());
    let shared_mount = resolve_safe_shared_mount_dir(
        limits.always_mount_dir.as_deref(),
        &limits.always_mount_mode,
        &limits.blocked_paths,
    )
    .filter(|(sh_abs, _)| !limits.path_overlaps_skills(sh_abs));
    let skills_mount = resolve_safe_skills_mount_dir(
        limits.skills_dir.as_deref(),
        &limits.blocked_paths,
    );
    let safe_tz = limits
        .container_tz
        .as_deref()
        .and_then(sanitize_container_tz);

    let mut candidate_extras: Vec<String> = Vec::new();
    for ex in &limits.extra_workspace_dirs {
        let Some(raw) = ex.to_str() else {
            continue;
        };
        let Some(abs_ex) = resolve_absolute_sandbox_dir(Some(raw)) else {
            continue;
        };
        if is_disallowed_workspace_mount(&abs_ex)
            || candidate_extras.iter().any(|e| e.eq_ignore_ascii_case(&abs_ex))
        {
            continue;
        }
        if std::path::Path::new(&abs_ex).is_dir() {
            candidate_extras.push(abs_ex);
        }
    }
    // Falls `abs_dir` ein Unterordner eines erlaubten Workspace-Roots ist, den umfassendsten
    // (flachsten) erlaubten Workspace-Root als Primär-Mount nutzen und per `--chdir`/`-w`
    // in den Unterordner wechseln.
    let mut mount_root = abs_dir.clone();
    let mut workdir_rel: Option<String> = None;
    for ex in &candidate_extras {
        if let Some(rel) = relative_subpath_if_strict_ancestor(ex, &abs_dir)
            && ex.len() < mount_root.len()
        {
            mount_root = ex.clone();
            workdir_rel = Some(rel);
        }
    }
    if is_disallowed_workspace_mount(&mount_root) {
        return None;
    }
    let mut resolved_extras: Vec<String> = Vec::new();
    for ex in candidate_extras {
        if ex.eq_ignore_ascii_case(&mount_root)
            || relative_subpath_if_strict_ancestor(&mount_root, &ex).is_some()
        {
            // Bereits rekursiv über `mount_root` eingebunden
            continue;
        }
        resolved_extras.push(ex);
    }
    let primary_rw = is_mount_dir_writable(&mount_root, limits);
    Some(ResolvedSandboxMounts {
        abs_dir,
        mount_root,
        workdir_rel,
        resolved_extras,
        primary_rw,
        att_mount,
        sandbox_mount,
        parent_sandbox_mount,
        shared_mount,
        skills_mount,
        safe_tz,
    })
}

fn resolve_effective_docker_tz(safe_image: &str, tz: &str) -> String {
    if is_bare_alpine_image_without_tzdata(safe_image) && tz.contains('/') {
        let lower_tz = tz.to_ascii_lowercase();
        if matches!(
            lower_tz.as_str(),
            "etc/utc"
                | "etc/gmt"
                | "etc/gmt+0"
                | "etc/gmt-0"
                | "etc/gmt0"
                | "etc/uct"
                | "etc/universal"
                | "etc/zulu"
        ) {
            "UTC0".to_string()
        } else {
            format_posix_tz_from_offset_secs(chrono::Local::now().offset().local_minus_utc())
        }
    } else {
        tz.to_string()
    }
}

fn wrap_command_for_backend_inner(
    backend: &SandboxBackend,
    cmd: &str,
    project_dir: Option<&str>,
    limits: &SandboxLimits,
) -> Option<(String, Vec<String>)> {
    if matches!(backend, SandboxBackend::Os) {
        return None;
    }
    let ResolvedSandboxMounts {
        abs_dir,
        mount_root,
        workdir_rel,
        resolved_extras,
        primary_rw,
        att_mount,
        sandbox_mount,
        parent_sandbox_mount,
        shared_mount,
        skills_mount,
        safe_tz,
    } = resolve_sandbox_mounts_inner(project_dir, limits)?;
    match backend {
        SandboxBackend::Os => None,
        SandboxBackend::WslBwrap => {
            let wsl_mount = windows_path_to_wsl(&mount_root)?;
            let wsl_chdir = windows_path_to_wsl(&abs_dir)?;
            let mut args = vec!["--exec".to_string(), "bwrap".to_string()];
            append_minimal_bwrap_fs_args(&mut args, false);
            args.extend([
                "--dir".to_string(),
                wsl_mount.clone(),
                if primary_rw { "--bind" } else { "--ro-bind" }.to_string(),
                wsl_mount.clone(),
                wsl_mount.clone(),
            ]);
            for ex in &resolved_extras {
                if let Some(wsl_ex) = windows_path_to_wsl(ex)
                    && wsl_ex != wsl_mount
                    && !is_broad_forbidden_extra_mount(&wsl_ex)
                {
                    let ex_rw = is_mount_dir_writable(ex, limits);
                    args.extend([
                        "--dir".to_string(),
                        wsl_ex.clone(),
                        if ex_rw { "--bind" } else { "--ro-bind" }.to_string(),
                        wsl_ex.clone(),
                        wsl_ex,
                    ]);
                }
            }
            if let Some(ref sb_host) = sandbox_mount
                && let Some(wsl_sb) = windows_path_to_wsl(sb_host)
                && !is_broad_forbidden_extra_mount(&wsl_sb)
            {
                args.extend([
                    "--dir".to_string(),
                    "/sandbox".to_string(),
                    "--bind".to_string(),
                    wsl_sb,
                    "/sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SANDBOX_DIR".to_string(),
                    "/sandbox".to_string(),
                ]);
            }
            if let Some(ref psb_host) = parent_sandbox_mount
                && let Some(wsl_psb) = windows_path_to_wsl(psb_host)
                && !is_broad_forbidden_extra_mount(&wsl_psb)
            {
                args.extend([
                    "--dir".to_string(),
                    "/parent-sandbox".to_string(),
                    "--ro-bind".to_string(),
                    wsl_psb,
                    "/parent-sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_PARENT_SANDBOX_DIR".to_string(),
                    "/parent-sandbox".to_string(),
                ]);
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount
                && let Some(wsl_sh) = windows_path_to_wsl(sh_host)
                && !is_broad_forbidden_extra_mount(&wsl_sh)
            {
                args.extend([
                    "--dir".to_string(),
                    "/shared".to_string(),
                    if sh_mode == "rw" { "--bind" } else { "--ro-bind" }.to_string(),
                    wsl_sh,
                    "/shared".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SHARED_DIR".to_string(),
                    "/shared".to_string(),
                ]);
            }
            if let Some(ref att_host) = att_mount
                && let Some(wsl_att) = windows_path_to_wsl(att_host)
                && !is_broad_forbidden_extra_mount(&wsl_att)
            {
                args.extend([
                    "--dir".to_string(),
                    "/attachments".to_string(),
                    "--ro-bind".to_string(),
                    wsl_att,
                    "/attachments".to_string(),
                    "--setenv".to_string(),
                    "HERMES_ATTACHMENTS_DIR".to_string(),
                    "/attachments".to_string(),
                ]);
            }
            if let Some(ref sk_host) = skills_mount
                && let Some(wsl_sk) = windows_path_to_wsl(sk_host)
                && !is_broad_forbidden_extra_mount(&wsl_sk)
            {
                args.extend([
                    "--dir".to_string(),
                    "/skills".to_string(),
                    "--ro-bind".to_string(),
                    wsl_sk,
                    "/skills".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SKILLS_DIR".to_string(),
                    "/skills".to_string(),
                ]);
            }
            if let Some(ref tz) = safe_tz {
                args.extend(["--setenv".to_string(), "TZ".to_string(), tz.clone()]);
            }
            args.extend([
                "--chdir".to_string(),
                wsl_chdir,
                "--".to_string(),
                "bash".to_string(),
                "-c".to_string(),
                cmd.to_string(),
            ]);
            Some(("wsl.exe".to_string(), args))
        }
        SandboxBackend::Bwrap => {
            let mut args = Vec::new();
            append_minimal_bwrap_fs_args(&mut args, false);
            args.extend([
                "--dir".to_string(),
                mount_root.clone(),
                if primary_rw { "--bind" } else { "--ro-bind" }.to_string(),
                mount_root.clone(),
                mount_root.clone(),
            ]);
            for ex in &resolved_extras {
                if !is_broad_forbidden_extra_mount(ex) {
                    let ex_rw = is_mount_dir_writable(ex, limits);
                    args.extend([
                        "--dir".to_string(),
                        ex.clone(),
                        if ex_rw { "--bind" } else { "--ro-bind" }.to_string(),
                        ex.clone(),
                        ex.clone(),
                    ]);
                }
            }
            if let Some(ref sb_host) = sandbox_mount
                && !is_broad_forbidden_extra_mount(sb_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/sandbox".to_string(),
                    "--bind".to_string(),
                    sb_host.clone(),
                    "/sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SANDBOX_DIR".to_string(),
                    "/sandbox".to_string(),
                ]);
            }
            if let Some(ref psb_host) = parent_sandbox_mount
                && !is_broad_forbidden_extra_mount(psb_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/parent-sandbox".to_string(),
                    "--ro-bind".to_string(),
                    psb_host.clone(),
                    "/parent-sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_PARENT_SANDBOX_DIR".to_string(),
                    "/parent-sandbox".to_string(),
                ]);
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount
                && !is_broad_forbidden_extra_mount(sh_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/shared".to_string(),
                    if sh_mode == "rw" { "--bind" } else { "--ro-bind" }.to_string(),
                    sh_host.clone(),
                    "/shared".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SHARED_DIR".to_string(),
                    "/shared".to_string(),
                ]);
            }
            if let Some(ref att_host) = att_mount
                && !is_broad_forbidden_extra_mount(att_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/attachments".to_string(),
                    "--ro-bind".to_string(),
                    att_host.clone(),
                    "/attachments".to_string(),
                    "--setenv".to_string(),
                    "HERMES_ATTACHMENTS_DIR".to_string(),
                    "/attachments".to_string(),
                ]);
            }
            if let Some(ref sk_host) = skills_mount
                && !is_broad_forbidden_extra_mount(sk_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/skills".to_string(),
                    "--ro-bind".to_string(),
                    sk_host.clone(),
                    "/skills".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SKILLS_DIR".to_string(),
                    "/skills".to_string(),
                ]);
            }
            // Audit M4: Natives Linux-`bwrap` mountet `/etc/localtime` mit voller IANA/DST-DB;
            // nur bei explizit gesetzter `timezone`/Host-`TZ` überschreiben.
            if limits.container_tz_explicit
                && let Some(ref tz) = safe_tz
            {
                args.extend(["--setenv".to_string(), "TZ".to_string(), tz.clone()]);
            }
            args.extend([
                "--chdir".to_string(),
                abs_dir,
                "--".to_string(),
                "bash".to_string(),
                "-c".to_string(),
                cmd.to_string(),
            ]);
            Some(("bwrap".to_string(), args))
        }
        SandboxBackend::Docker(image) | SandboxBackend::Podman(image) => {
            let bin = if matches!(backend, SandboxBackend::Docker(_)) {
                "docker"
            } else {
                "podman"
            };
            let safe_image = sanitize_container_image(image);
            let pids_limit = limits
                .max_processes
                .filter(|&p| p > 0)
                .map(|p| p.clamp(4, 4096))
                .unwrap_or(64);
            let mem_limit = match limits.max_memory_mb.filter(|&m| m > 0) {
                Some(mb) => format!("{}m", mb.clamp(64, 65536)),
                None => "1g".to_string(),
            };
            let primary_vol = if primary_rw {
                format!("{mount_root}:/workspace")
            } else {
                format!("{mount_root}:/workspace:ro")
            };
            let mut args = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges".to_string(),
                "--user=65534:65534".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,noexec,nosuid,size=64m".to_string(),
                format!("--pids-limit={pids_limit}"),
                format!("--memory={mem_limit}"),
                "-e".to_string(),
                "HOME=/tmp".to_string(),
                "-e".to_string(),
                "PYTHONDONTWRITEBYTECODE=1".to_string(),
                "-v".to_string(),
                primary_vol,
            ];
            for (idx, ex) in resolved_extras.iter().enumerate() {
                let ex_rw = is_mount_dir_writable(ex, limits);
                args.push("-v".to_string());
                if ex_rw {
                    args.push(format!("{ex}:/workspaces/{}", idx + 1));
                } else {
                    args.push(format!("{ex}:/workspaces/{}:ro", idx + 1));
                }
            }
            if let Some(ref sb_host) = sandbox_mount {
                args.push("-v".to_string());
                args.push(format!("{sb_host}:/sandbox"));
                args.push("-e".to_string());
                args.push("HERMES_SANDBOX_DIR=/sandbox".to_string());
            }
            if let Some(ref psb_host) = parent_sandbox_mount {
                args.push("-v".to_string());
                args.push(format!("{psb_host}:/parent-sandbox:ro"));
                args.push("-e".to_string());
                args.push("HERMES_PARENT_SANDBOX_DIR=/parent-sandbox".to_string());
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount {
                args.push("-v".to_string());
                if sh_mode == "rw" {
                    args.push(format!("{sh_host}:/shared"));
                } else {
                    args.push(format!("{sh_host}:/shared:ro"));
                }
                args.push("-e".to_string());
                args.push("HERMES_SHARED_DIR=/shared".to_string());
            }
            if let Some(ref att_host) = att_mount {
                args.push("-v".to_string());
                args.push(format!("{att_host}:/attachments:ro"));
                args.push("-e".to_string());
                args.push("HERMES_ATTACHMENTS_DIR=/attachments".to_string());
            }
            if let Some(ref sk_host) = skills_mount {
                args.push("-v".to_string());
                args.push(format!("{sk_host}:/skills:ro"));
                args.push("-e".to_string());
                args.push("HERMES_SKILLS_DIR=/skills".to_string());
            }
            if let Some(ref tz) = safe_tz {
                // Audit H3 + F6: Nackte `alpine:*`/`alpine@*`-Basisimages ohne `tzdata` ignorieren
                // IANA-Pfade (`Europe/Berlin`) und fallen still auf UTC zurück — dafür greift für
                // explizite `Etc/UTC`/`Etc/GMT*`-Angaben direkt `UTC0`, sonst der POSIX-Host-Offset (`LOC-1`).
                let eff_tz = resolve_effective_docker_tz(&safe_image, tz);
                args.push("-e".to_string());
                args.push(format!("TZ={eff_tz}"));
            }
            let container_wd = match workdir_rel {
                Some(rel) => format!("/workspace/{rel}"),
                None => "/workspace".to_string(),
            };
            args.extend([
                "-w".to_string(),
                container_wd,
                safe_image,
                "sh".to_string(),
                "-c".to_string(),
                CONTAINER_SHELL_WRAPPER.to_string(),
                "_".to_string(),
                cmd.to_string(),
            ]);
            Some((bin.to_string(), args))
        }
    }
}

/// Spezifikation zum Start einer gehärteten interaktiven Sandbox-Shell (z. B. aus dem Terminal-Deck).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveSandboxShellSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Optionales `(engine, container_name)`-Paar für sauberes `docker/podman rm -f` beim Beenden.
    pub container_cleanup: Option<(String, String)>,
}

fn validate_ephemeral_container_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let ok = !trimmed.is_empty()
        && trimmed.len() <= 63
        && trimmed.as_bytes()[0].is_ascii_alphanumeric()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(trimmed.to_string())
    } else {
        Err(format!("Ungültiger Container-Name für Sandbox-Shell: '{trimmed}'"))
    }
}

/// Baut einen gehärteten interaktiven Shell-Aufruf (`sh -i`) für das aktive Sandbox-Backend
/// (`docker`, `podman`, `bwrap`, `wsl_bwrap`) mit exakt denselben Mounts und Isolations-Flags
/// (`--rm`, `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
/// `--user=65534:65534`, `/workspace[:ro]`, `/workspaces/N[:ro]`, `/sandbox`, `/parent-sandbox:ro`,
/// `/shared[:ro]`, `/attachments:ro`, `/skills:ro`, `TZ`) wie `terminal_exec`.
pub fn build_interactive_sandbox_shell_command(
    backend: &SandboxBackend,
    project_dir: Option<&str>,
    limits: &SandboxLimits,
    allocate_tty: bool,
    container_name: Option<&str>,
) -> Result<InteractiveSandboxShellSpec, String> {
    limits.validate()?;
    if matches!(backend, SandboxBackend::Os) {
        return Err(
            "Sandbox-Shell erfordert ein isoliertes Sandbox-Backend (docker, podman, bwrap oder wsl_bwrap). Aktuell ist 'os' aktiv — aktiviere z. B. Docker via `rusty_hermes sandbox build-image --activate`."
                .to_string(),
        );
    }
    let ResolvedSandboxMounts {
        abs_dir,
        mount_root,
        workdir_rel,
        resolved_extras,
        primary_rw,
        att_mount,
        sandbox_mount,
        parent_sandbox_mount,
        shared_mount,
        skills_mount,
        safe_tz,
    } = resolve_sandbox_mounts_inner(project_dir, limits).ok_or_else(|| {
        "Sandbox-Shell konnte das Arbeitsverzeichnis nicht sicher auflösen (Fail-Closed: bitte gültiges Projektverzeichnis wählen)."
            .to_string()
    })?;

    match backend {
        SandboxBackend::Os => unreachable!(),
        SandboxBackend::WslBwrap => {
            let wsl_mount = windows_path_to_wsl(&mount_root)
                .ok_or_else(|| "Windows-Pfad konnte nicht nach WSL konvertiert werden.".to_string())?;
            let wsl_chdir = windows_path_to_wsl(&abs_dir)
                .ok_or_else(|| "Windows-Arbeitsverzeichnis konnte nicht nach WSL konvertiert werden.".to_string())?;
            let mut args = vec!["--exec".to_string(), "bwrap".to_string()];
            append_minimal_bwrap_fs_args(&mut args, false);
            args.extend([
                "--dir".to_string(),
                wsl_mount.clone(),
                if primary_rw { "--bind" } else { "--ro-bind" }.to_string(),
                wsl_mount.clone(),
                wsl_mount.clone(),
            ]);
            for ex in &resolved_extras {
                if let Some(wsl_ex) = windows_path_to_wsl(ex)
                    && wsl_ex != wsl_mount
                    && !is_broad_forbidden_extra_mount(&wsl_ex)
                {
                    let ex_rw = is_mount_dir_writable(ex, limits);
                    args.extend([
                        "--dir".to_string(),
                        wsl_ex.clone(),
                        if ex_rw { "--bind" } else { "--ro-bind" }.to_string(),
                        wsl_ex.clone(),
                        wsl_ex,
                    ]);
                }
            }
            let mut has_sandbox = false;
            if let Some(ref sb_host) = sandbox_mount
                && let Some(wsl_sb) = windows_path_to_wsl(sb_host)
                && !is_broad_forbidden_extra_mount(&wsl_sb)
            {
                has_sandbox = true;
                args.extend([
                    "--dir".to_string(),
                    "/sandbox".to_string(),
                    "--bind".to_string(),
                    wsl_sb,
                    "/sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SANDBOX_DIR".to_string(),
                    "/sandbox".to_string(),
                ]);
            }
            if let Some(ref psb_host) = parent_sandbox_mount
                && let Some(wsl_psb) = windows_path_to_wsl(psb_host)
                && !is_broad_forbidden_extra_mount(&wsl_psb)
            {
                args.extend([
                    "--dir".to_string(),
                    "/parent-sandbox".to_string(),
                    "--ro-bind".to_string(),
                    wsl_psb,
                    "/parent-sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_PARENT_SANDBOX_DIR".to_string(),
                    "/parent-sandbox".to_string(),
                ]);
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount
                && let Some(wsl_sh) = windows_path_to_wsl(sh_host)
                && !is_broad_forbidden_extra_mount(&wsl_sh)
            {
                args.extend([
                    "--dir".to_string(),
                    "/shared".to_string(),
                    if sh_mode == "rw" { "--bind" } else { "--ro-bind" }.to_string(),
                    wsl_sh,
                    "/shared".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SHARED_DIR".to_string(),
                    "/shared".to_string(),
                ]);
            }
            if let Some(ref att_host) = att_mount
                && let Some(wsl_att) = windows_path_to_wsl(att_host)
                && !is_broad_forbidden_extra_mount(&wsl_att)
            {
                args.extend([
                    "--dir".to_string(),
                    "/attachments".to_string(),
                    "--ro-bind".to_string(),
                    wsl_att,
                    "/attachments".to_string(),
                    "--setenv".to_string(),
                    "HERMES_ATTACHMENTS_DIR".to_string(),
                    "/attachments".to_string(),
                ]);
            }
            if let Some(ref sk_host) = skills_mount
                && let Some(wsl_sk) = windows_path_to_wsl(sk_host)
                && !is_broad_forbidden_extra_mount(&wsl_sk)
            {
                args.extend([
                    "--dir".to_string(),
                    "/skills".to_string(),
                    "--ro-bind".to_string(),
                    wsl_sk,
                    "/skills".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SKILLS_DIR".to_string(),
                    "/skills".to_string(),
                ]);
            }
            if let Some(ref tz) = safe_tz {
                args.extend(["--setenv".to_string(), "TZ".to_string(), tz.clone()]);
            }
            args.extend([
                "--setenv".to_string(),
                "TERM".to_string(),
                "xterm-256color".to_string(),
                "--setenv".to_string(),
                "PS1".to_string(),
                "hermes-sandbox:$ ".to_string(),
                "--chdir".to_string(),
                if has_sandbox { "/sandbox".to_string() } else { wsl_chdir },
                "--".to_string(),
                "sh".to_string(),
                "-i".to_string(),
            ]);
            Ok(InteractiveSandboxShellSpec {
                program: "wsl.exe".to_string(),
                args,
                container_cleanup: None,
            })
        }
        SandboxBackend::Bwrap => {
            let mut args = Vec::new();
            append_minimal_bwrap_fs_args(&mut args, false);
            args.extend([
                "--dir".to_string(),
                mount_root.clone(),
                if primary_rw { "--bind" } else { "--ro-bind" }.to_string(),
                mount_root.clone(),
                mount_root.clone(),
            ]);
            for ex in &resolved_extras {
                if !is_broad_forbidden_extra_mount(ex) {
                    let ex_rw = is_mount_dir_writable(ex, limits);
                    args.extend([
                        "--dir".to_string(),
                        ex.clone(),
                        if ex_rw { "--bind" } else { "--ro-bind" }.to_string(),
                        ex.clone(),
                        ex.clone(),
                    ]);
                }
            }
            let mut has_sandbox = false;
            if let Some(ref sb_host) = sandbox_mount
                && !is_broad_forbidden_extra_mount(sb_host)
            {
                has_sandbox = true;
                args.extend([
                    "--dir".to_string(),
                    "/sandbox".to_string(),
                    "--bind".to_string(),
                    sb_host.clone(),
                    "/sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SANDBOX_DIR".to_string(),
                    "/sandbox".to_string(),
                ]);
            }
            if let Some(ref psb_host) = parent_sandbox_mount
                && !is_broad_forbidden_extra_mount(psb_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/parent-sandbox".to_string(),
                    "--ro-bind".to_string(),
                    psb_host.clone(),
                    "/parent-sandbox".to_string(),
                    "--setenv".to_string(),
                    "HERMES_PARENT_SANDBOX_DIR".to_string(),
                    "/parent-sandbox".to_string(),
                ]);
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount
                && !is_broad_forbidden_extra_mount(sh_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/shared".to_string(),
                    if sh_mode == "rw" { "--bind" } else { "--ro-bind" }.to_string(),
                    sh_host.clone(),
                    "/shared".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SHARED_DIR".to_string(),
                    "/shared".to_string(),
                ]);
            }
            if let Some(ref att_host) = att_mount
                && !is_broad_forbidden_extra_mount(att_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/attachments".to_string(),
                    "--ro-bind".to_string(),
                    att_host.clone(),
                    "/attachments".to_string(),
                    "--setenv".to_string(),
                    "HERMES_ATTACHMENTS_DIR".to_string(),
                    "/attachments".to_string(),
                ]);
            }
            if let Some(ref sk_host) = skills_mount
                && !is_broad_forbidden_extra_mount(sk_host)
            {
                args.extend([
                    "--dir".to_string(),
                    "/skills".to_string(),
                    "--ro-bind".to_string(),
                    sk_host.clone(),
                    "/skills".to_string(),
                    "--setenv".to_string(),
                    "HERMES_SKILLS_DIR".to_string(),
                    "/skills".to_string(),
                ]);
            }
            if limits.container_tz_explicit
                && let Some(ref tz) = safe_tz
            {
                args.extend(["--setenv".to_string(), "TZ".to_string(), tz.clone()]);
            }
            args.extend([
                "--setenv".to_string(),
                "TERM".to_string(),
                "xterm-256color".to_string(),
                "--setenv".to_string(),
                "PS1".to_string(),
                "hermes-sandbox:$ ".to_string(),
                "--chdir".to_string(),
                if has_sandbox { "/sandbox".to_string() } else { abs_dir },
                "--".to_string(),
                "sh".to_string(),
                "-i".to_string(),
            ]);
            Ok(InteractiveSandboxShellSpec {
                program: "bwrap".to_string(),
                args,
                container_cleanup: None,
            })
        }
        SandboxBackend::Docker(image) | SandboxBackend::Podman(image) => {
            let bin = if matches!(backend, SandboxBackend::Docker(_)) {
                "docker"
            } else {
                "podman"
            };
            let safe_image = validate_container_image(image)?;
            let validated_name = match container_name {
                Some(raw) if !raw.trim().is_empty() => Some(validate_ephemeral_container_name(raw)?),
                _ => None,
            };
            let pids_limit = limits
                .max_processes
                .filter(|&p| p > 0)
                .map(|p| p.clamp(4, 4096))
                .unwrap_or(64);
            let mem_limit = match limits.max_memory_mb.filter(|&m| m > 0) {
                Some(mb) => format!("{}m", mb.clamp(64, 65536)),
                None => "1g".to_string(),
            };
            let primary_vol = if primary_rw {
                format!("{mount_root}:/workspace")
            } else {
                format!("{mount_root}:/workspace:ro")
            };
            let mut args = vec!["run".to_string(), "--rm".to_string()];
            if let Some(ref cname) = validated_name {
                args.push("--name".to_string());
                args.push(cname.clone());
            }
            args.push(if allocate_tty { "-it" } else { "-i" }.to_string());
            args.extend([
                "--network=none".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges".to_string(),
                "--user=65534:65534".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,noexec,nosuid,size=64m".to_string(),
                format!("--pids-limit={pids_limit}"),
                format!("--memory={mem_limit}"),
                "-e".to_string(),
                "HOME=/tmp".to_string(),
                "-e".to_string(),
                "PYTHONDONTWRITEBYTECODE=1".to_string(),
                "-e".to_string(),
                "TERM=xterm-256color".to_string(),
                "-e".to_string(),
                "PS1=hermes-sandbox:$ ".to_string(),
                "-v".to_string(),
                primary_vol,
            ]);
            for (idx, ex) in resolved_extras.iter().enumerate() {
                let ex_rw = is_mount_dir_writable(ex, limits);
                args.push("-v".to_string());
                if ex_rw {
                    args.push(format!("{ex}:/workspaces/{}", idx + 1));
                } else {
                    args.push(format!("{ex}:/workspaces/{}:ro", idx + 1));
                }
            }
            if let Some(ref sb_host) = sandbox_mount {
                args.push("-v".to_string());
                args.push(format!("{sb_host}:/sandbox"));
                args.push("-e".to_string());
                args.push("HERMES_SANDBOX_DIR=/sandbox".to_string());
            }
            if let Some(ref psb_host) = parent_sandbox_mount {
                args.push("-v".to_string());
                args.push(format!("{psb_host}:/parent-sandbox:ro"));
                args.push("-e".to_string());
                args.push("HERMES_PARENT_SANDBOX_DIR=/parent-sandbox".to_string());
            }
            if let Some((ref sh_host, sh_mode)) = shared_mount {
                args.push("-v".to_string());
                if sh_mode == "rw" {
                    args.push(format!("{sh_host}:/shared"));
                } else {
                    args.push(format!("{sh_host}:/shared:ro"));
                }
                args.push("-e".to_string());
                args.push("HERMES_SHARED_DIR=/shared".to_string());
            }
            if let Some(ref att_host) = att_mount {
                args.push("-v".to_string());
                args.push(format!("{att_host}:/attachments:ro"));
                args.push("-e".to_string());
                args.push("HERMES_ATTACHMENTS_DIR=/attachments".to_string());
            }
            if let Some(ref sk_host) = skills_mount {
                args.push("-v".to_string());
                args.push(format!("{sk_host}:/skills:ro"));
                args.push("-e".to_string());
                args.push("HERMES_SKILLS_DIR=/skills".to_string());
            }
            if let Some(ref tz) = safe_tz {
                let eff_tz = resolve_effective_docker_tz(&safe_image, tz);
                args.push("-e".to_string());
                args.push(format!("TZ={eff_tz}"));
            }
            let container_wd = if sandbox_mount.is_some() {
                "/sandbox".to_string()
            } else {
                match workdir_rel {
                    Some(rel) => format!("/workspace/{rel}"),
                    None => "/workspace".to_string(),
                }
            };
            args.extend([
                "-w".to_string(),
                container_wd,
                safe_image,
                "sh".to_string(),
                "-i".to_string(),
            ]);
            Ok(InteractiveSandboxShellSpec {
                program: bin.to_string(),
                args,
                container_cleanup: validated_name.map(|n| (bin.to_string(), n)),
            })
        }
    }
}

#[cfg(windows)]
mod win_job {
    use super::SandboxLimits;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
        JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> HANDLE;
    }

    /// Standard-Prozesslimit für `sandbox_mode == "project"` gegen Fork-Bombs.
    const DEFAULT_PROJECT_ACTIVE_PROCESS_LIMIT: u32 = 64;

    /// RAII-Guard für ein Windows-Job-Object (`KILL_ON_JOB_CLOSE`, UI-/Desktop-Restriktionen,
    /// `DIE_ON_UNHANDLED_EXCEPTION`, optionale Memory-/Prozess-Limits).
    pub struct ChildJobGuard {
        handle: HANDLE,
        ui_restrictions_applied: bool,
        active_process_limit: Option<u32>,
    }

    // SAFETY: Ein Win32-Job-Object-HANDLE ist ein kernel-verwalteter Prozess-Handle ohne
    // Thread-Affinität; es wird ausschließlich lesend für AssignProcessToJobObject genutzt
    // und exakt einmal im exklusiven `Drop` geschlossen.
    unsafe impl Send for ChildJobGuard {}
    // SAFETY: Alle `&self`-Methoden (`assign_pid`, `assign_handle`, Getter) übergeben das
    // unveränderliche Kernel-Handle nur an thread-sichere Win32-APIs.
    unsafe impl Sync for ChildJobGuard {}

    impl ChildJobGuard {
        /// RH-A02 (Fail-Closed): Erstellt und konfiguriert ein Windows Job Object verbindlich.
        /// Scheitert `CreateJobObjectW` oder `SetInformationJobObject`, wird ein `Err` geliefert,
        /// sodass kein ungesandboxter Kindprozess gestartet wird.
        pub fn try_new(limits: &SandboxLimits) -> std::io::Result<Self> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle == 0 || handle == -1 {
                return Err(std::io::Error::last_os_error());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            if let Some(mb) = limits.max_memory_mb.filter(|&m| m > 0) {
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                info.ProcessMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
            }
            let effective_max_procs = limits.max_processes.filter(|&p| p > 0).or_else(|| {
                if limits.sandbox_mode.as_deref() == Some("project") {
                    Some(DEFAULT_PROJECT_ACTIVE_PROCESS_LIMIT)
                } else {
                    None
                }
            });
            if let Some(procs) = effective_max_procs {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = procs;
            }
            info.BasicLimitInformation.LimitFlags = flags;
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }

            let ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            let ui_restrictions_applied = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectBasicUIRestrictions,
                    (&raw const ui_info).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            } != 0;

            Ok(Self {
                handle,
                ui_restrictions_applied,
                active_process_limit: effective_max_procs,
            })
        }

        pub fn new(limits: &SandboxLimits) -> Option<Self> {
            Self::try_new(limits).ok()
        }

        pub fn ui_restrictions_applied(&self) -> bool {
            self.ui_restrictions_applied
        }

        pub fn active_process_limit(&self) -> Option<u32> {
            self.active_process_limit
        }

        pub fn assign_pid(&self, pid: u32) -> bool {
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_h == 0 || proc_h == -1 {
                return false;
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_h) } != 0;
            unsafe { CloseHandle(proc_h) };
            ok
        }

        /// Weist ein bereits geöffnetes Win32-Prozess-Handle (z. B. aus `CreateProcessAsUserW`
        /// im `CREATE_SUSPENDED`-Zustand) atomar und ohne Race-Window diesem Job Object zu.
        pub fn assign_handle(&self, proc_handle: HANDLE) -> bool {
            if proc_handle == 0 || proc_handle == -1 {
                return false;
            }
            unsafe { AssignProcessToJobObject(self.handle, proc_handle) != 0 }
        }
    }

    impl Drop for ChildJobGuard {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != -1 {
                // SAFETY: `self.handle` ist ein von `CreateJobObjectW` bezogenes gültiges Handle,
                // das exklusiv diesem Guard gehört und hier exakt einmal geschlossen wird.
                unsafe { CloseHandle(self.handle) };
            }
        }
    }

    /// Erstellt ein leichtgewichtiges Root-Job-Object (`KILL_ON_JOB_CLOSE | BREAKAWAY_OK`)
    /// ohne Memory-/Prozess-/UI-Limits, sodass strengere verschachtelte `ChildJobGuard`-Jobs
    /// darunter funktionieren und gewollt eigenständige Prozesse (Updater, Re-Exec, Explorer)
    /// sauber per `CREATE_BREAKAWAY_FROM_JOB` ausbrechen können.
    pub(super) fn create_root_tree_job_handle() -> std::io::Result<HANDLE> {
        // SAFETY: Null-Attribute und anonymer Name sind laut Win32-API zulässig.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle == 0 || handle == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` ist eine reine C-POD-Struktur.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        // SAFETY: `handle` ist ein gültiges Job-Handle, `info` zeigt auf gültigen Speicher korrekter Größe.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Aufräumen des gerade erzeugten gültigen Handles im Fehlerfall.
            unsafe { CloseHandle(handle) };
            return Err(err);
        }
        Ok(handle)
    }

    static ROOT_TREE_JOB: std::sync::OnceLock<HANDLE> = std::sync::OnceLock::new();

    /// Bindet den laufenden Prozess einmalig an ein Root-Job-Object (`KILL_ON_JOB_CLOSE | BREAKAWAY_OK`).
    /// Das Handle bleibt bewusst bis zum Prozessende geöffnet, sodass der Windows-Kernel beim
    /// normalen Beenden oder Crash/Kill atomar alle Kind- und Enkelprozesse abräumt, ohne den
    /// eigenen Prozess vorzeitig während `Drop` zu terminieren.
    pub fn attach_process_tree_root() -> std::io::Result<bool> {
        if ROOT_TREE_JOB.get().is_some() {
            return Ok(true);
        }
        let handle = create_root_tree_job_handle()?;
        // SAFETY: `GetCurrentProcess()` liefert das gültige Pseudo-Handle des aktuellen Prozesses.
        let assigned = unsafe { AssignProcessToJobObject(handle, GetCurrentProcess()) } != 0;
        if !assigned {
            let err = std::io::Error::last_os_error();
            // SAFETY: Zuweisung fehlgeschlagen — Handle sofort freigeben.
            unsafe { CloseHandle(handle) };
            return Err(err);
        }
        if ROOT_TREE_JOB.set(handle).is_err() {
            // Konkurrierender Thread war schneller — eigenes Handle ist hier nicht mehr nötig,
            // aber da unser Prozess nun bereits im Job hängt, darf es nicht geschlossen werden,
            // falls es den Job halten würde; bei OnceLock-Rennen im Single-Thread-Start praktisch ausgeschlossen.
        }
        Ok(true)
    }

    #[cfg(test)]
    pub(super) struct ScopedRootTreeJob {
        handle: HANDLE,
    }

    #[cfg(test)]
    impl ScopedRootTreeJob {
        pub(super) fn try_new() -> std::io::Result<Self> {
            Ok(Self {
                handle: create_root_tree_job_handle()?,
            })
        }

        pub(super) fn assign_handle(&self, proc_handle: HANDLE) -> bool {
            if proc_handle == 0 || proc_handle == -1 {
                return false;
            }
            // SAFETY: Beide Handles werden vor dem Aufruf auf Gültigkeit geprüft.
            unsafe { AssignProcessToJobObject(self.handle, proc_handle) != 0 }
        }
    }

    #[cfg(test)]
    impl Drop for ScopedRootTreeJob {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != -1 {
                // SAFETY: Exklusives Test-Job-Handle schließen → KILL_ON_JOB_CLOSE für Test-Kinder.
                unsafe { CloseHandle(self.handle) };
            }
        }
    }
}

#[cfg(windows)]
pub use win_job::{ChildJobGuard, attach_process_tree_root};

/// Bindet den Hauptprozess (z. B. `hermes-desktop`) an eine gemeinsame Root-Prozessstruktur:
/// - **Windows:** Nested Root-Job-Object (`KILL_ON_JOB_CLOSE | BREAKAWAY_OK`) — alle Kind- &
///   Enkelprozesse (WebView2, Chrome, MCP, PTY, Python-Kernel, `terminal_exec`, `llama-server`)
///   erben diesen Job und werden beim Beenden/Absturz atomar vom Kernel aufgeräumt.
/// - **Linux:** `prctl(PR_SET_CHILD_SUBREAPER, 1)` — verwaiste Enkelprozesse bleiben im
///   Prozessbaum unter `hermes-desktop` statt zu PID 1 abzudriften.
#[cfg(target_os = "linux")]
pub fn attach_process_tree_root() -> std::io::Result<bool> {
    // SAFETY: `PR_SET_CHILD_SUBREAPER` nimmt genau ein Integer-Flag (1 = aktiv) und hat keine Pointer-Argumente.
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn attach_process_tree_root() -> std::io::Result<bool> {
    Ok(false)
}

/// Startet einen Prozess, der den Hauptprozess bewusst überleben darf (z. B. Self-Updater,
/// Profil-Wechsel Re-Exec oder Explorer/Dateimanager):
/// - **Windows:** nutzt `CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP` mit sauberem
///   Fallback ohne Breakaway, falls ein äußerer Parent-Job (IDE/CI) keinen Ausbruch erlaubt.
/// - **Unix:** startet direkt entkoppelt ohne `PR_SET_PDEATHSIG`.
pub fn spawn_detached_child(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP);
        match cmd.spawn() {
            Ok(child) => Ok(child),
            Err(e) if e.raw_os_error() == Some(5) => {
                cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
                cmd.spawn()
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        cmd.spawn()
    }
}

/// Win32 Restricted Process Token (`CreateRestrictedToken` + `DISABLE_MAX_PRIVILEGE` +
/// `SANDBOX_INERT` + Builtin-Administrators-SID-Entzug + optional Low Mandatory Integrity Level).
#[cfg(windows)]
pub mod win_restricted_token {
    use std::ffi::c_void;

    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;

    const DISABLE_MAX_PRIVILEGE: u32 = 0x0001;
    const SANDBOX_INERT: u32 = 0x0002;

    const TOKEN_INFORMATION_PRIVILEGES: u32 = 3;
    const TOKEN_INFORMATION_INTEGRITY_LEVEL: u32 = 25;
    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenMandatoryLabel {
        label: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
        fn GetLengthSid(p_sid: *mut c_void) -> u32;
        fn CreateRestrictedToken(
            existing_token_handle: isize,
            flags: u32,
            disable_sid_count: u32,
            sids_to_disable: *const SidAndAttributes,
            delete_privilege_count: u32,
            privileges_to_delete: *const c_void,
            restricted_sid_count: u32,
            sids_to_restrict: *const SidAndAttributes,
            new_token_handle: *mut isize,
        ) -> i32;
        fn SetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *const c_void,
            token_information_length: u32,
        ) -> i32;
    }

    /// Ergebnisbericht einer Windows-Restricted-Token-Erstellung.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RestrictedTokenReport {
        pub created: bool,
        pub disable_max_privilege: bool,
        pub admin_sid_disabled: bool,
        pub low_integrity_applied: bool,
        pub privilege_count_before: u32,
        pub privilege_count_after: u32,
    }

    /// RAII-Wrapper um ein Win32-Token-Handle, der beim Drop garantiert `CloseHandle` aufruft.
    pub struct OwnedTokenHandle {
        handle: isize,
    }

    impl OwnedTokenHandle {
        pub fn from_raw(handle: isize) -> Option<Self> {
            if handle == 0 || handle == -1 {
                None
            } else {
                Some(Self { handle })
            }
        }

        pub fn raw(&self) -> isize {
            self.handle
        }

        pub fn into_raw(mut self) -> isize {
            let h = self.handle;
            self.handle = 0;
            h
        }
    }

    impl Drop for OwnedTokenHandle {
        fn drop(&mut self) {
            close_token_handle(self.handle);
            self.handle = 0;
        }
    }

    struct LocalSidGuard(*mut c_void);

    impl LocalSidGuard {
        fn from_str(sid_str: &str) -> std::io::Result<Self> {
            let wide: Vec<u16> = sid_str.encode_utf16().chain(std::iter::once(0)).collect();
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut ptr) };
            if ok == 0 || ptr.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self(ptr))
        }

        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Schließt ein rohes Win32-Token-Handle sicher (No-Op für `0` / `INVALID_HANDLE_VALUE`).
    pub fn close_token_handle(h: isize) {
        if h != 0 && h != -1 {
            unsafe {
                CloseHandle(h);
            }
        }
    }

    fn query_token_privilege_count(token: isize) -> std::io::Result<u32> {
        let mut needed: u32 = 0;
        let _ = unsafe {
            GetTokenInformation(
                token,
                TOKEN_INFORMATION_PRIVILEGES,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed < 4 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_INFORMATION_PRIVILEGES,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]))
    }

    /// Erstellt ein eingeschränktes Windows-Prozess-Token mit `DISABLE_MAX_PRIVILEGE | SANDBOX_INERT`,
    /// deaktiviert die Builtin-Administrators-SID (`S-1-5-32-544`) und setzt bei `low_integrity == true`
    /// das Low Mandatory Integrity Level (`S-1-16-4096`).
    pub fn create_restricted_token(
        low_integrity: bool,
    ) -> std::io::Result<(isize, RestrictedTokenReport)> {
        let mut raw_proc_token: isize = 0;
        let open_ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY,
                &mut raw_proc_token,
            )
        };
        if open_ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let proc_token = OwnedTokenHandle::from_raw(raw_proc_token).ok_or_else(|| {
            std::io::Error::other("OpenProcessToken returned invalid handle")
        })?;

        let privilege_count_before = query_token_privilege_count(proc_token.raw())?;

        // Builtin Administrators SID: S-1-5-32-544
        let admin_sid = LocalSidGuard::from_str("S-1-5-32-544")?;
        let admin_sid_attr = SidAndAttributes {
            sid: admin_sid.as_ptr(),
            attributes: 0,
        };

        let mut raw_restricted: isize = 0;
        let create_ok = unsafe {
            CreateRestrictedToken(
                proc_token.raw(),
                DISABLE_MAX_PRIVILEGE | SANDBOX_INERT,
                1,
                &admin_sid_attr,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut raw_restricted,
            )
        };
        if create_ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let restricted = OwnedTokenHandle::from_raw(raw_restricted).ok_or_else(|| {
            std::io::Error::other("CreateRestrictedToken returned invalid handle")
        })?;

        let mut low_integrity_applied = false;
        if low_integrity {
            // Low Mandatory Integrity Level SID: S-1-16-4096
            let low_sid = LocalSidGuard::from_str("S-1-16-4096")?;
            let sid_len = unsafe { GetLengthSid(low_sid.as_ptr()) };
            let total_len = std::mem::size_of::<TokenMandatoryLabel>() + sid_len as usize;
            let mut buf = vec![0u64; total_len.div_ceil(8)];
            let tml = TokenMandatoryLabel {
                label: SidAndAttributes {
                    sid: low_sid.as_ptr(),
                    attributes: SE_GROUP_INTEGRITY,
                },
            };
            unsafe {
                std::ptr::write(buf.as_mut_ptr().cast::<TokenMandatoryLabel>(), tml);
            }
            let set_ok = unsafe {
                SetTokenInformation(
                    restricted.raw(),
                    TOKEN_INFORMATION_INTEGRITY_LEVEL,
                    buf.as_ptr().cast::<c_void>(),
                    total_len as u32,
                )
            };
            if set_ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            low_integrity_applied = true;
        }

        let privilege_count_after = query_token_privilege_count(restricted.raw())?;
        let report = RestrictedTokenReport {
            created: true,
            disable_max_privilege: true,
            admin_sid_disabled: true,
            low_integrity_applied,
            privilege_count_before,
            privilege_count_after,
        };
        Ok((restricted.into_raw(), report))
    }

    /// Erstellt ein Restricted Token, vergleicht Privilegienanzahl vorher/nachher, schließt das
    /// Handle sauber über `OwnedTokenHandle` und liefert den Fähigkeitsbericht zurück.
    pub fn probe_restricted_token_capabilities(
        low_integrity: bool,
    ) -> std::io::Result<RestrictedTokenReport> {
        let (raw_handle, report) = create_restricted_token(low_integrity)?;
        let _guard = OwnedTokenHandle::from_raw(raw_handle);
        Ok(report)
    }

    const HANDLE_FLAG_INHERIT_MASK: u32 = 0x0000_0001;
    const WAIT_TIMEOUT_CODE: u32 = 0x0000_0102;
    const STILL_ACTIVE_CODE: u32 = 259;
    const STD_ERROR_HANDLE_ID: u32 = 0xFFFF_FFF4; // (DWORD)-12
    const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;
    const FILE_SHARE_RW: u32 = 0x0000_0001 | 0x0000_0002;
    const OPEN_EXISTING_DISP: u32 = 3;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut isize,
            h_write_pipe: *mut isize,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn SetHandleInformation(h_object: isize, dw_mask: u32, dw_flags: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const windows_sys::Win32::System::Threading::STARTUPINFOW,
            lp_process_information: *mut windows_sys::Win32::System::Threading::PROCESS_INFORMATION,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CreateProcessAsUserW(
            h_token: isize,
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const windows_sys::Win32::System::Threading::STARTUPINFOW,
            lp_process_information: *mut windows_sys::Win32::System::Threading::PROCESS_INFORMATION,
        ) -> i32;
    }

    /// Ergebnis eines realen Kindprozess-Laufs mit `CreateRestrictedToken` + `CreateProcessAsUserW`
    /// + `ChildJobGuard` (ohne Race-Window dank `CREATE_SUSPENDED`).
    #[derive(Debug, Clone)]
    pub struct RestrictedRunOutput {
        pub stdout: Vec<u8>,
        pub stderr: Vec<u8>,
        pub exit_code: i32,
        pub timed_out: bool,
        pub token_report: RestrictedTokenReport,
        pub job_assigned: bool,
    }

    /// Quotiert ein einzelnes Windows-Argument gemäß Win32 `CommandLineToArgvW`-Regeln.
    pub fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r')) {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 4);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    /// Baut eine NUL-terminierte, modifizierbare UTF-16-Kommandozeile für `CreateProcessAsUserW`.
    pub fn build_windows_command_line(program: &str, args: &[String]) -> Vec<u16> {
        let mut parts = Vec::with_capacity(args.len() + 1);
        parts.push(quote_windows_arg(program));
        for a in args {
            parts.push(quote_windows_arg(a));
        }
        parts
            .join(" ")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Baut einen sortierten, doppelt-NUL-terminierten UTF-16-Environment-Block
    /// (`CREATE_UNICODE_ENVIRONMENT`), entfernt sensible Host-Keys und wendet `overrides`
    /// case-insensitiv an.
    pub fn build_sanitized_env_block_with_overrides(overrides: &[(String, String)]) -> Vec<u16> {
        let mut merged: std::collections::BTreeMap<String, (String, String)> =
            std::collections::BTreeMap::new();
        for (k, v) in std::env::vars() {
            if !crate::is_sensitive_child_env_key(&k)
                && !k.eq_ignore_ascii_case("HERMES_ATTACHMENTS_DIR")
                && !k.eq_ignore_ascii_case("HERMES_SANDBOX_DIR")
                && !k.eq_ignore_ascii_case("HERMES_PARENT_SANDBOX_DIR")
                && !k.eq_ignore_ascii_case("HERMES_SHARED_DIR")
                && !k.eq_ignore_ascii_case("HERMES_SKILLS_DIR")
                && !k.contains('\0')
                && !v.contains('\0')
            {
                merged.insert(k.to_ascii_uppercase(), (k, v));
            }
        }
        for (k, v) in overrides {
            if !k.is_empty() && !k.contains('\0') && !v.contains('\0') {
                merged.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
            }
        }
        let mut block: Vec<u16> = Vec::with_capacity(4096);
        for (_, (k, v)) in merged {
            block.extend(k.encode_utf16());
            block.push(b'=' as u16);
            block.extend(v.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }

    fn create_pipe_pair(read_inheritable: bool, write_inheritable: bool) -> std::io::Result<(OwnedTokenHandle, OwnedTokenHandle)> {
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let mut raw_read: isize = 0;
        let mut raw_write: isize = 0;
        let ok = unsafe { CreatePipe(&mut raw_read, &mut raw_write, &sa, 0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let read_h = OwnedTokenHandle::from_raw(raw_read)
            .ok_or_else(|| std::io::Error::other("CreatePipe returned invalid read handle"))?;
        let write_h = OwnedTokenHandle::from_raw(raw_write)
            .ok_or_else(|| std::io::Error::other("CreatePipe returned invalid write handle"))?;
        if !read_inheritable {
            let set_ok = unsafe { SetHandleInformation(read_h.raw(), HANDLE_FLAG_INHERIT_MASK, 0) };
            if set_ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if !write_inheritable {
            let set_ok = unsafe { SetHandleInformation(write_h.raw(), HANDLE_FLAG_INHERIT_MASK, 0) };
            if set_ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok((read_h, write_h))
    }

    fn spawn_pipe_reader(pipe_handle: OwnedTokenHandle, cap: usize) -> std::thread::JoinHandle<Vec<u8>> {
        let raw = pipe_handle.into_raw();
        std::thread::spawn(move || {
            use std::io::Read;
            use std::os::windows::io::FromRawHandle;
            let mut file = unsafe { std::fs::File::from_raw_handle(raw as *mut c_void) };
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() < cap {
                            let keep = (cap - out.len()).min(n);
                            out.extend_from_slice(&buf[..keep]);
                        }
                    }
                    Err(_) => break,
                }
            }
            out
        })
    }

    /// Führt einen Windows-Kindprozess mit echtem Restricted Token (`CreateRestrictedToken` +
    /// `CreateProcessAsUserW`) und Zero-Race-`ChildJobGuard`-Zuweisung (`CREATE_SUSPENDED` vor
    /// `ResumeThread`) aus.
    #[allow(clippy::too_many_arguments)]
    pub fn run_with_restricted_token(
        program: &str,
        args: &[String],
        working_dir: Option<&std::path::Path>,
        env_overrides: &[(String, String)],
        limits: &super::SandboxLimits,
        low_integrity: bool,
        timeout: std::time::Duration,
        read_cap: usize,
    ) -> std::io::Result<RestrictedRunOutput> {
        use windows_sys::Win32::System::Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, GetExitCodeProcess,
            PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW,
            TerminateProcess, WaitForSingleObject,
        };

        let (raw_token, token_report) = create_restricted_token(low_integrity)?;
        let token_guard = OwnedTokenHandle::from_raw(raw_token)
            .ok_or_else(|| std::io::Error::other("CreateRestrictedToken returned invalid handle"))?;

        // RH-A02 (Fail-Closed): Job Object MUSS erstellt werden, sonst wird kein Kindprozess gestartet.
        let job_guard = super::ChildJobGuard::try_new(limits).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("Fail-Closed (RH-A02): ChildJobGuard creation failed: {e}"),
            )
        })?;

        let (stdout_read, stdout_write) = create_pipe_pair(false, true)?;
        let (stderr_read, stderr_write) = create_pipe_pair(false, true)?;
        let (stdin_read, stdin_write) = create_pipe_pair(true, false)?;
        // Stdin-Schreibende vor dem Start schließen → Kindprozess liest sofort EOF statt zu blockieren.
        drop(stdin_write);

        let (app_wide, mut cmd_wide) = prepare_windows_launch(program, args)?;
        let app_ptr = app_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let env_block = build_sanitized_env_block_with_overrides(env_overrides);
        let cwd_wide: Option<Vec<u16>> = working_dir.map(|p| {
            let clean = super::strip_verbatim_prefix(p);
            clean.encode_utf16().chain(std::iter::once(0)).collect()
        });
        let cwd_ptr = cwd_wide
            .as_ref()
            .map_or(std::ptr::null(), |v| v.as_ptr());

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin_read.raw();
        si.hStdOutput = stdout_write.raw();
        si.hStdError = stderr_write.raw();

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
        let ok = unsafe {
            CreateProcessAsUserW(
                token_guard.raw(),
                app_ptr,
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                creation_flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_ptr,
                &si,
                &mut pi,
            )
        };
        // Eltern-Kopien der vererbten Pipe-Enden sofort schließen (sonst kein EOF beim Kind-Exit).
        drop(stdout_write);
        drop(stderr_write);
        drop(stdin_read);

        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let proc_guard = OwnedTokenHandle::from_raw(pi.hProcess)
            .ok_or_else(|| std::io::Error::other("CreateProcessAsUserW returned invalid process handle"))?;
        let thread_guard = OwnedTokenHandle::from_raw(pi.hThread)
            .ok_or_else(|| std::io::Error::other("CreateProcessAsUserW returned invalid thread handle"))?;

        // Zero-Race + RH-A02 (Fail-Closed): Prozess MUSS dem ChildJobGuard zugewiesen werden,
        // BEVOR der Hauptthread läuft.
        if !job_guard.assign_handle(proc_guard.raw()) {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Fail-Closed (RH-A02): AssignProcessToJobObject failed on suspended restricted child",
            ));
        }
        let job_assigned = true;

        let resume_rc = unsafe { ResumeThread(thread_guard.raw()) };
        if resume_rc == u32::MAX {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::last_os_error());
        }
        drop(thread_guard);

        let stdout_thread = spawn_pipe_reader(stdout_read, read_cap);
        let stderr_thread = spawn_pipe_reader(stderr_read, read_cap);

        let timeout_ms = timeout.as_millis().min((u32::MAX - 1) as u128) as u32;
        let wait_rc = unsafe { WaitForSingleObject(proc_guard.raw(), timeout_ms) };
        let (timed_out, exit_code) = if wait_rc == WAIT_TIMEOUT_CODE {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            drop(job_guard);
            unsafe {
                WaitForSingleObject(proc_guard.raw(), 2_000);
            }
            (true, -1)
        } else {
            let mut raw_code: u32 = 0;
            let got = unsafe { GetExitCodeProcess(proc_guard.raw(), &mut raw_code) };
            drop(job_guard);
            (false, if got != 0 { raw_code as i32 } else { -1 })
        };

        let stdout = stdout_thread.join().unwrap_or_default();
        let stderr = stderr_thread.join().unwrap_or_default();

        Ok(RestrictedRunOutput {
            stdout,
            stderr,
            exit_code,
            timed_out,
            token_report,
            job_assigned,
        })
    }

    /// RH-A03: Laufender, dauerhafter Windows-Kindprozess unter `CreateRestrictedToken` +
    /// `CreateProcessAsUserW` + fail-closed `ChildJobGuard` mit offenen Stdin/Stdout-Pipes
    /// (z. B. für langlebige Python-Plugin-Bridges).
    pub struct PipedRestrictedChild {
        process: OwnedTokenHandle,
        pub pid: u32,
        pub stdin: Option<std::fs::File>,
        pub stdout: Option<std::fs::File>,
        pub job_guard: super::ChildJobGuard,
        pub token_report: RestrictedTokenReport,
    }

    unsafe impl Send for PipedRestrictedChild {}

    impl PipedRestrictedChild {
        /// Fragt nicht-blockierend den Exit-Code des Kindprozesses ab (`None` wenn noch aktiv).
        pub fn try_exit_code(&self) -> Option<i32> {
            use windows_sys::Win32::System::Threading::GetExitCodeProcess;
            let mut raw: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut raw) };
            if ok == 0 || raw == STILL_ACTIVE_CODE {
                None
            } else {
                Some(raw as i32)
            }
        }

        /// Wartet kurz auf das Prozessende und liefert den Exit-Code (falls innerhalb `timeout_ms` beendet).
        pub fn wait_exit_code(&self, timeout_ms: u32) -> Option<i32> {
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let _ = unsafe { WaitForSingleObject(self.process.raw(), timeout_ms) };
            self.try_exit_code()
        }

        /// Beendet den eingeschränkten Kindprozess sofort.
        pub fn terminate(&self) {
            use windows_sys::Win32::System::Threading::TerminateProcess;
            unsafe {
                TerminateProcess(self.process.raw(), 1);
            }
        }
    }

    impl Drop for PipedRestrictedChild {
        fn drop(&mut self) {
            self.stdin = None;
            self.stdout = None;
            self.terminate();
            // `job_guard` schließt beim Drop das Job Object (`KILL_ON_JOB_CLOSE`) und räumt den gesamten Prozessbaum ab.
        }
    }

    /// RH-A03: Startet einen langlebigen Windows-Kindprozess (z. B. `python.exe bridge_shim.py`)
    /// mit echtem Restricted Token (`CreateRestrictedToken` + `CreateProcessAsUserW`),
    /// Zero-Race-`ChildJobGuard` (`CREATE_SUSPENDED` vor `ResumeThread`) und offenen Stdin/Stdout-Pipes.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_piped_restricted_process(
        program: &str,
        args: &[String],
        working_dir: Option<&std::path::Path>,
        env_overrides: &[(String, String)],
        inherit_stderr: bool,
        limits: &super::SandboxLimits,
        low_integrity: bool,
    ) -> std::io::Result<PipedRestrictedChild> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
        };

        let (raw_token, token_report) = create_restricted_token(low_integrity)?;
        let token_guard = OwnedTokenHandle::from_raw(raw_token)
            .ok_or_else(|| std::io::Error::other("CreateRestrictedToken returned invalid handle"))?;

        let job_guard = super::ChildJobGuard::try_new(limits).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("Fail-Closed (RH-A02/RH-A03): ChildJobGuard creation failed: {e}"),
            )
        })?;

        let (stdin_read, stdin_write) = create_pipe_pair(true, false)?;
        let (stdout_read, stdout_write) = create_pipe_pair(false, true)?;

        let stderr_nul_guard = if !inherit_stderr {
            let nul_w: Vec<u16> = "NUL".encode_utf16().chain(std::iter::once(0)).collect();
            let sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: std::ptr::null_mut(),
                b_inherit_handle: 1,
            };
            let h = unsafe {
                CreateFileW(
                    nul_w.as_ptr(),
                    GENERIC_WRITE_ACCESS,
                    FILE_SHARE_RW,
                    &sa,
                    OPEN_EXISTING_DISP,
                    0,
                    0,
                )
            };
            Some(
                OwnedTokenHandle::from_raw(h)
                    .ok_or_else(std::io::Error::last_os_error)?,
            )
        } else {
            None
        };
        let stderr_handle = if let Some(ref g) = stderr_nul_guard {
            g.raw()
        } else {
            unsafe { GetStdHandle(STD_ERROR_HANDLE_ID) }
        };

        let (app_wide, mut cmd_wide) = prepare_windows_launch(program, args)?;
        let app_ptr = app_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let env_block = build_sanitized_env_block_with_overrides(env_overrides);
        let cwd_wide: Option<Vec<u16>> = working_dir.map(|p| {
            let clean = super::strip_verbatim_prefix(p);
            clean.encode_utf16().chain(std::iter::once(0)).collect()
        });
        let cwd_ptr = cwd_wide
            .as_ref()
            .map_or(std::ptr::null(), |v| v.as_ptr());

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin_read.raw();
        si.hStdOutput = stdout_write.raw();
        si.hStdError = stderr_handle;

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
        let ok = unsafe {
            CreateProcessAsUserW(
                token_guard.raw(),
                app_ptr,
                cmd_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                creation_flags,
                env_block.as_ptr().cast::<c_void>(),
                cwd_ptr,
                &si,
                &mut pi,
            )
        };
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_nul_guard);

        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let proc_guard = OwnedTokenHandle::from_raw(pi.hProcess)
            .ok_or_else(|| std::io::Error::other("CreateProcessAsUserW returned invalid process handle"))?;
        let thread_guard = OwnedTokenHandle::from_raw(pi.hThread)
            .ok_or_else(|| std::io::Error::other("CreateProcessAsUserW returned invalid thread handle"))?;

        if !job_guard.assign_handle(proc_guard.raw()) {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Fail-Closed (RH-A02/RH-A03): AssignProcessToJobObject failed on suspended restricted plugin",
            ));
        }

        let resume_rc = unsafe { ResumeThread(thread_guard.raw()) };
        if resume_rc == u32::MAX {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::last_os_error());
        }
        drop(thread_guard);

        let stdin_file = unsafe { std::fs::File::from_raw_handle(stdin_write.into_raw() as *mut c_void) };
        let stdout_file = unsafe { std::fs::File::from_raw_handle(stdout_read.into_raw() as *mut c_void) };

        Ok(PipedRestrictedChild {
            process: proc_guard,
            pid: pi.dwProcessId,
            stdin: Some(stdin_file),
            stdout: Some(stdout_file),
            job_guard,
            token_report,
        })
    }

    /// RH43-03: Stderr-Konfiguration für den allgemeinen Zero-Race-`CREATE_SUSPENDED`-Job-Spawner.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StderrMode {
        Piped,
        Null,
        Inherit,
    }

    /// RH43-03: Laufender Windows-Kindprozess, der garantiert per `CREATE_SUSPENDED` erstellt,
    /// VOR `ResumeThread` fail-closed über den rohen Prozess-Handle (`assign_handle`) an ein
    /// `ChildJobGuard` gebunden und erst danach gestartet wurde (Zero-Race-Job-Object-Isolation).
    pub struct SuspendedJobChild {
        process: OwnedTokenHandle,
        pub pid: u32,
        pub stdin: Option<std::fs::File>,
        pub stdout: Option<std::fs::File>,
        pub stderr: Option<std::fs::File>,
        pub job_guard: super::ChildJobGuard,
        pub restricted_token_report: Option<RestrictedTokenReport>,
    }

    unsafe impl Send for SuspendedJobChild {}

    impl SuspendedJobChild {
        /// Fragt nicht-blockierend den Exit-Code des Kindprozesses ab (`None` wenn noch aktiv).
        pub fn try_exit_code(&self) -> Option<i32> {
            use windows_sys::Win32::System::Threading::GetExitCodeProcess;
            let mut raw: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut raw) };
            if ok == 0 || raw == STILL_ACTIVE_CODE {
                None
            } else {
                Some(raw as i32)
            }
        }

        /// Wartet bis zu `timeout_ms` auf Prozessende und liefert den Exit-Code (falls beendet).
        pub fn wait_exit_code(&self, timeout_ms: u32) -> Option<i32> {
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            let _ = unsafe { WaitForSingleObject(self.process.raw(), timeout_ms) };
            self.try_exit_code()
        }

        /// Beendet den Kindprozess sofort; der anschließende Drop des `job_guard` räumt den gesamten Prozessbaum ab.
        pub fn terminate(&self) {
            use windows_sys::Win32::System::Threading::TerminateProcess;
            unsafe {
                TerminateProcess(self.process.raw(), 1);
            }
        }
    }

    impl Drop for SuspendedJobChild {
        fn drop(&mut self) {
            self.stdin = None;
            self.stdout = None;
            self.stderr = None;
            self.terminate();
            // `job_guard` schließt beim Drop das Job Object (`KILL_ON_JOB_CLOSE`) für den gesamten Prozessbaum.
        }
    }

    /// Resolves `<System32>\cmd.exe` via Win32 `GetSystemDirectoryW` (fallback `SystemRoot`/`WINDIR`)
    /// and fails closed if `cmd.exe` cannot be pinned to an absolute system path (no CWD hijack).
    fn resolve_system_cmd_exe() -> std::io::Result<String> {
        let mut buf = vec![0u16; 512];
        let mut len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len >= buf.len() {
            buf.resize(len + 1, 0);
            len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        }
        if len > 0 && len < buf.len() {
            let sys_dir = String::from_utf16_lossy(&buf[..len]);
            let cand = std::path::PathBuf::from(sys_dir).join("cmd.exe");
            if cand.is_file() {
                return Ok(cand.to_string_lossy().to_string());
            }
        }
        for var in ["SystemRoot", "WINDIR"] {
            if let Some(root) = std::env::var_os(var) {
                let cand = std::path::PathBuf::from(root)
                    .join("System32")
                    .join("cmd.exe");
                if cand.is_file() {
                    return Ok(cand.to_string_lossy().to_string());
                }
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Fail-Closed (F-2): System32\\cmd.exe konnte nicht sicher aufgelöst werden.",
        ))
    }

    /// Audit F-2 (CVE-2024-24576 / BatBadBut defense): Rejects characters that cannot be safely
    /// isolated from `cmd.exe /d /s /c` and inner `.cmd`/`.bat` `%1`/`%*` expansion.
    fn validate_windows_batch_token(label: &str, value: &str) -> std::io::Result<()> {
        if let Some(bad) = value.chars().find(|c| {
            matches!(
                c,
                '\0' | '\r' | '\n' | '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!'
            )
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Fail-Closed (F-2): Unsicheres cmd.exe-Metazeichen ({bad:?}) im Windows-Batch-{label} blockiert."
                ),
            ));
        }
        Ok(())
    }

    /// Always double-quotes an already-validated `.cmd`/`.bat` token so spaces, parentheses
    /// (e.g. `C:\Program Files (x86)\...`), `;`, `,`, and `=` remain literal in `cmd.exe`,
    /// while doubling trailing backslashes for downstream `CommandLineToArgvW` consumers.
    fn quote_windows_batch_arg(arg: &str) -> String {
        let mut out = String::with_capacity(arg.len() + 4);
        out.push('"');
        let trailing_bs = arg.chars().rev().take_while(|&c| c == '\\').count();
        out.push_str(arg);
        for _ in 0..trailing_bs {
            out.push('\\');
        }
        out.push('"');
        out
    }

    /// Builds a hardened UTF-16 `cmd.exe /d /s /c "<quoted_batch> <quoted_args...>"` command line
    /// together with the fail-closed pinned `<System32>\cmd.exe` application path.
    pub fn build_windows_batch_command_line(
        batch_path: &str,
        args: &[String],
    ) -> std::io::Result<(Vec<u16>, Vec<u16>)> {
        // Audit F-2 / LOW-5: Strip `\\?\` verbatim prefix (which cmd.exe rejects) and reject empty paths.
        let clean_batch = super::strip_verbatim_prefix(std::path::Path::new(batch_path));
        if clean_batch.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Fail-Closed (F-2): Leerer Windows-Batch-Programmpfad blockiert.",
            ));
        }
        validate_windows_batch_token("Programmpfad", &clean_batch)?;
        for arg in args {
            validate_windows_batch_token("Argument", arg)?;
        }
        let cmd_exe = resolve_system_cmd_exe()?;
        let mut inner = Vec::with_capacity(args.len() + 1);
        inner.push(quote_windows_batch_arg(&clean_batch));
        for arg in args {
            inner.push(quote_windows_batch_arg(arg));
        }
        let full = format!(
            "{} /d /s /c \"{}\"",
            quote_windows_arg(&cmd_exe),
            inner.join(" ")
        );
        let app_wide = cmd_exe
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cmd_wide = full
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        Ok((app_wide, cmd_wide))
    }

    /// Unified fail-closed launch preparer shared across ALL `win_restricted_token` spawners:
    /// blocks embedded NUL bytes (preventing `demo.cmd\0.exe` truncation bypasses) and empty
    /// program strings, then routes `.cmd`/`.bat` launches through `build_windows_batch_command_line`.
    fn prepare_windows_launch(
        program: &str,
        args: &[String],
    ) -> std::io::Result<(Option<Vec<u16>>, Vec<u16>)> {
        if program.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Fail-Closed (F-2): Leerer Programmname blockiert.",
            ));
        }
        if program.contains('\0') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Fail-Closed (F-2): NUL-Byte im Programmnamen blockiert.",
            ));
        }
        if args.iter().any(|a| a.contains('\0')) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Fail-Closed (F-2): NUL-Byte im Prozessargument blockiert.",
            ));
        }
        match resolve_windows_program_and_args(program, args) {
            ResolvedWindowsLaunch::Direct(prog, direct_args) => {
                Ok((None, build_windows_command_line(&prog, &direct_args)))
            }
            ResolvedWindowsLaunch::Batch(batch_path, batch_args) => {
                let (app, cmd) = build_windows_batch_command_line(&batch_path, &batch_args)?;
                Ok((Some(app), cmd))
            }
        }
    }

    enum ResolvedWindowsLaunch {
        Direct(String, Vec<String>),
        Batch(String, Vec<String>),
    }

    /// Löst `.cmd`/`.bat`-Programme (z. B. `npx.cmd`) für `CreateProcessW` gehärtet auf,
    /// während echte `.exe`/`.com`-Binaries direkt ohne Shell-Zwischenschicht gestartet werden.
    fn resolve_windows_program_and_args(program: &str, args: &[String]) -> ResolvedWindowsLaunch {
        let normalized_tail = program.trim_end_matches([' ', '.']).to_ascii_lowercase();
        let is_batch_explicit =
            normalized_tail.ends_with(".cmd") || normalized_tail.ends_with(".bat");
        if is_batch_explicit {
            return ResolvedWindowsLaunch::Batch(program.to_string(), args.to_vec());
        }
        // Bare command without extension: check PATH in .exe/.com before .cmd/.bat order.
        if !program.contains(['\\', '/'])
            && std::path::Path::new(program).extension().is_none()
            && let Some(path_var) = std::env::var_os("PATH")
        {
            for dir in std::env::split_paths(&path_var) {
                for ext in [".exe", ".com"] {
                    let cand = dir.join(format!("{program}{ext}"));
                    if cand.is_file() {
                        return ResolvedWindowsLaunch::Direct(program.to_string(), args.to_vec());
                    }
                }
                for ext in [".cmd", ".bat"] {
                    let cand = dir.join(format!("{program}{ext}"));
                    if cand.is_file() {
                        return ResolvedWindowsLaunch::Batch(
                            cand.to_string_lossy().to_string(),
                            args.to_vec(),
                        );
                    }
                }
            }
        }
        ResolvedWindowsLaunch::Direct(program.to_string(), args.to_vec())
    }

    fn open_inheritable_nul_write() -> std::io::Result<OwnedTokenHandle> {
        let nul_w: Vec<u16> = "NUL".encode_utf16().chain(std::iter::once(0)).collect();
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let h = unsafe {
            CreateFileW(
                nul_w.as_ptr(),
                GENERIC_WRITE_ACCESS,
                FILE_SHARE_RW,
                &sa,
                OPEN_EXISTING_DISP,
                0,
                0,
            )
        };
        OwnedTokenHandle::from_raw(h).ok_or_else(std::io::Error::last_os_error)
    }

    /// RH43-03: Allgemeiner Zero-Race-Windows-Prozessstarter (`CREATE_SUSPENDED` →
    /// `ChildJobGuard::try_new` → `assign_handle(pi.hProcess)` → `ResumeThread`).
    /// Eliminates every post-spawn `assign_pid()` race window across Shell, MCP-Stdio,
    /// Background-Jobs (`process_registry`), Python Code-Kernel, and Plugin runtimes.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_in_job_suspended(
        program: &str,
        args: &[String],
        working_dir: Option<&std::path::Path>,
        env_overrides: &[(String, String)],
        pipe_stdin: bool,
        stderr_mode: StderrMode,
        limits: &super::SandboxLimits,
        use_restricted_token: bool,
        low_integrity: bool,
    ) -> std::io::Result<SuspendedJobChild> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
            ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
        };

        let token_pair = if use_restricted_token {
            let (raw_token, report) = create_restricted_token(low_integrity)?;
            let guard = OwnedTokenHandle::from_raw(raw_token).ok_or_else(|| {
                std::io::Error::other("CreateRestrictedToken returned invalid handle")
            })?;
            Some((guard, report))
        } else {
            None
        };

        let job_guard = super::ChildJobGuard::try_new(limits).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("Fail-Closed (RH-A02/RH43-03): ChildJobGuard creation failed: {e}"),
            )
        })?;

        let (stdin_read, stdin_write) = create_pipe_pair(true, false)?;
        let stdin_write = if pipe_stdin {
            Some(stdin_write)
        } else {
            drop(stdin_write);
            None
        };
        let (stdout_read, stdout_write) = create_pipe_pair(false, true)?;
        let (stderr_read, stderr_write_guard, stderr_handle) = match stderr_mode {
            StderrMode::Piped => {
                let (r, w) = create_pipe_pair(false, true)?;
                let raw = w.raw();
                (Some(r), Some(w), raw)
            }
            StderrMode::Null => {
                let nul = open_inheritable_nul_write()?;
                let raw = nul.raw();
                (None, Some(nul), raw)
            }
            StderrMode::Inherit => (None, None, unsafe { GetStdHandle(STD_ERROR_HANDLE_ID) }),
        };

        let (app_wide, mut cmd_wide) = prepare_windows_launch(program, args)?;
        let app_ptr = app_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        let env_block = build_sanitized_env_block_with_overrides(env_overrides);
        let cwd_wide: Option<Vec<u16>> = working_dir.map(|p| {
            let clean = super::strip_verbatim_prefix(p);
            clean.encode_utf16().chain(std::iter::once(0)).collect()
        });
        let cwd_ptr = cwd_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin_read.raw();
        si.hStdOutput = stdout_write.raw();
        si.hStdError = stderr_handle;

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
        let ok = if let Some((ref tok, _)) = token_pair {
            unsafe {
                CreateProcessAsUserW(
                    tok.raw(),
                    app_ptr,
                    cmd_wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    creation_flags,
                    env_block.as_ptr().cast::<c_void>(),
                    cwd_ptr,
                    &si,
                    &mut pi,
                )
            }
        } else {
            unsafe {
                CreateProcessW(
                    app_ptr,
                    cmd_wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    creation_flags,
                    env_block.as_ptr().cast::<c_void>(),
                    cwd_ptr,
                    &si,
                    &mut pi,
                )
            }
        };
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write_guard);

        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let proc_guard = OwnedTokenHandle::from_raw(pi.hProcess)
            .ok_or_else(|| std::io::Error::other("CreateProcess returned invalid process handle"))?;
        let thread_guard = OwnedTokenHandle::from_raw(pi.hThread)
            .ok_or_else(|| std::io::Error::other("CreateProcess returned invalid thread handle"))?;

        // RH43-03 Zero-Race: Job Object assignment happens strictly BEFORE ResumeThread!
        if !job_guard.assign_handle(proc_guard.raw()) {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Fail-Closed (RH43-03): AssignProcessToJobObject failed on suspended child process",
            ));
        }

        let resume_rc = unsafe { ResumeThread(thread_guard.raw()) };
        if resume_rc == u32::MAX {
            unsafe {
                TerminateProcess(proc_guard.raw(), 1);
            }
            return Err(std::io::Error::last_os_error());
        }
        drop(thread_guard);

        let stdin_file = stdin_write
            .map(|h| unsafe { std::fs::File::from_raw_handle(h.into_raw() as *mut c_void) });
        let stdout_file =
            unsafe { std::fs::File::from_raw_handle(stdout_read.into_raw() as *mut c_void) };
        let stderr_file = stderr_read
            .map(|h| unsafe { std::fs::File::from_raw_handle(h.into_raw() as *mut c_void) });

        Ok(SuspendedJobChild {
            process: proc_guard,
            pid: pi.dwProcessId,
            stdin: stdin_file,
            stdout: Some(stdout_file),
            stderr: stderr_file,
            job_guard,
            restricted_token_report: token_pair.map(|(_, r)| r),
        })
    }

    /// RH43-03: Blockierender Zero-Race-Lauf eines Windows-Kindprozesses per `CREATE_SUSPENDED` +
    /// `ChildJobGuard::assign_handle` + `ResumeThread` (ohne Restricted Token, z. B. für
    /// `wsl_bwrap`/`docker`/`podman`-Wrapper oder wenn `windows_restricted_token=false`).
    #[allow(clippy::too_many_arguments)]
    pub fn run_in_job_suspended(
        program: &str,
        args: &[String],
        working_dir: Option<&std::path::Path>,
        env_overrides: &[(String, String)],
        limits: &super::SandboxLimits,
        timeout: std::time::Duration,
        read_cap: usize,
    ) -> std::io::Result<RestrictedRunOutput> {
        use std::io::Read;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

        let mut child = spawn_in_job_suspended(
            program,
            args,
            working_dir,
            env_overrides,
            false,
            StderrMode::Piped,
            limits,
            false,
            false,
        )?;
        let stdout_file = child.stdout.take();
        let stderr_file = child.stderr.take();
        let spawn_reader = |file_opt: Option<std::fs::File>| {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                if let Some(mut f) = file_opt {
                    let mut buf = [0u8; 8192];
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if out.len() < read_cap {
                                    let keep = (read_cap - out.len()).min(n);
                                    out.extend_from_slice(&buf[..keep]);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                out
            })
        };
        let stdout_thread = spawn_reader(stdout_file);
        let stderr_thread = spawn_reader(stderr_file);

        let timeout_ms = timeout.as_millis().min((u32::MAX - 1) as u128) as u32;
        let wait_rc = unsafe { WaitForSingleObject(child.process.raw(), timeout_ms) };
        let (timed_out, exit_code) = if wait_rc == WAIT_TIMEOUT_CODE {
            child.terminate();
            let _ = unsafe { WaitForSingleObject(child.process.raw(), 2_000) };
            (true, -1)
        } else {
            let mut raw_code: u32 = 0;
            let got = unsafe { GetExitCodeProcess(child.process.raw(), &mut raw_code) };
            (false, if got != 0 { raw_code as i32 } else { -1 })
        };
        drop(child);

        let stdout = stdout_thread.join().unwrap_or_default();
        let stderr = stderr_thread.join().unwrap_or_default();

        Ok(RestrictedRunOutput {
            stdout,
            stderr,
            exit_code,
            timed_out,
            token_report: RestrictedTokenReport {
                created: false,
                disable_max_privilege: false,
                admin_sid_disabled: false,
                low_integrity_applied: false,
                privilege_count_before: 0,
                privilege_count_after: 0,
            },
            job_assigned: true,
        })
    }
}

#[cfg(not(windows))]
pub struct ChildJobGuard {
    pid: Option<u32>,
}

#[cfg(not(windows))]
impl ChildJobGuard {
    pub fn try_new(_limits: &SandboxLimits) -> std::io::Result<Self> {
        Ok(Self { pid: None })
    }

    pub fn new(limits: &SandboxLimits) -> Option<Self> {
        Self::try_new(limits).ok()
    }

    pub fn ui_restrictions_applied(&self) -> bool {
        false
    }

    pub fn active_process_limit(&self) -> Option<u32> {
        None
    }

    pub fn assign_pid(&mut self, pid: u32) -> bool {
        self.pid = Some(pid);
        true
    }
}

#[cfg(not(windows))]
impl Drop for ChildJobGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let _ = kill_process_group(pid);
        }
    }
}

/// Erzeugt unter Windows im `project`-Sandbox-Modus die isolierten Arbeitsverzeichnisse
/// `<session_sandbox_dir>\.hermes-sandbox\{tmp,home,appdata}` (bzw. unter `%TEMP%\rusty-hermes-win-sandbox\<proj_hash>\.hermes-sandbox`,
/// niemals direkt im Projekt-/Kunden-Git-Repo!) und liefert Root-Pfad + Env-Overrides zurück.
pub fn prepare_windows_sandbox_env_vars(
    limits: &SandboxLimits,
) -> Option<(PathBuf, Vec<(String, String)>)> {
    if !cfg!(windows) || limits.sandbox_mode.as_deref() != Some("project") {
        return None;
    }
    let project_dir = limits.project_dir.as_ref()?;
    let proj_s = project_dir.to_string_lossy();
    if !project_dir.is_dir()
        || crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(&proj_s)
        || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(&proj_s)
        || limits.path_overlaps_skills(&proj_s)
    {
        return None;
    }
    // v0.6.1: `.hermes-sandbox` NIEMALS im Projekt-/Kunden-Git-Repo anlegen (auch nicht bei RW-Lease),
    // damit keine fremden Temp-Verzeichnisse in Repos, TLD-Scans oder Deploy-Pakete geraten.
    let sandbox_root = if let Some(sb_host) =
        resolve_safe_attachment_mount_dir(limits.session_sandbox_dir.as_deref())
    {
        PathBuf::from(sb_host).join(".hermes-sandbox")
    } else {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(proj_s.to_ascii_lowercase().as_bytes());
        let digest = h.finalize();
        let proj_hash: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        std::env::temp_dir()
            .join("rusty-hermes-win-sandbox")
            .join(proj_hash)
            .join(".hermes-sandbox")
    };
    let tmp_dir = sandbox_root.join("tmp");
    let home_dir = sandbox_root.join("home");
    let appdata_dir = sandbox_root.join("appdata");
    // Audit L-4: Symlinks/NTFS-Junctions auf `.hermes-sandbox` und Unterordnern vor & nach Anlage abweisen
    for dir in [&sandbox_root, &tmp_dir, &home_dir, &appdata_dir] {
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && (crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(dir, &meta)
                || !meta.is_dir())
        {
            return None;
        }
    }
    std::fs::create_dir_all(&tmp_dir).ok()?;
    std::fs::create_dir_all(&home_dir).ok()?;
    std::fs::create_dir_all(&appdata_dir).ok()?;
    for dir in [&sandbox_root, &tmp_dir, &home_dir, &appdata_dir] {
        let meta = std::fs::symlink_metadata(dir).ok()?;
        if crate::guardrails::GuardrailConfig::is_symlink_or_reparse_at(dir, &meta)
            || !meta.is_dir()
        {
            return None;
        }
    }
    let tmp_s = tmp_dir.to_string_lossy().to_string();
    let home_s = home_dir.to_string_lossy().to_string();
    let appdata_s = appdata_dir.to_string_lossy().to_string();
    let vars = vec![
        ("TEMP".to_string(), tmp_s.clone()),
        ("TMP".to_string(), tmp_s),
        ("HERMES_SANDBOX_HOME".to_string(), home_s),
        ("HERMES_SANDBOX_APPDATA".to_string(), appdata_s),
        ("HERMES_SANDBOX_ISOLATED".to_string(), "1".to_string()),
    ];
    Some((sandbox_root, vars))
}

/// Konfiguriert unter Windows im `project`-Sandbox-Modus ein isoliertes Arbeits-Temp-Verzeichnis
/// `<project_dir>\.hermes-sandbox\{tmp,home,appdata}` (nur sofern `project_dir` bereits existiert)
/// und setzt `TEMP`, `TMP`, `HERMES_SANDBOX_HOME`, `HERMES_SANDBOX_APPDATA` sowie
/// `HERMES_SANDBOX_ISOLATED=1` am Kindprozess (ohne `USERPROFILE`/`APPDATA` für PowerShell zu brechen).
pub fn configure_windows_sandbox_env(
    cmd: &mut tokio::process::Command,
    limits: &SandboxLimits,
) -> Option<PathBuf> {
    let (sandbox_root, vars) = prepare_windows_sandbox_env_vars(limits)?;
    for (k, v) in vars {
        cmd.env(k, v);
    }
    Some(sandbox_root)
}

/// RH-A05: Minimale Linux-Gerätedateien für Landlock-Sandboxes (niemals pauschales RW auf `/dev`).
pub const MINIMAL_LINUX_RW_DEV_FILES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
];

#[cfg(target_os = "linux")]
mod linux_landlock {
    use super::{MINIMAL_LINUX_LANDLOCK_RO_PATHS, MINIMAL_LINUX_RW_DEV_FILES, SandboxLimits};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    #[repr(C)]
    struct LandlockRulesetAttrV1 {
        handled_access_fs: u64,
    }

    /// Landlock ABI v4+ (Linux >= 6.7): ergänzt `handled_access_net` zur TCP-Bind-/Connect-Sperre.
    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    // EXECUTE (1<<0) | READ_FILE (1<<2) | READ_DIR (1<<3) — benötigt, um /bin/bash & Shared-Libs auszuführen.
    const ACCESS_FS_RX: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    // v0.5.11 (Audit Minor #3): Reine Read-Only-Non-Exec-Verzeichnisrechte (READ_FILE | READ_DIR, kein EXECUTE)
    // für Chat-Anhänge (`0o444`). Interpreter wie `python3 /attachments/x.py` oder `bash /attachments/x.sh`
    // benötigen nur READ_FILE, während direktes `execve()` auf hochgeladene Binärdateien gesperrt bleibt.
    const ACCESS_FS_RO_NOEXEC: u64 = (1 << 2) | (1 << 3);
    // RH43-01: Reine Datei-RO/RX-Rechte (EXECUTE 1<<0 | READ_FILE 1<<2 — ohne Directory-Bit READ_DIR).
    const ACCESS_FS_FILE_RX: u64 = (1 << 0) | (1 << 2);
    // RH-A05: Reine Datei-/Device-RW-Rechte (WRITE_FILE 1<<1 | READ_FILE 1<<2 — keine Directory-Bits,
    // sonst lehnt der Linux-Kernel Charaktergeräte wie /dev/null mit EINVAL ab).
    const ACCESS_FS_FILE_RW: u64 = (1 << 1) | (1 << 2);
    // Alle 13 Landlock ABI v1 Dateisystem-Rechte (Bits 0..=12), kompatibel mit Kernel >= 5.13.
    const ACCESS_FS_RW_V1: u64 = (1 << 13) - 1;
    // Landlock ABI v4 Netzwerk-Rechte (Kernel >= 6.7): BIND_TCP (1<<0) | CONNECT_TCP (1<<1).
    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
    const ACCESS_NET_TCP_V4: u64 = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    /// Liefert die vom Kernel unterstützte Landlock-ABI-Version (`>= 1`) oder `None`.
    pub fn abi_version() -> Option<i32> {
        let ver = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        } as i32;
        if ver >= 1 { Some(ver) } else { None }
    }

    /// Vor dem `fork()`/`pre_exec()` allokierte Pfadliste — `apply_in_child()` ist strikt async-signal-safe.
    pub struct PreparedLandlock {
        ro_cstrs: Vec<CString>,
        ro_noexec_cstrs: Vec<CString>,
        ro_file_cstrs: Vec<CString>,
        rw_cstrs: Vec<CString>,
        rw_file_cstrs: Vec<CString>,
        block_tcp_network: bool,
        pub(super) private_tmp_dir: Option<PathBuf>,
    }

    /// v0.5.8 (Audit F5): Erstellt/verifiziert ein privates `0o700`-Temp-Verzeichnis für Landlock-
    /// Sandboxes (bevorzugt `$XDG_RUNTIME_DIR/rusty-hermes-sb-tmp`, sonst `/tmp/rusty-hermes-sb-tmp-<uid>`),
    /// statt das gemeinsame `/tmp` + `/var/tmp` RW freizugeben (verhindert Zugriff auf fremde `/tmp/*.sock`).
    fn linux_private_sandbox_tmp_dir() -> Option<PathBuf> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
        let uid = unsafe { libc::geteuid() };
        let candidate = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("rusty-hermes-sb-tmp"))
            .unwrap_or_else(|| PathBuf::from(format!("/tmp/rusty-hermes-sb-tmp-{uid}")));
        let ok = match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                !meta.file_type().is_symlink()
                    && meta.is_dir()
                    && meta.uid() == uid
                    && (meta.permissions().mode() & 0o077) == 0
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::create_dir(&candidate).is_ok() {
                    let _ = std::fs::set_permissions(
                        &candidate,
                        std::fs::Permissions::from_mode(0o700),
                    );
                    std::fs::symlink_metadata(&candidate).is_ok_and(|m| {
                        !m.file_type().is_symlink()
                            && m.is_dir()
                            && m.uid() == uid
                            && (m.permissions().mode() & 0o077) == 0
                    })
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        if ok { Some(candidate) } else { None }
    }

    impl PreparedLandlock {
        pub fn from_slices_with_net(
            rw_paths: &[&Path],
            ro_dirs: &[&Path],
            block_tcp_network: bool,
        ) -> Self {
            let mut ro_cstrs = Vec::with_capacity(ro_dirs.len());
            let mut ro_file_cstrs = Vec::new();
            for p in ro_dirs {
                let Ok(cs) = CString::new(p.as_os_str().as_bytes()) else {
                    continue;
                };
                if p.is_dir() {
                    ro_cstrs.push(cs);
                } else if p.exists() {
                    ro_file_cstrs.push(cs);
                }
            }
            let mut rw_cstrs = Vec::with_capacity(rw_paths.len());
            let mut rw_file_cstrs = Vec::new();
            for p in rw_paths {
                let Ok(cs) = CString::new(p.as_os_str().as_bytes()) else {
                    continue;
                };
                if p.is_dir() {
                    rw_cstrs.push(cs);
                } else if p.exists() {
                    rw_file_cstrs.push(cs);
                }
            }
            Self {
                ro_cstrs,
                ro_noexec_cstrs: Vec::new(),
                ro_file_cstrs,
                rw_cstrs,
                rw_file_cstrs,
                block_tcp_network,
                private_tmp_dir: None,
            }
        }

        /// Audit Round 3 (Fail-Closed): Unterscheidet explizit `Ok(None)` (Landlock nicht aktiv/
        /// nicht verfügbar) von `Err(reason)` (Sicherheitsverletzung, z. B. `project_dir` überlappt
        /// das isolierte Chat-Anhangsverzeichnis — Kindprozess darf dann NIEMALS unbeschränkt starten!).
        pub fn from_limits(limits: &SandboxLimits) -> Result<Option<Self>, String> {
            if limits.sandbox_mode.as_deref() != Some("project") {
                return Ok(None);
            }
            if abi_version().is_none() {
                return Ok(None);
            }
            let Some(proj) = limits.project_dir.as_ref() else {
                return Ok(None);
            };
            let Ok(canon_proj) = std::fs::canonicalize(proj) else {
                return Ok(None);
            };
            if !canon_proj.is_dir() {
                return Ok(None);
            }
            // Audit M3 + Round 2 #1 + Round 3 + v0.5.13 Audit H3 + v0.5.16 Audit F3 (Fail-Closed):
            // Chat-Anhangsverzeichnisse, Session-Sandboxes, Skill-Verzeichnisse und deren Überordner
            // dürfen niemals als Projektziel in Landlock dienen (`Err`, niemals `Ok(None)`!).
            let canon_proj_s = canon_proj.to_string_lossy();
            if crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(&canon_proj_s)
                || crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(&canon_proj_s)
                || limits.path_overlaps_skills(&canon_proj_s)
            {
                return Err(
                    "Landlock fail-closed: project_dir overlaps isolated attachments, sandboxes, or skills root"
                        .to_string(),
                );
            }
            // RH43-01: Nur minimale System-Laufzeitpfade RO/RX (kein /home, /root, /run, /opt, /mnt, /media, /etc/shadow).
            let mut ro_cstrs = Vec::new();
            let mut ro_noexec_cstrs = Vec::new();
            let mut ro_file_cstrs = Vec::new();
            for sys_path in MINIMAL_LINUX_LANDLOCK_RO_PATHS {
                let p = Path::new(sys_path);
                let Ok(cs) = CString::new(p.as_os_str().as_bytes()) else {
                    continue;
                };
                if p.is_dir() {
                    ro_cstrs.push(cs);
                } else if p.exists() {
                    ro_file_cstrs.push(cs);
                }
            }
            if limits.allow_network {
                let resolv = Path::new("/etc/resolv.conf");
                if resolv.exists()
                    && let Ok(cs) = CString::new(resolv.as_os_str().as_bytes())
                {
                    ro_file_cstrs.push(cs);
                }
            }
            // v0.5.11 (Audit Minor #3): Isoliertes Session-Anhangsverzeichnis strikt Read-Only & Non-Exec in Landlock freigeben.
            if let Some(att_host) =
                super::resolve_safe_attachment_mount_dir(limits.session_attachments_dir.as_deref())
                && let Ok(canon_att) = std::fs::canonicalize(&att_host)
                && canon_att.is_dir()
                && let Ok(cs) = CString::new(canon_att.as_os_str().as_bytes())
            {
                ro_noexec_cstrs.push(cs);
            }
            // v0.5.13: Eltern-Sandbox (für Subagenten) strikt Read-Only & Non-Exec in Landlock.
            if let Some(psb_host) =
                super::resolve_safe_attachment_mount_dir(limits.parent_sandbox_dir.as_deref())
                && let Ok(canon_psb) = std::fs::canonicalize(&psb_host)
                && canon_psb.is_dir()
                && let Ok(cs) = CString::new(canon_psb.as_os_str().as_bytes())
            {
                ro_noexec_cstrs.push(cs);
            }
            // v0.5.16: Skill-Verzeichnis (`/skills:ro`) strikt Read-Only & Non-Exec in Landlock.
            if let Some(sk_host) = super::resolve_safe_skills_mount_dir(
                limits.skills_dir.as_deref(),
                &limits.blocked_paths,
            )
                && let Ok(canon_sk) = std::fs::canonicalize(&sk_host)
                && canon_sk.is_dir()
                && let Ok(cs) = CString::new(canon_sk.as_os_str().as_bytes())
            {
                ro_noexec_cstrs.push(cs);
            }
            // Projektverzeichnis + Zusatz-Arbeitsverzeichnisse: RW nur wenn `!workspace_readonly`
            // oder explizit in `writable_workspace_dirs`, ansonsten RO in Landlock!
            // RH-A05: nur minimale /dev-Knoten (statt vollständigem `/dev`).
            let mut rw_cstrs = Vec::new();
            let proj_rw = super::is_mount_dir_writable(&canon_proj.to_string_lossy(), limits);
            if let Ok(cs) = CString::new(canon_proj.as_os_str().as_bytes()) {
                if proj_rw {
                    rw_cstrs.push(cs);
                } else {
                    ro_cstrs.push(cs);
                }
            }
            for extra in &limits.extra_workspace_dirs {
                if let Ok(canon_ex) = std::fs::canonicalize(extra)
                    && canon_ex.is_dir()
                    && canon_ex != canon_proj
                    && !crate::guardrails::GuardrailConfig::path_overlaps_any_attachments_root(
                        &canon_ex.to_string_lossy(),
                    )
                    && !crate::guardrails::GuardrailConfig::path_overlaps_any_sandboxes_root(
                        &canon_ex.to_string_lossy(),
                    )
                    && !limits.path_overlaps_skills(&canon_ex.to_string_lossy())
                    && let Ok(cs) = CString::new(canon_ex.as_os_str().as_bytes())
                {
                    let ex_rw = super::is_mount_dir_writable(&canon_ex.to_string_lossy(), limits);
                    if ex_rw {
                        rw_cstrs.push(cs);
                    } else {
                        ro_cstrs.push(cs);
                    }
                }
            }
            // v0.5.13: Eigener Session-Sandbox-Ordner immer RW in Landlock.
            if let Some(sb_host) =
                super::resolve_safe_attachment_mount_dir(limits.session_sandbox_dir.as_deref())
                && let Ok(canon_sb) = std::fs::canonicalize(&sb_host)
                && canon_sb.is_dir()
                && let Ok(cs) = CString::new(canon_sb.as_os_str().as_bytes())
            {
                rw_cstrs.push(cs);
            }
            // v0.5.13 + Audit F3: Optionaler Immer-Mount (`/shared`) je nach Modus RO oder RW in Landlock
            // (niemals wenn er `limits.skills_dir` überlappt).
            if let Some((sh_host, sh_mode)) = super::resolve_safe_shared_mount_dir(
                limits.always_mount_dir.as_deref(),
                &limits.always_mount_mode,
                &limits.blocked_paths,
            )
            .filter(|(sh_abs, _)| !limits.path_overlaps_skills(sh_abs))
                && let Ok(canon_sh) = std::fs::canonicalize(&sh_host)
                && canon_sh.is_dir()
                && !limits.path_overlaps_skills(&canon_sh.to_string_lossy())
                && let Ok(cs) = CString::new(canon_sh.as_os_str().as_bytes())
            {
                if sh_mode == "rw" {
                    rw_cstrs.push(cs);
                } else {
                    ro_cstrs.push(cs);
                }
            }
            // v0.5.8 (Audit F5): Privates `0o700`-Per-UID-Tempdir statt globalem `/tmp` & `/var/tmp`,
            // damit Landlock-Kindprozesse keine fremden `AF_UNIX`-Sockets in `/tmp` erreichen.
            let private_tmp_dir = linux_private_sandbox_tmp_dir();
            if let Some(ref ptmp) = private_tmp_dir
                && let Ok(cs) = CString::new(ptmp.as_os_str().as_bytes())
            {
                rw_cstrs.push(cs);
            }
            let mut rw_file_cstrs = Vec::new();
            for dev_file in MINIMAL_LINUX_RW_DEV_FILES {
                let p = Path::new(dev_file);
                if p.exists()
                    && let Ok(cs) = CString::new(p.as_os_str().as_bytes())
                {
                    rw_file_cstrs.push(cs);
                }
            }
            Ok(Some(Self {
                ro_cstrs,
                ro_noexec_cstrs,
                ro_file_cstrs,
                rw_cstrs,
                rw_file_cstrs,
                block_tcp_network: !limits.allow_network,
                private_tmp_dir,
            }))
        }

        /// Aktiviert Landlock mit reinen Syscalls (keine Heap-Allokation — sicher in `pre_exec`).
        /// F-03 (Fail-Closed): Jede einzelne `open`- und `SYS_LANDLOCK_ADD_RULE`-Operation wird
        /// geprüft — bei JEDEM Fehler bricht die Sandbox-Aktivierung komplett ab (`false`),
        /// sodass niemals ein unvollständiges Ruleset aktiviert wird.
        /// RH-007: Bei `block_tcp_network == true` und Kernel Landlock ABI >= 4 werden zusätzlich
        /// alle TCP-Connect- & TCP-Bind-Syscalls im Kernel gesperrt (`ACCESS_NET_TCP_V4`, ohne Port-Freigaben).
        pub fn apply_in_child(&self) -> bool {
            let ver = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_CREATE_RULESET,
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                    LANDLOCK_CREATE_RULESET_VERSION,
                )
            } as i32;
            if ver < 1 {
                return false;
            }
            let ruleset_fd = if self.block_tcp_network && ver >= 4 {
                let attr_v4 = LandlockRulesetAttrV4 {
                    handled_access_fs: ACCESS_FS_RW_V1,
                    handled_access_net: ACCESS_NET_TCP_V4,
                };
                unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_CREATE_RULESET,
                        &attr_v4 as *const LandlockRulesetAttrV4,
                        std::mem::size_of::<LandlockRulesetAttrV4>(),
                        0u32,
                    ) as i32
                }
            } else {
                let attr_v1 = LandlockRulesetAttrV1 {
                    handled_access_fs: ACCESS_FS_RW_V1,
                };
                unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_CREATE_RULESET,
                        &attr_v1 as *const LandlockRulesetAttrV1,
                        std::mem::size_of::<LandlockRulesetAttrV1>(),
                        0u32,
                    ) as i32
                }
            };
            if ruleset_fd < 0 {
                return false;
            }

            let add_list = |list: &[CString], access: u64| -> bool {
                for cstr in list {
                    let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                    if fd < 0 {
                        return false;
                    }
                    let rule = LandlockPathBeneathAttr {
                        allowed_access: access,
                        parent_fd: fd,
                    };
                    let rc = unsafe {
                        libc::syscall(
                            SYS_LANDLOCK_ADD_RULE,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &rule as *const LandlockPathBeneathAttr,
                            0u32,
                        )
                    };
                    unsafe { libc::close(fd) };
                    if rc != 0 {
                        return false;
                    }
                }
                true
            };

            if !add_list(&self.ro_cstrs, ACCESS_FS_RX)
                || !add_list(&self.ro_noexec_cstrs, ACCESS_FS_RO_NOEXEC)
                || !add_list(&self.ro_file_cstrs, ACCESS_FS_FILE_RX)
                || !add_list(&self.rw_cstrs, ACCESS_FS_RW_V1)
                || !add_list(&self.rw_file_cstrs, ACCESS_FS_FILE_RW)
            {
                unsafe { libc::close(ruleset_fd) };
                return false;
            }

            let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if no_new_privs != 0 {
                unsafe { libc::close(ruleset_fd) };
                return false;
            }
            let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
            unsafe { libc::close(ruleset_fd) };
            restricted == 0
        }
    }
}

/// RH43-02 / RH43-04: Linux-Kernel-`seccomp-bpf`-Netzwerksperre (x86_64 & aarch64).
/// Sperrt im Gegensatz zu Landlock ABI v4 (TCP-only) sämtliche Netzwerk-Sockets direkt beim
/// `socket()`-Syscall mit `-EACCES`: `AF_INET` (IPv4 TCP/UDP/DNS/RAW), `AF_INET6` (IPv6 TCP/UDP/DNS/RAW),
/// `AF_PACKET` (Raw Ethernet) und `AF_VSOCK` (Hypervisor-Sockets) sowie fremde Compat-ABIs (`int 0x80`),
/// während `AF_UNIX` für lokale Pipes/IPC erlaubt bleibt. Strikt async-signal-safe (`pre_exec`).
#[cfg(target_os = "linux")]
mod linux_seccomp {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const BPF_LD_W_ABS: u16 = 0x20;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const BPF_JMP_JEQ_K: u16 = 0x15;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const BPF_JMP_JGE_K: u16 = 0x35;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const BPF_RET_K: u16 = 0x06;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const SECCOMP_RET_ERRNO_EACCES: u32 = 0x0005_0000 | (libc::EACCES as u32);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    /// `SYS_io_uring_setup` is 425 on both x86_64 and aarch64; blocked so a sandboxed child cannot
    /// bypass `SYS_socket` filtering via `IORING_OP_SOCKET`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const SYS_IO_URING_SETUP_NR: u32 = 425;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
    #[cfg(target_arch = "x86_64")]
    const SYS_SOCKET_NR: u32 = 41;

    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;
    #[cfg(target_arch = "aarch64")]
    const SYS_SOCKET_NR: u32 = 198;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const AF_INET_U32: u32 = libc::AF_INET as u32;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const AF_INET6_U32: u32 = libc::AF_INET6 as u32;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const AF_PACKET_U32: u32 = 17;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const AF_BLUETOOTH_U32: u32 = 31;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const AF_VSOCK_U32: u32 = 40;

    /// Prüft, ob dieser Linux-Kernel `SECCOMP_MODE_FILTER` auf einer unterstützten Architektur bietet.
    pub fn is_supported() -> bool {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    }

    /// Installiert den 15-Instruktionen-BPF-Filter im Kindprozess (`pre_exec`, ohne Heap-Allokation).
    pub fn apply_network_block_in_child() -> bool {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            const OFF_NR: u32 = 0;
            const OFF_ARCH: u32 = 4;
            const OFF_ARG0: u32 = 16;

            let filter: [SockFilter; 15] = [
                // 0: load seccomp_data.arch
                SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFF_ARCH },
                // 1: if arch == CURRENT -> 3 else -> 2 (block foreign/32-bit compat ABI!)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_CURRENT },
                // 2: deny foreign ABI with EACCES
                SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EACCES },
                // 3: load seccomp_data.nr
                SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFF_NR },
                // 4: if nr >= X32_SYSCALL_BIT -> 13 (deny x32 compat ABI!) else -> 5
                SockFilter { code: BPF_JMP_JGE_K, jt: 8, jf: 0, k: X32_SYSCALL_BIT },
                // 5: if nr == SYS_io_uring_setup -> 13 (block IORING_OP_SOCKET bypass!) else -> 6
                SockFilter { code: BPF_JMP_JEQ_K, jt: 7, jf: 0, k: SYS_IO_URING_SETUP_NR },
                // 6: if nr == SYS_socket -> 7 else -> 14 (ALLOW)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 7, k: SYS_SOCKET_NR },
                // 7: load socket() arg0 (domain)
                SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFF_ARG0 },
                // 8: if AF_INET (IPv4 TCP/UDP/DNS/RAW) -> 13 (DENY)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 4, jf: 0, k: AF_INET_U32 },
                // 9: if AF_INET6 (IPv6 TCP/UDP/DNS/RAW) -> 13 (DENY)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 3, jf: 0, k: AF_INET6_U32 },
                // 10: if AF_PACKET (raw Ethernet) -> 13 (DENY)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 2, jf: 0, k: AF_PACKET_U32 },
                // 11: if AF_VSOCK -> 13 (DENY)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AF_VSOCK_U32 },
                // 12: if AF_BLUETOOTH -> 13 (DENY) else -> 14 (ALLOW AF_UNIX etc.)
                SockFilter { code: BPF_JMP_JEQ_K, jt: 0, jf: 1, k: AF_BLUETOOTH_U32 },
                // 13: return -EACCES
                SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EACCES },
                // 14: allow
                SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },
            ];
            let prog = SockFprog {
                len: filter.len() as u16,
                filter: filter.as_ptr(),
            };
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return false;
            }
            unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    &prog as *const SockFprog,
                    0,
                    0,
                ) == 0
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    }
}

/// RH43-02 / RH43-04: Liefert `true`, wenn Linux Kernel `seccomp-bpf` Netzwerk-Socket-Filterung
/// (`AF_INET`/`AF_INET6`/`AF_PACKET`/`AF_VSOCK` → `-EACCES`, deckt TCP+UDP+DNS+IPv6+RAW ab) verfügbar ist.
pub fn linux_seccomp_net_filter_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_seccomp::is_supported()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Plattformunabhängiger Prüf-Helper für F-03: verifiziert, dass jeder einzelne
/// `LANDLOCK_ADD_RULE`-Rückgabewert `0` ist (bei jedem Fehler `false` → Sandbox-Abbruch).
pub fn landlock_add_rule_results_ok(results: &[i64]) -> bool {
    results.iter().all(|&rc| rc == 0)
}

/// Liefert die Linux-Landlock-ABI-Version (`Some(v)` ab Kernel 5.13, sonst `None`).
pub fn linux_landlock_abi_version() -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        linux_landlock::abi_version()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// RH-A05 (Fail-Closed): Wendet `setpgid(0, 0)`, optionales `RLIMIT_AS` und optionales `RLIMIT_NPROC`
/// im Kindprozess (`pre_exec`) an und prüft JEDEN Rückgabewert strikt auf Fehler.
#[cfg(unix)]
fn apply_unix_rlimits_in_child(
    mem_bytes: Option<u64>,
    max_processes: Option<u32>,
) -> std::io::Result<()> {
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        // v0.5.8 (Audit F4): `PR_SET_DUMPABLE=0` im Kindprozess verhindert `ptrace` sowie
        // `/proc/<pid>/mem`- & `/proc/<pid>/environ`-Zugriffe zwischen Sandbox-Prozessen.
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` ist async-signal-safe und hat keine Pointer-Argumente.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }
    if let Some(bytes) = mem_bytes {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut cur) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let target = (bytes as libc::rlim_t).min(cur.rlim_max);
        let lim = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_AS, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(procs) = max_processes.filter(|&p| p > 0) {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut cur) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let target = (procs as libc::rlim_t).min(cur.rlim_max);
        let lim = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &lim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Konfiguriert Unix-Kindprozesse in einer eigenen Process-Group (`setpgid(0, 0)`),
/// setzt optionales `RLIMIT_AS` & `RLIMIT_NPROC` fail-closed und wendet unter Linux im Modus
/// `project` Landlock LSM (mit minimalen `/dev`-Geräteknoten) in `pre_exec` an.
#[cfg(unix)]
pub fn configure_unix_process_group(cmd: &mut tokio::process::Command, limits: &SandboxLimits) {
    let mem_bytes = limits
        .max_memory_mb
        .filter(|&m| m > 0)
        .map(|m| m.saturating_mul(1024 * 1024));
    let max_processes = limits.max_processes.filter(|&p| p > 0);
    #[cfg(target_os = "linux")]
    let prepared_landlock = linux_landlock::PreparedLandlock::from_limits(limits);
    #[cfg(target_os = "linux")]
    if let Ok(Some(ref ll)) = prepared_landlock
        && let Some(ref ptmp) = ll.private_tmp_dir
    {
        cmd.env("TMPDIR", ptmp).env("TEMP", ptmp).env("TMP", ptmp);
    }
    #[cfg(target_os = "linux")]
    let block_inet_seccomp = !limits.allow_network && linux_seccomp::is_supported();
    unsafe {
        cmd.pre_exec(move || {
            apply_unix_rlimits_in_child(mem_bytes, max_processes)?;
            #[cfg(target_os = "linux")]
            match &prepared_landlock {
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Landlock LSM setup rejected unsafe project_dir overlapping attachments root (fail-closed)",
                    ));
                }
                Ok(Some(ll)) if !ll.apply_in_child() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Landlock LSM restriction failed in child pre_exec (fail-closed)",
                    ));
                }
                Ok(_) => {}
            }
            #[cfg(target_os = "linux")]
            if block_inet_seccomp && !linux_seccomp::apply_network_block_in_child() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Linux seccomp-bpf AF_INET/AF_INET6 network block failed in child pre_exec (fail-closed)",
                ));
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn configure_unix_process_group(_cmd: &mut tokio::process::Command, _limits: &SandboxLimits) {}

/// Liefert eine ehrliche, plattformgenaue Übersicht der aktiven OS-Sandbox-Fähigkeiten
/// für Diagnose-Endpunkte, UI-Hinweise und Policy-Entscheidungen.
pub fn sandbox_isolation_summary(backend: &str) -> serde_json::Value {
    sandbox_isolation_summary_with_image(backend, None, false)
}

/// Erweiterte Sandbox-Übersicht inkl. konfiguriertem Container-Image, lokalem Präsenz-Status
/// (gecachtes `image inspect`), Live-Backend-Probe (`v0.5.18`) und verfügbaren Presets.
pub fn sandbox_isolation_summary_with_image(
    backend: &str,
    configured_image: Option<&str>,
    probe_image: bool,
) -> serde_json::Value {
    sandbox_isolation_summary_internal(backend, configured_image, probe_image, false)
}

/// v0.5.18: Live-Diagnose-Übersicht für alle Backends (`docker`, `podman`, `wsl_bwrap`, `bwrap`, `os`)
/// mit optionaler Cache-Umgehung (`force_refresh = true`).
pub fn sandbox_isolation_summary_live(
    backend: &str,
    configured_image: Option<&str>,
    force_refresh: bool,
) -> serde_json::Value {
    sandbox_isolation_summary_internal(backend, configured_image, true, force_refresh)
}

fn sandbox_isolation_summary_internal(
    backend: &str,
    configured_image: Option<&str>,
    run_live_probe: bool,
    force_refresh: bool,
) -> serde_json::Value {
    let normalized = match backend.trim().to_ascii_lowercase().as_str() {
        "bwrap" | "bubblewrap" => "bwrap",
        "wsl-bwrap" | "wsl_bwrap" => "wsl_bwrap",
        "docker" => "docker",
        "podman" => "podman",
        _ => "os",
    };
    let effective_image = configured_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_container_image)
        .unwrap_or_else(|| DEFAULT_BASE_SANDBOX_IMAGE.to_string());
    let img_lower = effective_image.to_ascii_lowercase();
    let is_minimal_base_alpine = img_lower == DEFAULT_BASE_SANDBOX_IMAGE
        || img_lower.starts_with("alpine:")
        || img_lower.starts_with("docker.io/library/alpine:");
    let live_probe = if run_live_probe {
        probe_sandbox_backend_live(normalized, configured_image, force_refresh)
    } else if normalized == "os" {
        probe_os_backend_live()
    } else {
        SandboxLiveProbe {
            state: "unchecked".to_string(),
            ok: false,
            isolated: false,
            backend: normalized.to_string(),
            backend_label: match normalized {
                "docker" => "Docker",
                "podman" => "Podman",
                "wsl_bwrap" => "WSL2 (bwrap)",
                "bwrap" => "Bubblewrap",
                _ => "OS",
            }
            .to_string(),
            summary: format!("Live-Status für {normalized} nicht geprüft"),
            error_detail: None,
            remediation_hint: None,
            remediation_cmd: None,
        }
    };
    let image_present = if run_live_probe {
        match normalized {
            "docker" | "podman" => match live_probe.state.as_str() {
                "ready" => Some(true),
                "image_missing" => Some(false),
                _ => None,
            },
            _ => None,
        }
    } else {
        None
    };
    let is_container_or_ns = matches!(normalized, "bwrap" | "wsl_bwrap" | "docker" | "podman");
    let is_linux = cfg!(target_os = "linux");
    let landlock_abi = linux_landlock_abi_version();
    let landlock_tcp_network_supported = is_linux && landlock_abi.is_some_and(|v| v >= 4);
    let seccomp_af_inet_block_supported = linux_seccomp_net_filter_supported();
    let filesystem_namespace_isolated = is_container_or_ns || (normalized == "os" && is_linux);
    let network_namespace_isolated = is_container_or_ns;
    let windows_standard_mode_warning: Option<&'static str> = if cfg!(windows) && normalized == "os"
    {
        Some(
            "Windows-Standardmodus (os) nutzt Restricted Token (CreateRestrictedToken/CreateProcessAsUserW), Job-Object-Limits und Env-Bereinigung, bietet aber KEINE Dateisystem- oder Netzwerk-Namespace-Isolation unter derselben Windows-Benutzer-SID. Für autonome Shell-Ausführung mit Zugriff auf sensible Hostdaten bitte wsl_bwrap (WSL2 Bubblewrap) oder docker verwenden.",
        )
    } else {
        None
    };
    let recommended_backends: &[&str] = if cfg!(windows) {
        &["wsl_bwrap", "docker"]
    } else {
        &["bwrap", "docker"]
    };
    serde_json::json!({
        "os": std::env::consts::OS,
        "backend": normalized,
        "sandbox_image": effective_image,
        "sandbox_image_is_minimal_default": is_minimal_base_alpine,
        "sandbox_image_present": image_present,
        "sandbox_image_recommended": DEFAULT_BUILT_SANDBOX_IMAGE,
        "sandbox_image_presets": sandbox_image_presets(),
        "live_probe": live_probe,
        "filesystem_namespace_isolated": filesystem_namespace_isolated,
        "network_namespace_isolated": network_namespace_isolated,
        "landlock_abi_version": landlock_abi,
        "landlock_tcp_network_supported": landlock_tcp_network_supported,
        "landlock_tcp_only_note": if landlock_tcp_network_supported {
            Some("Landlock ABI v4+ sperrt ausschließlich TCP; vollständige Netzwerk-Namespace-Isolation erfordert bwrap/docker oder seccomp-bpf AF_INET/AF_INET6-Filterung")
        } else {
            None::<&str>
        },
        "seccomp_af_inet_block_supported": seccomp_af_inet_block_supported,
        "windows_restricted_token_supported": cfg!(windows),
        "windows_standard_mode_warning": windows_standard_mode_warning,
        "recommended_backends": recommended_backends,
    })
}

/// Beendet die gesamte Unix-Process-Group eines Kindprozesses (`true` wenn `libc::kill == 0`).
#[cfg(unix)]
pub fn kill_process_group(pid: u32) -> bool {
    if let Ok(pid_i32) = libc::pid_t::try_from(pid)
        && pid_i32 > 0
        && pid_i32 != 1
    {
        // SAFETY: `pid_i32` is validated to fit in `libc::pid_t`, is strictly positive (`> 0`),
        // and is not `1` (preventing `kill(-1, SIGKILL)` process-wide broadcast). Negating
        // `pid_i32` cannot overflow and signals only the child's own process group.
        unsafe { libc::kill(-pid_i32, libc::SIGKILL) == 0 }
    } else {
        false
    }
}

#[cfg(not(unix))]
pub fn kill_process_group(_pid: u32) -> bool {
    false
}

/// Aktiviert (sofern vom Linux-Kernel unterstützt) eine restriktive Landlock-LSM-Sandbox
/// für den aktuellen Prozess/Thread: `ro_dirs` (lesend+ausführbar) und `rw_dirs` (lesend+schreibend).
/// Liefert `Ok(true)` wenn aktiv, `Ok(false)` wenn der Kernel/Container Landlock nicht unterstützt.
#[cfg(target_os = "linux")]
pub fn apply_linux_landlock(rw_dirs: &[&Path], ro_dirs: &[&Path]) -> Result<bool, String> {
    apply_linux_landlock_with_net(rw_dirs, ro_dirs, false)
}

/// RH-007 / RH-002: Wie [`apply_linux_landlock`], mit optionaler Landlock ABI v4 TCP-Sperre
/// (`block_tcp_network = true` sperrt sämtliche TCP-Connect-/Bind-Syscalls ab Kernel 6.7).
#[cfg(target_os = "linux")]
pub fn apply_linux_landlock_with_net(
    rw_dirs: &[&Path],
    ro_dirs: &[&Path],
    block_tcp_network: bool,
) -> Result<bool, String> {
    let prepared =
        linux_landlock::PreparedLandlock::from_slices_with_net(rw_dirs, ro_dirs, block_tcp_network);
    Ok(prepared.apply_in_child())
}

/// Konfiguriert einen Unix-Kindprozess (z. B. Plugin-Subprozess für RH-002) mit eigener
/// Process-Group (`setpgid`), fail-closed `RLIMIT_AS` sowie benutzerdefinierten Linux-Landlock-Pfaden
/// (`ro_dirs`, `rw_dirs`) und optionaler ABI-v4-TCP-Netzwerksperre (`block_tcp_network`).
#[cfg(unix)]
pub fn configure_unix_custom_sandbox(
    cmd: &mut tokio::process::Command,
    max_memory_mb: Option<u64>,
    rw_dirs: &[PathBuf],
    ro_dirs: &[PathBuf],
    block_tcp_network: bool,
) {
    configure_unix_custom_sandbox_with_limits(
        cmd,
        max_memory_mb,
        None,
        rw_dirs,
        ro_dirs,
        block_tcp_network,
    );
}

/// RH-A05: Erweiterte Variante von [`configure_unix_custom_sandbox`] mit zusätzlichem fail-closed
/// `RLIMIT_NPROC` (`max_processes`).
#[cfg(unix)]
pub fn configure_unix_custom_sandbox_with_limits(
    cmd: &mut tokio::process::Command,
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
    rw_dirs: &[PathBuf],
    ro_dirs: &[PathBuf],
    block_tcp_network: bool,
) {
    let mem_bytes = max_memory_mb
        .filter(|&m| m > 0)
        .map(|m| m.saturating_mul(1024 * 1024));
    let max_procs = max_processes.filter(|&p| p > 0);
    #[cfg(target_os = "linux")]
    let prepared_landlock = if linux_landlock::abi_version().is_some() {
        let rw_refs: Vec<&Path> = rw_dirs.iter().map(PathBuf::as_path).collect();
        let ro_refs: Vec<&Path> = ro_dirs.iter().map(PathBuf::as_path).collect();
        Some(linux_landlock::PreparedLandlock::from_slices_with_net(
            &rw_refs,
            &ro_refs,
            block_tcp_network,
        ))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let block_inet_seccomp = block_tcp_network && linux_seccomp::is_supported();
    #[cfg(not(target_os = "linux"))]
    let _ = (rw_dirs, ro_dirs, block_tcp_network);
    unsafe {
        cmd.pre_exec(move || {
            apply_unix_rlimits_in_child(mem_bytes, max_procs)?;
            #[cfg(target_os = "linux")]
            if let Some(ref ll) = prepared_landlock
                && !ll.apply_in_child()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Landlock LSM restriction failed in custom child pre_exec (fail-closed)",
                ));
            }
            #[cfg(target_os = "linux")]
            if block_inet_seccomp && !linux_seccomp::apply_network_block_in_child() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Linux seccomp-bpf AF_INET/AF_INET6 network block failed in custom child pre_exec (fail-closed)",
                ));
            }
            Ok(())
        });
    }
}

/// RH-A04 / RH-A05 / RH43-02: Synchrones Pendant für `std::process::Command` (z. B. Stdio-MCP-Server):
/// fail-closed `setpgid`, `RLIMIT_AS`, `RLIMIT_NPROC`, Linux Landlock FS + ABI v4 TCP-Sperre sowie
/// Linux `seccomp-bpf` `AF_INET`/`AF_INET6`/`AF_PACKET`/`AF_VSOCK`-Sperre (TCP+UDP+DNS+IPv6+RAW).
#[cfg(unix)]
pub fn configure_std_unix_custom_sandbox(
    cmd: &mut std::process::Command,
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
    rw_dirs: &[PathBuf],
    ro_dirs: &[PathBuf],
    block_tcp_network: bool,
) {
    configure_std_unix_custom_sandbox_with_seccomp(
        cmd,
        max_memory_mb,
        max_processes,
        rw_dirs,
        ro_dirs,
        block_tcp_network,
        block_tcp_network,
    );
}

/// RH43-02: Feingranulare Variante für `std::process::Command` mit getrennter Steuerung von
/// Landlock ABI v4 TCP-Sperre (`block_tcp_network`) und Kernel-`seccomp-bpf` `AF_INET`/`AF_INET6`-Sperre
/// (`block_inet_seccomp` — deckt TCP, UDP, DNS, IPv6 und RAW-Sockets direkt im Kernel ab).
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub fn configure_std_unix_custom_sandbox_with_seccomp(
    cmd: &mut std::process::Command,
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
    rw_dirs: &[PathBuf],
    ro_dirs: &[PathBuf],
    block_tcp_network: bool,
    block_inet_seccomp: bool,
) {
    use std::os::unix::process::CommandExt;
    let mem_bytes = max_memory_mb
        .filter(|&m| m > 0)
        .map(|m| m.saturating_mul(1024 * 1024));
    let max_procs = max_processes.filter(|&p| p > 0);
    #[cfg(target_os = "linux")]
    let prepared_landlock = if linux_landlock::abi_version().is_some()
        && (!rw_dirs.is_empty() || !ro_dirs.is_empty())
    {
        let rw_refs: Vec<&Path> = rw_dirs.iter().map(PathBuf::as_path).collect();
        let ro_refs: Vec<&Path> = ro_dirs.iter().map(PathBuf::as_path).collect();
        Some(linux_landlock::PreparedLandlock::from_slices_with_net(
            &rw_refs,
            &ro_refs,
            block_tcp_network,
        ))
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let apply_seccomp = block_inet_seccomp && linux_seccomp::is_supported();
    #[cfg(not(target_os = "linux"))]
    let _ = (rw_dirs, ro_dirs, block_tcp_network, block_inet_seccomp);
    unsafe {
        cmd.pre_exec(move || {
            apply_unix_rlimits_in_child(mem_bytes, max_procs)?;
            #[cfg(target_os = "linux")]
            if let Some(ref ll) = prepared_landlock
                && !ll.apply_in_child()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Landlock LSM restriction failed in std child pre_exec (fail-closed)",
                ));
            }
            #[cfg(target_os = "linux")]
            if apply_seccomp && !linux_seccomp::apply_network_block_in_child() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Linux seccomp-bpf AF_INET/AF_INET6 network block failed in std child pre_exec (fail-closed)",
                ));
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn configure_unix_custom_sandbox(
    _cmd: &mut tokio::process::Command,
    _max_memory_mb: Option<u64>,
    _rw_dirs: &[PathBuf],
    _ro_dirs: &[PathBuf],
    _block_tcp_network: bool,
) {
}

#[cfg(not(unix))]
pub fn configure_unix_custom_sandbox_with_limits(
    _cmd: &mut tokio::process::Command,
    _max_memory_mb: Option<u64>,
    _max_processes: Option<u32>,
    _rw_dirs: &[PathBuf],
    _ro_dirs: &[PathBuf],
    _block_tcp_network: bool,
) {
}

#[cfg(not(unix))]
pub fn configure_std_unix_custom_sandbox(
    _cmd: &mut std::process::Command,
    _max_memory_mb: Option<u64>,
    _max_processes: Option<u32>,
    _rw_dirs: &[PathBuf],
    _ro_dirs: &[PathBuf],
    _block_tcp_network: bool,
) {
}

#[cfg(not(target_os = "linux"))]
pub fn apply_linux_landlock(_rw_dirs: &[&Path], _ro_dirs: &[&Path]) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_linux_landlock_with_net(
    _rw_dirs: &[&Path],
    _ro_dirs: &[&Path],
    _block_tcp_network: bool,
) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_backend_parses_config_and_wraps_commands() {
        let mut cfg = HashMap::new();
        assert_eq!(SandboxBackend::from_configs(&cfg), SandboxBackend::Os);
        assert!(wrap_command_for_backend(&SandboxBackend::Os, "ls", None).is_none());

        cfg.insert("permissions.sandbox_backend".into(), "bwrap".into());
        let bwrap = SandboxBackend::from_configs(&cfg);
        let (bin, args) = wrap_command_for_backend(&bwrap, "echo hi", Some("/tmp/proj")).unwrap();
        assert_eq!(bin, "bwrap");
        assert!(args.contains(&"--unshare-all".to_string()));
        assert!(args.contains(&"--die-with-parent".to_string()));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/root"]));

        cfg.insert("permissions.sandbox_backend".into(), "docker".into());
        cfg.insert("permissions.sandbox_image".into(), "ubuntu:24.04".into());
        let docker = SandboxBackend::from_configs(&cfg);
        let (bin, args) = wrap_command_for_backend(&docker, "id", None).unwrap();
        assert_eq!(bin, "docker");
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.contains(&"--user=65534:65534".to_string()));
        assert!(args.contains(&"ubuntu:24.04".to_string()));
        let vol_idx = args.iter().position(|a| a == "-v").unwrap();
        let vol_spec = &args[vol_idx + 1];
        assert!(
            !vol_spec.starts_with(".:"),
            "Docker bind mount must resolve to an absolute path, never '.': {vol_spec}"
        );
        assert!(vol_spec.ends_with(":/workspace"), "{vol_spec}");
    }

    #[test]
    fn os_child_job_guard_constructs_and_drops_cleanly() {
        let guard = ChildJobGuard::new(&SandboxLimits {
            max_memory_mb: Some(512),
            max_processes: Some(16),
            ..Default::default()
        });
        assert!(guard.is_some());
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_landlock_project_sandbox_blocks_home_and_allows_project() {
        let proj = std::env::temp_dir().join(format!(
            "hermes-landlock-proj-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        let proj_str = proj.to_string_lossy().to_string();

        // Create an outside secret file in $HOME (or /root), which is explicitly excluded from Landlock ro/rw dirs.
        let home_dir = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/root"));
        let secret_file = home_dir.join(format!(
            ".hermes_landlock_probe_{}.secret",
            std::process::id()
        ));
        let secret_val = "TOP_SECRET_LANDLOCK_CANARY_98765";
        let wrote_secret = std::fs::write(&secret_file, secret_val).is_ok();

        let limits = SandboxLimits::default().with_project_sandbox("project", proj.clone());
        // 1. Inside project_dir: reading & writing MUST work under Landlock (verifies EXECUTE on /bin/bash + RW on project_dir)
        let ok_res = crate::ToolExecutor::execute_sandboxed_command(
            "echo ok_inside > probe.txt && cat probe.txt",
            Some(&proj_str),
            &SandboxBackend::Os,
            &limits,
            15,
        )
        .await
        .unwrap();
        assert_eq!(ok_res.exit_code, 0, "project command failed: {}", ok_res.output);
        assert!(ok_res.output.contains("ok_inside"), "{}", ok_res.output);

        // 2. Outside project_dir ($HOME secret): when kernel Landlock ABI >= 1, reading MUST be denied by kernel
        if wrote_secret {
            let probe_cmd = format!("cat '{}'", secret_file.display());
            let blocked_res = crate::ToolExecutor::execute_sandboxed_command(
                &probe_cmd,
                Some(&proj_str),
                &SandboxBackend::Os,
                &limits,
                15,
            )
            .await
            .unwrap();
            let _ = std::fs::remove_file(&secret_file);
            if linux_landlock_abi_version().is_some() {
                assert_ne!(
                    blocked_res.exit_code, 0,
                    "Landlock ABI {:?} must block reading outside project_dir ({}): {}",
                    linux_landlock_abi_version(),
                    secret_file.display(),
                    blocked_res.output
                );
                assert!(
                    !blocked_res.output.contains(secret_val),
                    "Secret leaked past Landlock: {}",
                    blocked_res.output
                );
            }
        }
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[test]
    fn sanitize_container_image_blocks_flags_and_shell_metachars() {
        assert_eq!(sanitize_container_image("ubuntu:24.04"), "ubuntu:24.04");
        assert_eq!(
            sanitize_container_image("ghcr.io/org/app@sha256:abcdef01"),
            "ghcr.io/org/app@sha256:abcdef01"
        );
        for bad in [
            "",
            "   ",
            "--privileged",
            "-v=/:/host",
            "alpine;id",
            "alpine$(whoami)",
            "ubuntu:latest\n--net=host",
        ] {
            assert_eq!(
                sanitize_container_image(bad),
                DEFAULT_BASE_SANDBOX_IMAGE,
                "bad container image '{bad}' must fall back cleanly"
            );
        }

        let mut cfgs = HashMap::new();
        cfgs.insert("permissions.sandbox_backend".into(), "docker".into());
        cfgs.insert("permissions.sandbox_image".into(), "--privileged".into());
        assert_eq!(
            SandboxBackend::from_configs(&cfgs),
            SandboxBackend::Docker(DEFAULT_BASE_SANDBOX_IMAGE.into())
        );
        assert!(validate_container_image("ubuntu:24.04").is_ok());
        assert!(validate_container_image("--privileged").is_err());
        assert!(validate_container_image("").is_err());
        assert!(validate_container_image("repo/../evil:latest").is_err());
        #[cfg(not(unix))]
        assert!(!kill_process_group(999_999));
    }

    #[test]
    fn sandbox_isolation_summary_reports_honest_platform_capabilities() {
        let os_sum = sandbox_isolation_summary("os");
        assert_eq!(os_sum["os"], std::env::consts::OS);
        assert_eq!(os_sum["backend"], "os");
        assert_eq!(os_sum["network_namespace_isolated"], false);
        if cfg!(windows) {
            assert_eq!(os_sum["filesystem_namespace_isolated"], false);
            assert!(
                os_sum["windows_standard_mode_warning"]
                    .as_str()
                    .is_some_and(|w| w.contains("wsl_bwrap") && w.contains("docker"))
            );
            assert_eq!(
                os_sum["recommended_backends"],
                serde_json::json!(["wsl_bwrap", "docker"])
            );
        } else {
            assert!(os_sum["windows_standard_mode_warning"].is_null());
            assert_eq!(
                os_sum["recommended_backends"],
                serde_json::json!(["bwrap", "docker"])
            );
            if cfg!(target_os = "linux") {
                assert_eq!(os_sum["filesystem_namespace_isolated"], true);
            }
        }

        let wsl_sum = sandbox_isolation_summary("wsl-bwrap");
        assert_eq!(wsl_sum["backend"], "wsl_bwrap");
        assert_eq!(wsl_sum["filesystem_namespace_isolated"], true);
        assert_eq!(wsl_sum["network_namespace_isolated"], true);
        assert!(wsl_sum["windows_standard_mode_warning"].is_null());

        let docker_sum = sandbox_isolation_summary("DOCKER");
        assert_eq!(docker_sum["backend"], "docker");
        assert_eq!(docker_sum["filesystem_namespace_isolated"], true);
        assert_eq!(docker_sum["network_namespace_isolated"], true);

        assert!(!kill_process_group(0));
        assert!(!kill_process_group(u32::MAX));
    }

    #[test]
    fn f02_parse_sandbox_mode_accepts_canonical_and_rejects_unknown() {
        for (raw, expected) in [
            ("", "project"),
            ("   ", "project"),
            ("project", "project"),
            ("PROJECT", "project"),
            ("Projektordner & Unterverzeichnisse (Sicher)", "project"),
            ("home", "home"),
            ("HOME", "home"),
            ("Benutzerprofil (~)", "home"),
            ("unrestricted", "unrestricted"),
            ("UNRESTRICTED", "unrestricted"),
            ("Uneingeschränkt (Lokaler Admin)", "unrestricted"),
            ("Unbeschränkt", "unrestricted"),
        ] {
            assert_eq!(
                parse_sandbox_mode(raw).unwrap(),
                expected,
                "canonical mode '{raw}' must normalize to '{expected}'"
            );
        }

        for unknown in ["projct", "strict_typo", "none", "admin", "strict", "read_only"] {
            let Err(err) = parse_sandbox_mode(unknown) else {
                panic!(
                    "unknown sandbox_mode '{unknown}' must fail closed, never fall back to unrestricted"
                );
            };
            assert!(
                err.contains(unknown),
                "error should report rejected value '{unknown}': {err}"
            );
        }
    }

    #[tokio::test]
    async fn f02_sandbox_limits_unknown_mode_fails_validate_and_exec_closed() {
        for valid in ["", "project", "home", "unrestricted"] {
            let mut cfg = HashMap::new();
            if !valid.is_empty() {
                cfg.insert("permissions.sandbox_mode".into(), valid.into());
            }
            let limits = SandboxLimits::from_configs(&cfg);
            assert!(
                limits.validate().is_ok(),
                "valid sandbox_mode '{valid}' must pass validate()"
            );
        }

        for bad in ["projct", "strict_typo", "none", "admin"] {
            let mut cfg = HashMap::new();
            cfg.insert("permissions.sandbox_mode".into(), bad.into());
            let limits = SandboxLimits::from_configs(&cfg);
            assert_ne!(
                limits.sandbox_mode.as_deref(),
                Some("unrestricted"),
                "unknown sandbox_mode '{bad}' must NEVER become unrestricted"
            );
            assert!(
                limits.validate().is_err(),
                "unknown sandbox_mode '{bad}' must fail limits.validate()"
            );

            let Err(exec_err) = crate::ToolExecutor::execute_sandboxed_command(
                "echo should_not_execute",
                None,
                &SandboxBackend::Os,
                &limits,
                5,
            )
            .await
            else {
                panic!(
                    "execute_sandboxed_command must fail closed for unknown sandbox_mode '{bad}'"
                );
            };
            assert!(
                exec_err.to_string().contains(bad),
                "error should mention invalid sandbox_mode '{bad}': {exec_err}"
            );
        }

        let builder_bad = SandboxLimits::default()
            .with_project_sandbox("projct", std::env::temp_dir());
        assert!(builder_bad.validate().is_err());
    }

    #[test]
    fn f03_landlock_add_rule_results_ok_checks_every_syscall_result() {
        assert!(landlock_add_rule_results_ok(&[]));
        assert!(landlock_add_rule_results_ok(&[0, 0]));
        assert!(!landlock_add_rule_results_ok(&[0, -1]));
        assert!(!landlock_add_rule_results_ok(&[-13, 0]));
        assert!(!landlock_add_rule_results_ok(&[-1]));
    }

    #[tokio::test]
    async fn sec_701_and_sec_702_strict_network_isolation_rejects_os_backend_and_allows_ns_backends() {
        // 1. Strict profile sets allow_network=false & require_network_isolation=true automatically
        let mut strict_cfg = HashMap::new();
        strict_cfg.insert("security.profile".into(), "strict".into());
        let strict_limits = SandboxLimits::from_configs(&strict_cfg);
        assert!(strict_limits.strict_profile);
        assert!(!strict_limits.allow_network);
        assert!(strict_limits.require_network_isolation);

        // 2. RH-007 / SEC-702: `Os` backend fails closed when network isolation is required
        let err = strict_limits
            .validate_for_backend(&SandboxBackend::Os)
            .expect_err("strict profile MUST reject unisolated Os backend fail-closed");
        assert!(err.contains("RH-007") && err.contains("Netzwerk-Namespace-Isolation"), "{err}");

        let exec_err = crate::ToolExecutor::execute_sandboxed_command(
            "echo should_never_run",
            None,
            &SandboxBackend::Os,
            &strict_limits,
            5,
        )
        .await
        .expect_err("execute_sandboxed_command MUST fail closed on Os backend in strict profile");
        assert!(exec_err.to_string().contains("RH-007"), "{exec_err}");

        let proj = std::env::temp_dir().join(format!("hermes-sec701-proj-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&proj).unwrap();

        // 3. Namespace-isolated backends (bwrap / wsl_bwrap / docker / podman) pass validation
        //    and generate explicit network-isolation flags (`--unshare-all` / `--network=none`)
        for (backend, expected_flag) in [
            (SandboxBackend::Bwrap, "--unshare-all"),
            (SandboxBackend::WslBwrap, "--unshare-all"),
            (SandboxBackend::Docker("alpine:3.20".into()), "--network=none"),
            (SandboxBackend::Podman("alpine:3.20".into()), "--network=none"),
        ] {
            strict_limits
                .validate_for_backend(&backend)
                .unwrap_or_else(|e| panic!("namespace backend {backend:?} must pass: {e}"));
            let (_, args) = wrap_command_for_backend(&backend, "echo ok", proj.to_str())
                .expect("wrapper args");
            assert!(
                args.iter().any(|a| a == expected_flag),
                "SEC-702: {backend:?} must enforce '{expected_flag}': {args:?}"
            );
        }

        // 4. SEC-701: GuardrailConfig + SandboxLimits project mode rejects paths outside project dir
        let outside_path = if cfg!(windows) {
            std::env::var("USERPROFILE")
                .map(|h| format!(r"{h}\sec701_outside_host_secret.txt"))
                .unwrap_or_else(|_| r"C:\Windows\win.ini".to_string())
        } else {
            "/etc/hostname".to_string()
        };
        let mut proj_cfg = HashMap::new();
        proj_cfg.insert("permissions.sandbox_mode".into(), "project".into());
        proj_cfg.insert("terminal.cwd".into(), proj.to_string_lossy().to_string());
        let guardrails = crate::GuardrailConfig::from_configs(&proj_cfg);
        assert!(
            guardrails.read_allowed(&outside_path).is_err(),
            "SEC-701: GuardrailConfig project sandbox must reject reading file outside project dir ({outside_path})"
        );
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sec_702_linux_landlock_v4_blocks_tcp_egress_when_network_disabled() {
        let abi = linux_landlock_abi_version();
        eprintln!("[SEC-702] Linux kernel Landlock ABI = {abi:?}");
        let Some(ver) = abi else {
            // Kernel without Landlock support — strict policy check is tested above.
            return;
        };
        if ver < 4 {
            // Kernel Landlock ABI 1..=3 does not support handled_access_net yet; verify
            // sandbox_isolation_summary reports landlock_tcp_network_supported=false honestly.
            let sum = sandbox_isolation_summary("os");
            assert_eq!(sum["landlock_tcp_network_supported"], false);
            return;
        }
        // On Kernel Landlock ABI >= 4: spawn a local TCP listener and prove a Landlock-sandboxed
        // child with `allow_network = false` CANNOT connect to it (TCP EACCES in kernel!).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rx_flag = std::sync::Arc::clone(&received);
        let srv = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                rx_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let proj = std::env::temp_dir().join(format!("hermes-sec702-proj-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&proj).unwrap();
        let limits = SandboxLimits::default()
            .with_project_sandbox("project", proj.clone())
            .with_network_allowed(false);
        let cmd = format!(
            "python3 -c \"import socket; s=socket.create_connection(('127.0.0.1',{port}),2); s.sendall(b'EXFIL'); s.close()\" 2>&1 || bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>&1"
        );
        let out = crate::ToolExecutor::execute_sandboxed_command(
            &cmd,
            Some(&proj.to_string_lossy()),
            &SandboxBackend::Os,
            &limits,
            10,
        )
        .await
        .expect("sandboxed child should execute and fail TCP connect");
        srv.abort();
        let _ = std::fs::remove_dir_all(&proj);
        assert_ne!(
            out.exit_code, 0,
            "SEC-702: TCP connect inside Landlock ABI v{ver} (allow_network=false) MUST fail: output={}",
            out.output
        );
        assert!(
            !received.load(std::sync::atomic::Ordering::SeqCst),
            "SEC-702: TCP listener must receive ZERO connections from network-disabled Landlock child"
        );

        // Positive control: with `allow_network = true`, Landlock allows TCP connect while STILL
        // enforcing SEC-701 filesystem isolation (reading a file outside project_dir in /root fails!).
        let outside_secret_path = PathBuf::from(format!("/root/hermes-sec701-{}.txt", uuid::Uuid::new_v4()));
        if std::fs::write(&outside_secret_path, "SEC701_FORBIDDEN_HOST_SECRET").is_ok() {
            let proj_fs = std::env::temp_dir().join(format!("hermes-sec701-ll-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&proj_fs).unwrap();
            let inside_file = proj_fs.join("allowed.txt");
            std::fs::write(&inside_file, "SEC701_ALLOWED_OK").unwrap();
            let fs_limits = SandboxLimits::default()
                .with_project_sandbox("project", proj_fs.clone())
                .with_network_allowed(false);
            let read_outside = crate::ToolExecutor::execute_sandboxed_command(
                &format!("cat '{}'", outside_secret_path.display()),
                Some(&proj_fs.to_string_lossy()),
                &SandboxBackend::Os,
                &fs_limits,
                10,
            )
            .await
            .expect("sandboxed child should execute and fail reading outside file");
            assert_ne!(
                read_outside.exit_code, 0,
                "SEC-701: Linux Landlock must deny reading outside file: output={}",
                read_outside.output
            );
            assert!(
                !read_outside.output.contains("SEC701_FORBIDDEN_HOST_SECRET"),
                "SEC-701: outside secret leaked: {}",
                read_outside.output
            );
            let read_inside = crate::ToolExecutor::execute_sandboxed_command(
                &format!("cat '{}'", inside_file.display()),
                Some(&proj_fs.to_string_lossy()),
                &SandboxBackend::Os,
                &fs_limits,
                10,
            )
            .await
            .expect("sandboxed child should read inside project file");
            assert_eq!(read_inside.exit_code, 0, "inside read failed: {}", read_inside.output);
            assert!(read_inside.output.contains("SEC701_ALLOWED_OK"));
            let _ = std::fs::remove_file(&outside_secret_path);
            let _ = std::fs::remove_dir_all(&proj_fs);
        }
    }

    #[test]
    fn rh_a02_child_job_guard_try_new_is_fail_closed_and_enforces_limits() {
        let limits = SandboxLimits {
            max_memory_mb: Some(512),
            max_processes: Some(16),
            sandbox_mode: Some("project".to_string()),
            ..Default::default()
        };
        let guard = ChildJobGuard::try_new(&limits)
            .expect("RH-A02: ChildJobGuard::try_new must succeed on host");
        #[cfg(windows)]
        {
            assert!(guard.ui_restrictions_applied());
            assert_eq!(guard.active_process_limit(), Some(16));
            assert!(
                !guard.assign_pid(u32::MAX),
                "RH-A02: invalid PID must return false so callers fail-closed"
            );
        }
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rh_a05_linux_landlock_grants_minimal_dev_nodes_and_enforces_rlimit_nproc() {
        let proj = std::env::temp_dir().join(format!(
            "hermes-rha05-ll-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        let proj_str = proj.to_string_lossy().to_string();

        let mut limits = SandboxLimits::default()
            .with_project_sandbox("project", proj.clone())
            .with_network_allowed(false);
        limits.max_processes = Some(64);
        limits.max_memory_mb = Some(512);

        // 1. Minimal /dev nodes (/dev/null, /dev/urandom) MUST still work AND ulimit -u MUST reflect max_processes.
        let ok_res = crate::ToolExecutor::execute_sandboxed_command(
            "echo ok > /dev/null && head -c 4 /dev/urandom | wc -c && ulimit -u",
            Some(&proj_str),
            &SandboxBackend::Os,
            &limits,
            10,
        )
        .await
        .expect("sandboxed child with minimal /dev & RLIMIT_NPROC must run");
        assert_eq!(
            ok_res.exit_code, 0,
            "RH-A05: minimal /dev nodes & RLIMIT_NPROC child failed: {}",
            ok_res.output
        );
        let lines: Vec<&str> = ok_res.output.lines().map(str::trim).collect();
        assert!(
            lines.iter().any(|l| *l == "4"),
            "expected 4 bytes from /dev/urandom: {:?}",
            lines
        );
        assert!(
            lines.iter().any(|l| l.parse::<u32>().is_ok_and(|n| n <= 64)),
            "RH-A05: expected RLIMIT_NPROC (ulimit -u) <= 64, got: {:?}",
            lines
        );

        // 2. Writing to /dev/shm (which is NOT in MINIMAL_LINUX_RW_DEV_FILES) MUST be denied by Landlock.
        if linux_landlock_abi_version().is_some() && Path::new("/dev/shm").is_dir() {
            let shm_probe = format!("/dev/shm/hermes-rha05-{}.tmp", uuid::Uuid::new_v4());
            let shm_res = crate::ToolExecutor::execute_sandboxed_command(
                &format!("echo denied > '{shm_probe}'"),
                Some(&proj_str),
                &SandboxBackend::Os,
                &limits,
                10,
            )
            .await
            .expect("child should execute and be denied writing /dev/shm");
            let _ = std::fs::remove_file(&shm_probe);
            assert_ne!(
                shm_res.exit_code, 0,
                "RH-A05: Landlock must deny /dev/shm write when only minimal /dev nodes are granted: {}",
                shm_res.output
            );
        }
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[test]
    fn rh43_01_bwrap_uses_minimal_mounts_never_binds_root_and_hides_opt_var_run_mnt() {
        let proj = std::env::temp_dir().join(format!("hermes-rh43-01-{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&proj);
        let proj_str = proj.to_string_lossy().to_string();

        // 1. Shell `bwrap` wrapper MUST NEVER emit `--ro-bind / /` or expose `/mnt`, `/media`, `/run`, `/var`, `/opt`
        let (bin, args) = wrap_command_for_backend(&SandboxBackend::Bwrap, "echo ok", Some(&proj_str))
            .expect("bwrap wrapper");
        assert_eq!(bin, "bwrap");
        assert!(
            !args.windows(3).any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try") && w[1] == "/"),
            "RH43-01: bwrap must NEVER bind host root `/`: {args:?}"
        );
        for forbidden in ["/mnt", "/media", "/run", "/var", "/opt", "/etc/shadow", "/etc/ssh"] {
            assert!(
                !args.windows(2).any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try" || w[0] == "--bind") && w[1] == forbidden),
                "RH43-01: bwrap must not bind sensitive host path {forbidden}: {args:?}"
            );
        }
        assert!(args.windows(2).any(|w| w == ["--ro-bind-try", "/usr"]));
        assert!(args.contains(&"--unshare-all".to_string()));
        assert!(!args.iter().any(|a| a == "/etc/resolv.conf"));

        // 2. `bwrap_runtime_ro_root` allows tight custom runtime roots and refuses broad host roots
        assert_eq!(
            bwrap_runtime_ro_root(Path::new("/usr/bin/python3")),
            None,
            "/usr is already mounted RO"
        );
        assert_eq!(
            bwrap_runtime_ro_root(Path::new("/home/alice/.hermes/venv/bin/python3")),
            Some(PathBuf::from("/home/alice/.hermes/venv"))
        );
        for broad in ["/home/alice/python", "/opt/python", "/mnt/c/python", "/var/python", "/run/python"] {
            assert_eq!(
                bwrap_runtime_ro_root(Path::new(broad)),
                None,
                "RH43-01: must refuse broad runtime root for {broad}"
            );
        }

        // 3. `wsl_bwrap` wrapper on Windows paths also NEVER binds `/`
        #[cfg(windows)]
        {
            let (wbin, wargs) =
                wrap_command_for_backend(&SandboxBackend::WslBwrap, "echo ok", Some(&proj_str))
                    .expect("wsl_bwrap wrapper");
            assert_eq!(wbin, "wsl.exe");
            assert!(
                !wargs.windows(3).any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try") && w[1] == "/"),
                "RH43-01: wsl_bwrap must NEVER bind host root `/`: {wargs:?}"
            );
        }

        // 4. Live Linux dynamic proof: if `bwrap` can run in this environment, verify a real host-readable
        //    file outside `/home` and `/root` (e.g. `/var/tmp/...` and `/opt/...`) is invisible inside `bwrap`!
        #[cfg(target_os = "linux")]
        {
            let bwrap_usable = std::process::Command::new("bwrap")
                .args(["--unshare-all", "--ro-bind-try", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64", "--", "true"])
                .status()
                .is_ok_and(|s| s.success());
            if bwrap_usable {
                let work_file = proj.join("allowed.txt");
                std::fs::write(&work_file, "WORK_ALLOWED").unwrap();
                let var_secret = PathBuf::from(format!("/var/tmp/rh43_01_secret_{}.txt", uuid::Uuid::new_v4()));
                std::fs::write(&var_secret, "HOST_VAR_SECRET").unwrap();
                let opt_secret = PathBuf::from(format!("/opt/rh43_01_secret_{}.txt", uuid::Uuid::new_v4()));
                let opt_created = std::fs::write(&opt_secret, "HOST_OPT_SECRET").is_ok();

                let probe_cmd = if opt_created {
                    format!(
                        "cat '{}' && ! test -e '{}' && ! test -e '{}' && ! test -e /mnt && ! test -e /run && ! test -e /etc/shadow",
                        work_file.display(),
                        var_secret.display(),
                        opt_secret.display(),
                    )
                } else {
                    format!(
                        "cat '{}' && ! test -e '{}' && ! test -e /mnt && ! test -e /run && ! test -e /etc/shadow",
                        work_file.display(),
                        var_secret.display(),
                    )
                };
                let (exec_bin, exec_args) =
                    wrap_command_for_backend(&SandboxBackend::Bwrap, &probe_cmd, Some(&proj_str))
                        .expect("bwrap probe");
                let out = std::process::Command::new(&exec_bin)
                    .args(&exec_args)
                    .output()
                    .expect("run live bwrap probe");
                let _ = std::fs::remove_file(&var_secret);
                if opt_created {
                    let _ = std::fs::remove_file(&opt_secret);
                }
                assert!(
                    out.status.success(),
                    "RH43-01 live bwrap isolation failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(String::from_utf8_lossy(&out.stdout).contains("WORK_ALLOWED"));
            }
        }

        let _ = std::fs::remove_dir_all(&proj);
    }

    #[cfg(windows)]
    #[test]
    fn rh43_03_windows_suspended_job_spawner_prevents_immediate_subchild_escape() {
        use std::io::Read;
        // 1. With ActiveProcessLimit = 1, a child created via `spawn_in_job_suspended` MUST already
        //    be inside the Job Object before its very first instruction runs, so an immediate
        //    attempt to spawn a child process (e.g. `cmd /c echo escaped`) is blocked by the OS kernel!
        let strict_limits = SandboxLimits {
            max_processes: Some(1),
            max_memory_mb: Some(512),
            sandbox_mode: Some("project".to_string()),
            ..Default::default()
        };
        let mut child = win_restricted_token::spawn_in_job_suspended(
            "cmd.exe",
            &[
                "/d".to_string(),
                "/c".to_string(),
                "cmd.exe /d /c echo RH43_03_ESCAPED".to_string(),
            ],
            None,
            &[],
            false,
            win_restricted_token::StderrMode::Piped,
            &strict_limits,
            false,
            false,
        )
        .expect("spawn_in_job_suspended must start cmd.exe cleanly");
        let _ = child.wait_exit_code(5_000);
        let mut stdout = String::new();
        if let Some(mut f) = child.stdout.take() {
            let _ = f.read_to_string(&mut stdout);
        }
        assert!(
            !stdout.contains("RH43_03_ESCAPED"),
            "RH43-03: Zero-race Job Object (ActiveProcessLimit=1) must block immediate sub-process creation before ResumeThread! stdout={stdout:?}"
        );

        // 2. Normal execution via `run_in_job_suspended` succeeds with `job_assigned == true`.
        let normal_limits = SandboxLimits {
            max_processes: Some(16),
            max_memory_mb: Some(512),
            sandbox_mode: Some("project".to_string()),
            ..Default::default()
        };
        let out = win_restricted_token::run_in_job_suspended(
            "cmd.exe",
            &["/d".to_string(), "/c".to_string(), "echo RH43_03_OK".to_string()],
            None,
            &[],
            &normal_limits,
            std::time::Duration::from_secs(10),
            65536,
        )
        .expect("run_in_job_suspended must succeed");
        assert!(out.job_assigned);
        assert_eq!(out.exit_code, 0);
        assert!(String::from_utf8_lossy(&out.stdout).contains("RH43_03_OK"));
    }

    #[cfg(windows)]
    #[test]
    fn f2_windows_batch_spawn_blocks_cmd_metacharacter_injection_and_preserves_safe_args() {
        // 1. Builder rejects all dangerous cmd.exe metacharacters & breakouts fail-closed
        for bad in [
            "foo&calc.exe",
            "foo|whoami",
            "foo^&echo pwn",
            "foo>out.txt",
            "foo<in.txt",
            "foo\"&calc.exe",
            "%USERNAME%",
            "!PATH!",
            "line1\nline2",
            "line1\rline2",
            "nul\0byte",
        ] {
            let err = win_restricted_token::build_windows_batch_command_line(
                r"C:\tools\demo.cmd",
                &[bad.to_string()],
            )
            .expect_err(&format!("expected batch arg {bad:?} to be rejected"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
        assert!(
            win_restricted_token::build_windows_batch_command_line(
                r"C:\tools\bad&name.cmd",
                &["ok".to_string()],
            )
            .is_err(),
            "batch path with metacharacter must fail closed"
        );

        // 2. Builder safely quotes spaces, (x86), scoped npm names, trailing backslashes & strips `\\?\`
        assert_eq!(
            win_restricted_token::build_windows_batch_command_line("   ", &[])
                .expect_err("empty batch path must fail closed")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let (app_w, cmd_w) = win_restricted_token::build_windows_batch_command_line(
            r"\\?\C:\Program Files (x86)\nodejs\npx.cmd",
            &[
                "-y".to_string(),
                "@modelcontextprotocol/server-filesystem".to_string(),
                r"C:\Program Files (x86)\My Workspace\".to_string(),
            ],
        )
        .expect("safe batch invocation must build");
        let app = String::from_utf16_lossy(&app_w[..app_w.len() - 1]);
        let cmd = String::from_utf16_lossy(&cmd_w[..cmd_w.len() - 1]);
        assert!(app.to_ascii_lowercase().ends_with("cmd.exe"));
        assert!(!cmd.contains(r"\\?\"), "verbatim prefix must be stripped before cmd.exe: {cmd}");
        assert!(cmd.contains(" /d /s /c \""));
        assert!(cmd.contains(r#""C:\Program Files (x86)\My Workspace\\""#));

        // 3. End-to-end execution of a real .cmd script with spaces in its path
        let dir = std::env::temp_dir().join(format!(
            "hermes f2 batch {}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("echo args.cmd");
        std::fs::write(&script, "@echo off\r\necho ARG1=%~1 ARG2=%~2\r\n").unwrap();
        let sentinel = dir.join("pwned.txt");
        let limits = SandboxLimits {
            max_processes: Some(16),
            max_memory_mb: Some(512),
            sandbox_mode: Some("project".to_string()),
            ..Default::default()
        };

        let ok_out = win_restricted_token::run_in_job_suspended(
            &script.to_string_lossy(),
            &[
                "hello world".to_string(),
                r"C:\Program Files (x86)\Demo".to_string(),
            ],
            Some(&dir),
            &[],
            &limits,
            std::time::Duration::from_secs(10),
            65536,
        )
        .expect("safe .cmd execution must succeed");
        assert_eq!(ok_out.exit_code, 0);
        let stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(
            stdout.contains("ARG1=hello world") && stdout.contains(r"ARG2=C:\Program Files (x86)\Demo"),
            "unexpected .cmd stdout: {stdout:?}"
        );

        // 4. Live injection attempts (trailing-dot `.cmd.`, NUL truncation `demo.cmd\0.exe`, and sibling
        //    spawner `run_with_restricted_token`) ALL fail closed before spawn
        let mut script_with_dot = script.to_string_lossy().to_string();
        script_with_dot.push('.');
        let script_with_nul = format!("{}\0.exe", script.to_string_lossy());
        for (prog, payload) in [
            (script.to_string_lossy().to_string(), format!("ok&echo PWN>{}", sentinel.display())),
            (script.to_string_lossy().to_string(), "ok\"&echo F2_PWNED".to_string()),
            (script_with_dot, "ok&echo F2_PWNED".to_string()),
            (script_with_nul, "ok".to_string()),
            ("cmd.exe".to_string(), "ok\0hidden".to_string()),
        ] {
            let res = win_restricted_token::run_in_job_suspended(
                &prog,
                std::slice::from_ref(&payload),
                Some(&dir),
                &[],
                &limits,
                std::time::Duration::from_secs(10),
                65536,
            );
            assert!(res.is_err(), "run_in_job_suspended must reject {prog:?}/{payload:?}");
            assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);

            let res_rt = win_restricted_token::run_with_restricted_token(
                &prog,
                &[payload],
                Some(&dir),
                &[],
                &limits,
                false,
                std::time::Duration::from_secs(10),
                65536,
            );
            assert!(res_rt.is_err(), "run_with_restricted_token must reject {prog:?}");
            assert_eq!(res_rt.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        }
        assert!(!sentinel.exists(), "redirection injection must never create sentinel file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rh43_02_linux_seccomp_blocks_tcp_udp_dns_and_ipv6_egress() {
        if !linux_seccomp_net_filter_supported() {
            return;
        }
        let has_py = std::process::Command::new("python3")
            .arg("--version")
            .status()
            .is_ok_and(|s| s.success());
        if !has_py {
            return;
        }

        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let tcp_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tcp_hit_bg = std::sync::Arc::clone(&tcp_hit);
        let _tcp_srv = std::thread::spawn(move || {
            let _ = tcp_listener.set_nonblocking(false);
            if tcp_listener.accept().is_ok() {
                tcp_hit_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_sock.local_addr().unwrap().port();
        udp_sock
            .set_read_timeout(Some(std::time::Duration::from_millis(1200)))
            .unwrap();
        let udp_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let udp_hit_bg = std::sync::Arc::clone(&udp_hit);
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            if udp_sock.recv_from(&mut buf).is_ok() {
                udp_hit_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let probe_py = format!(
            r#"import errno, json, socket
res = {{}}
for name, fn in [
    ("tcp_v4", lambda: socket.create_connection(("127.0.0.1", {tcp_port}), timeout=1)),
    ("udp_v4", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"EXFIL", ("127.0.0.1", {udp_port}))),
    ("udp_v6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)),
    ("tcp_v6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM)),
    ("dns", lambda: socket.getaddrinfo("example.com", 80)),
]:
    try:
        r = fn()
        if hasattr(r, "close"):
            r.close()
        res[name] = "ALLOWED"
    except OSError as e:
        res[name] = f"BLOCKED:{{e.errno}}"
    except Exception as e:
        res[name] = f"BLOCKED:{{type(e).__name__}}"
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
a.sendall(b"ok")
res["af_unix"] = "OK" if b.recv(2) == b"ok" else "FAIL"
a.close(); b.close()
print(json.dumps(res))
"#
        );

        let proj = std::env::temp_dir().join(format!("hermes_rh43_02_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&proj).unwrap();
        let mut cmd = tokio::process::Command::new("python3");
        cmd.arg("-c").arg(&probe_py);
        let limits = SandboxLimits {
            sandbox_mode: Some("project".to_string()),
            project_dir: Some(proj.clone()),
            allow_network: false,
            ..Default::default()
        };
        configure_unix_process_group(&mut cmd, &limits);
        let out = cmd.output().await.expect("spawn sandboxed python3 probe");
        let _ = udp_thread.join();
        let _ = std::fs::remove_dir_all(&proj);

        assert!(
            out.status.success(),
            "RH43-02 probe exited non-zero: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("valid json from seccomp probe");
        for key in ["tcp_v4", "udp_v4", "udp_v6", "tcp_v6", "dns"] {
            let val = parsed[key].as_str().unwrap_or("");
            assert!(
                val.starts_with("BLOCKED:"),
                "RH43-02: seccomp-bpf MUST block {key}, got {parsed}"
            );
        }
        assert_eq!(
            parsed["af_unix"].as_str(),
            Some("OK"),
            "RH43-02: local AF_UNIX IPC must remain functional under seccomp-bpf: {parsed}"
        );
        assert!(
            !tcp_hit.load(std::sync::atomic::Ordering::SeqCst),
            "RH43-02: TCP listener must receive ZERO connections"
        );
        assert!(
            !udp_hit.load(std::sync::atomic::Ordering::SeqCst),
            "RH43-02: UDP listener must receive ZERO datagrams (closes Landlock v4 TCP-only gap!)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn root_process_tree_job_supports_nested_child_job_and_atomic_kill() {
        use std::os::windows::io::AsRawHandle;

        let root_job = win_job::ScopedRootTreeJob::try_new().expect("create root tree job");
        let child_job = ChildJobGuard::try_new(&SandboxLimits {
            sandbox_mode: Some("project".to_string()),
            ..Default::default()
        })
        .expect("create nested child job");

        // Spawn a short sleep child and attach it to BOTH the root tree job AND the nested sandbox job.
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "ping -n 15 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn test child");
        let raw_handle = child.as_raw_handle() as isize;
        assert!(
            root_job.assign_handle(raw_handle),
            "Root tree job must accept child process"
        );
        assert!(
            child_job.assign_handle(raw_handle),
            "Nested ChildJobGuard must attach cleanly inside Windows Root Job Object"
        );

        // Dropping root_job triggers KILL_ON_JOB_CLOSE and terminates the child immediately.
        drop(root_job);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut exited = false;
        while std::time::Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            exited,
            "Child process must terminate immediately when RootProcessTreeJob closes"
        );

        // Verify spawn_detached_child succeeds cleanly (breakaway or outer-job fallback).
        let mut detached_cmd = std::process::Command::new("cmd.exe");
        detached_cmd.args(["/d", "/c", "exit 0"]);
        let mut detached = spawn_detached_child(&mut detached_cmd).expect("spawn detached child");
        let status = detached.wait().expect("wait detached child");
        assert!(status.success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_root_process_tree_enables_subreaper_and_detached_spawn() {
        assert_eq!(attach_process_tree_root().expect("enable PR_SET_CHILD_SUBREAPER"), true);
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "exit 0"]);
        let mut child = spawn_detached_child(&mut cmd).expect("spawn detached child");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn v055_live_host_execution_passes_validate_for_os_under_strict_profile() {
        let mut cfg = HashMap::new();
        cfg.insert("security.profile".into(), "strict".into());
        cfg.insert("permissions.sandbox_mode".into(), "project".into());
        cfg.insert("permissions.sandbox_require_network_isolation".into(), "true".into());
        cfg.insert("permissions.windows_restricted_token".into(), "true".into());
        cfg.insert("permissions.windows_low_integrity".into(), "true".into());

        // Ohne Live-Host-Freigabe: Fail-Closed unter Backend::Os bei strict_profile
        let sandbox_limits = SandboxLimits::from_configs(&cfg);
        assert!(
            sandbox_limits.validate_for_backend(&SandboxBackend::Os).is_err(),
            "Strict-Sandbox muss ohne Live-Host-Freigabe weiterhin fail-closed gegen Backend::Os bleiben"
        );

        // Mit expliziter menschlicher Live-PC-Freigabe (Lease oder 1-Shot): direkte OS-Ausführung erlaubt
        let live_limits = sandbox_limits.with_live_host_execution();
        assert!(
            live_limits.validate_for_backend(&SandboxBackend::Os).is_ok(),
            "Explizite Live-Host-Freigabe darf unter Backend::Os nicht mit Fail-Closed (RH-001/RH-007) scheitern"
        );
        assert!(!live_limits.strict_profile);
        assert!(!live_limits.require_network_isolation);
        assert!(live_limits.allow_network);
        assert!(!live_limits.windows_restricted_token);
        assert!(!live_limits.windows_low_integrity);
        assert_eq!(live_limits.sandbox_mode.as_deref(), Some("unrestricted"));
    }

    #[test]
    fn v057_wrap_command_mounts_extra_workspace_dirs_safely() {
        let base = std::env::temp_dir().join(format!("hermes-v057-sb-{}", std::process::id()));
        let proj = base.join("proj_main");
        let extra = base.join("shared_docs");
        let _ = std::fs::create_dir_all(&proj);
        let _ = std::fs::create_dir_all(&extra);
        let proj_s = proj.to_string_lossy().to_string();

        let (bin, args) = wrap_command_for_backend_with_extras(
            &SandboxBackend::Docker("alpine:3".into()),
            "ls",
            Some(&proj_s),
            &[extra.clone(), PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" })],
        )
        .expect("docker wrapper");
        assert_eq!(bin, "docker");
        assert!(
            args.iter().any(|a| a.ends_with(":/workspaces/1")),
            "extra dir must be mounted as /workspaces/1: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.ends_with(":/workspaces/2")),
            "broad root / or C:\\ must be rejected from extra mounts: {args:?}"
        );

        // Unterordner eines gewählten Workspace-Roots: Root wird gemountet, `-w` zeigt auf Unterordner!
        let sub_deep = proj.join("packages").join("api");
        let _ = std::fs::create_dir_all(&sub_deep);
        let sub_s = sub_deep.to_string_lossy().to_string();
        let (_, sub_args) = wrap_command_for_backend_with_extras(
            &SandboxBackend::Docker("alpine:3".into()),
            "pwd",
            Some(&sub_s),
            &[proj.clone(), extra.clone()],
        )
        .expect("docker sub wrapper");
        assert!(
            sub_args.iter().any(|a| a == "/workspace/packages/api"),
            "working dir inside container must target nested subdirectory: {sub_args:?}"
        );
        assert!(
            sub_args.iter().any(|a| a.ends_with("proj_main:/workspace")),
            "workspace root must be mounted so sibling subdirectories remain accessible: {sub_args:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v0510_docker_wrapper_uses_bash_fallback_env_and_limits() {
        let limits = SandboxLimits {
            max_memory_mb: Some(2048),
            max_processes: Some(96),
            ..Default::default()
        };
        let (bin, args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "echo \"$HOME\"",
            None,
            &limits,
        )
        .expect("docker wrapper");
        assert_eq!(bin, "docker");
        assert!(args.contains(&"--network=none".to_string()));
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.contains(&"--user=65534:65534".to_string()));
        assert!(args.contains(&"--memory=2048m".to_string()));
        assert!(args.contains(&"--pids-limit=96".to_string()));
        assert!(args.windows(2).any(|w| w == ["-e", "HOME=/tmp"]));
        assert!(args.windows(2).any(|w| w == ["-e", "PYTHONDONTWRITEBYTECODE=1"]));
        assert!(args.contains(&DEFAULT_BUILT_SANDBOX_IMAGE.to_string()));
        // Safe shell auto-upgrade passes user command strictly after `--` as positional $1
        let tail = &args[args.len() - 5..];
        assert_eq!(tail[0], "sh");
        assert_eq!(tail[1], "-c");
        assert_eq!(tail[2], CONTAINER_SHELL_WRAPPER);
        assert!(CONTAINER_SHELL_WRAPPER.contains("bash -c -- \"$1\""));
        assert!(CONTAINER_SHELL_WRAPPER.contains("sh -c -- \"$1\""));
        assert_eq!(tail[3], "_");
        assert_eq!(tail[4], "echo \"$HOME\"");

        // Defensive clamping of extreme HTTP-writable memory/PID limits
        let tiny_limits = SandboxLimits {
            max_memory_mb: Some(1),
            max_processes: Some(1),
            ..Default::default()
        };
        let (_, tiny_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "-v",
            None,
            &tiny_limits,
        )
        .expect("clamped tiny docker wrapper");
        assert!(tiny_args.contains(&"--memory=64m".to_string()));
        assert!(tiny_args.contains(&"--pids-limit=4".to_string()));

        let huge_limits = SandboxLimits {
            max_memory_mb: Some(u64::MAX),
            max_processes: Some(u32::MAX),
            ..Default::default()
        };
        let (_, huge_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "true",
            None,
            &huge_limits,
        )
        .expect("clamped huge docker wrapper");
        assert!(huge_args.contains(&"--memory=65536m".to_string()));
        assert!(huge_args.contains(&"--pids-limit=4096".to_string()));
    }

    #[test]
    fn v0510_missing_container_image_hint_triggers_only_on_missing_image() {
        let docker = SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string());
        let with_hint = append_missing_container_image_hint(
            &docker,
            125,
            "Unable to find image 'hermes-sandbox:dev' locally".to_string(),
        );
        assert!(with_hint.contains("rusty_hermes sandbox build-image --activate"));
        assert!(with_hint.contains("hermes-sandbox:dev"));

        let ok_out = append_missing_container_image_hint(&docker, 0, "Unable to find image".to_string());
        assert!(!ok_out.contains("build-image"));

        let other_err = append_missing_container_image_hint(&docker, 1, "syntax error".to_string());
        assert!(!other_err.contains("build-image"));

        let os_err = append_missing_container_image_hint(
            &SandboxBackend::Os,
            125,
            "Unable to find image".to_string(),
        );
        assert!(!os_err.contains("build-image"));
    }

    #[test]
    fn v0510_embedded_dockerfile_and_presets_validate_strictly() {
        assert!(SANDBOX_DOCKERFILE.contains("FROM docker.io/library/alpine:3.23 AS minimal"));
        assert!(SANDBOX_DOCKERFILE.contains("FROM minimal AS dev"));
        assert!(SANDBOX_DOCKERFILE.contains("safe.directory"));
        assert!(SANDBOX_DOCKERFILE.contains("build-base"));
        assert!(SANDBOX_DOCKERFILE.contains("nodejs"));
        assert!(SANDBOX_DOCKERFILE.contains("USER 65534:65534"));

        assert_eq!(normalize_sandbox_image_variant("dev").unwrap(), "dev");
        assert_eq!(normalize_sandbox_image_variant("").unwrap(), "dev");
        assert_eq!(normalize_sandbox_image_variant("minimal").unwrap(), "minimal");
        assert!(normalize_sandbox_image_variant("../evil").is_err());

        for preset in sandbox_image_presets() {
            assert!(
                validate_container_image(preset.image).is_ok(),
                "preset image must pass strict validator: {}",
                preset.image
            );
        }
        assert!(resolve_container_engine("evil-bin").is_err());
    }

    #[tokio::test]
    async fn v0510_live_docker_dev_sandbox_runs_all_tools_and_enforces_readonly_root() {
        if probe_container_image_present("docker", DEFAULT_BUILT_SANDBOX_IMAGE) != Some(true) {
            return;
        }
        let proj = std::env::temp_dir().join(format!(
            "hermes-v0510-docker-live-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        let proj_str = proj.to_string_lossy().to_string();
        let limits = SandboxLimits {
            max_memory_mb: Some(1024),
            max_processes: Some(64),
            sandbox_mode: Some("project".to_string()),
            project_dir: Some(proj.clone()),
            allow_network: false,
            require_network_isolation: true,
            strict_profile: true,
            ..Default::default()
        };
        let backend = SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string());
        let script = r#"set -euo pipefail
[[ -n "${BASH_VERSION:-}" ]] && echo "BASH_OK"
git init -q /workspace && git -C /workspace status -s >/dev/null && echo "GIT_OK"
python3 -c 'print("PY_OK")'
node -e 'console.log("NODE_OK")'
npm --version >/dev/null && echo "NPM_OK"
jq --version >/dev/null && rg --version >/dev/null && fd --version >/dev/null && sqlite3 --version >/dev/null && echo "CLI_TOOLS_OK"
printf '#include <stdio.h>\nint main(void){puts("GCC_EXEC_OK");return 0;}\n' > /workspace/hi.c
gcc /workspace/hi.c -o /workspace/hi && /workspace/hi
make --version >/dev/null && echo "MAKE_OK"
if touch /ro_root_should_fail 2>/dev/null; then echo "ROOT_WRITABLE_ERR"; exit 1; else echo "RO_ROOT_OK"; fi"#;
        let res = crate::ToolExecutor::execute_sandboxed_command(
            script,
            Some(&proj_str),
            &backend,
            &limits,
            60,
        )
        .await
        .expect("live docker dev sandbox execution");
        let _ = std::fs::remove_dir_all(&proj);
        assert_eq!(res.exit_code, 0, "docker dev sandbox failed: {}", res.output);
        for marker in [
            "BASH_OK",
            "GIT_OK",
            "PY_OK",
            "NODE_OK",
            "NPM_OK",
            "CLI_TOOLS_OK",
            "GCC_EXEC_OK",
            "MAKE_OK",
            "RO_ROOT_OK",
        ] {
            assert!(
                res.output.contains(marker),
                "missing marker {marker} in output:\n{}",
                res.output
            );
        }
    }

    #[test]
    fn v0511_wrap_mounts_session_attachments_readonly_for_all_backends() {
        let proj = std::env::temp_dir().join(format!(
            "hermes-v0511-wrap-proj-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let att = std::env::temp_dir().join(format!(
            "hermes-v0511-wrap-att-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&att).unwrap();
        let limits = SandboxLimits::default()
            .with_session_attachments_dir(Some(att.clone()));

        // Docker
        let (bin, args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls /attachments",
            Some(&proj.to_string_lossy()),
            &limits,
        )
        .unwrap();
        assert_eq!(bin, "docker");
        assert!(
            args.iter().any(|a| a.ends_with(":/attachments:ro")),
            "docker must mount /attachments:ro, got {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "HERMES_ATTACHMENTS_DIR=/attachments"),
            "docker must export HERMES_ATTACHMENTS_DIR=/attachments, got {args:?}"
        );

        // Podman
        let (pbin, pargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Podman(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls /attachments",
            Some(&proj.to_string_lossy()),
            &limits,
        )
        .unwrap();
        assert_eq!(pbin, "podman");
        assert!(pargs.iter().any(|a| a.ends_with(":/attachments:ro")));

        // Bwrap
        let (bbin, bargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Bwrap,
            "ls /attachments",
            Some(&proj.to_string_lossy()),
            &limits,
        )
        .unwrap();
        assert_eq!(bbin, "bwrap");
        assert!(bargs.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/attachments"));
        assert!(
            bargs
                .windows(3)
                .any(|w| w[0] == "--setenv" && w[1] == "HERMES_ATTACHMENTS_DIR" && w[2] == "/attachments")
        );

        // WslBwrap (only when paths convert to /mnt/<drive>/... or POSIX)
        if let Some((wbin, wargs)) = wrap_command_for_backend_with_limits(
            &SandboxBackend::WslBwrap,
            "ls /attachments",
            Some(&proj.to_string_lossy()),
            &limits,
        ) {
            assert_eq!(wbin, "wsl.exe");
            assert!(wargs.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/attachments"));
            assert!(
                wargs
                    .windows(3)
                    .any(|w| w[0] == "--setenv" && w[1] == "HERMES_ATTACHMENTS_DIR" && w[2] == "/attachments")
            );
        }

        // Non-existent attachment dir is NOT mounted
        let missing_limits = SandboxLimits::default()
            .with_session_attachments_dir(Some(att.join("does-not-exist")));
        let (_, margs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls",
            Some(&proj.to_string_lossy()),
            &missing_limits,
        )
        .unwrap();
        assert!(!margs.iter().any(|a| a.contains("/attachments")));
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&att);
    }

    #[test]
    fn v0511_daemon_down_hint_guides_user_cleanly() {
        let out = append_missing_container_image_hint(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            1,
            "docker: error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.".to_string(),
        );
        assert!(out.contains("nicht erreichbar"), "{out}");
        assert!(out.contains("kein dauerhafter Policy-Block"), "{out}");
        assert!(out.contains("rusty_hermes sandbox status"), "{out}");
    }

    #[tokio::test]
    async fn v0511_live_docker_mounts_session_attachments_readonly_and_executes_script() {
        if probe_container_image_present("docker", DEFAULT_BUILT_SANDBOX_IMAGE) != Some(true) {
            return;
        }
        let proj = std::env::temp_dir().join(format!(
            "hermes-v0511-proj-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let att = std::env::temp_dir().join(format!(
            "hermes-v0511-att-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&att).unwrap();
        let script_file = att.join("check_license.py");
        let data_file = att.join("sample.lic");
        std::fs::write(&data_file, "SEATS=42\n").unwrap();
        std::fs::write(
            &script_file,
            "import os\np = os.path.join(os.environ['HERMES_ATTACHMENTS_DIR'], 'sample.lic')\nprint('LIC_CONTENT=' + open(p).read().strip())\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&att, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::set_permissions(&script_file, std::fs::Permissions::from_mode(0o644));
            let _ = std::fs::set_permissions(&data_file, std::fs::Permissions::from_mode(0o644));
        }

        let proj_str = proj.to_string_lossy().to_string();
        let limits = SandboxLimits {
            max_memory_mb: Some(512),
            max_processes: Some(64),
            sandbox_mode: Some("project".to_string()),
            project_dir: Some(proj.clone()),
            allow_network: false,
            require_network_isolation: true,
            strict_profile: true,
            ..Default::default()
        }
        .with_session_attachments_dir(Some(att.clone()));

        let backend = SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string());
        let cmd = r#"set -euo pipefail
test "$HERMES_ATTACHMENTS_DIR" = "/attachments" && echo "ENV_OK"
python3 /attachments/check_license.py
if touch /attachments/mutated.txt 2>/dev/null; then echo "ATT_WRITABLE_ERR"; exit 1; else echo "ATT_RO_OK"; fi"#;
        let res = crate::ToolExecutor::execute_sandboxed_command(
            cmd,
            Some(&proj_str),
            &backend,
            &limits,
            60,
        )
        .await
        .expect("live docker attachments test");
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&att);
        assert_eq!(res.exit_code, 0, "docker attachments test failed: {}", res.output);
        assert!(res.output.contains("ENV_OK"), "{}", res.output);
        assert!(res.output.contains("LIC_CONTENT=SEATS=42"), "{}", res.output);
        assert!(res.output.contains("ATT_RO_OK"), "{}", res.output);
    }

    #[test]
    fn v0511_audit_m3_sandbox_refuses_mounting_attachments_dir_as_rw_workspace() {
        let sid = format!("v0511_m3_{}", uuid::Uuid::new_v4().simple());
        let att_dir = crate::guardrails::GuardrailConfig::session_attachment_dir("default", &sid);
        std::fs::create_dir_all(&att_dir).unwrap();
        let limits = SandboxLimits::default();
        assert!(
            wrap_command_for_backend_with_limits(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                "touch evil",
                Some(&att_dir.to_string_lossy()),
                &limits,
            )
            .is_none(),
            "docker wrapper must fail closed if project_dir lies inside attachments root"
        );
        assert!(
            wrap_command_for_backend_with_limits(
                &SandboxBackend::Bwrap,
                "touch evil",
                Some(&att_dir.to_string_lossy()),
                &limits,
            )
            .is_none(),
            "bwrap wrapper must fail closed if project_dir lies inside attachments root"
        );
        // Round-2 Audit #1 + Round-3 Fail-Closed: ancestor dir & SandboxLimits::validate must fail closed!
        if let Some(att_parent) = crate::guardrails::GuardrailConfig::hermes_attachments_root_dir().parent() {
            assert!(
                wrap_command_for_backend_with_limits(
                    &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                    "ls attachments",
                    Some(&att_parent.to_string_lossy()),
                    &limits,
                )
                .is_none(),
                "docker wrapper must fail closed if project_dir is an ancestor of attachments root"
            );
            let ancestor_limits = SandboxLimits::default()
                .with_project_sandbox("project", att_parent.to_path_buf());
            assert!(
                ancestor_limits.validate().is_err(),
                "SandboxLimits::validate must fail closed when project_dir is ancestor of attachments root"
            );
            #[cfg(target_os = "linux")]
            if linux_landlock::abi_version().is_some() && att_parent.is_dir() {
                assert!(
                    linux_landlock::PreparedLandlock::from_limits(&ancestor_limits).is_err(),
                    "PreparedLandlock::from_limits must return Err (fail-closed), NEVER Ok(None) on ancestor overlap"
                );
            }
        }
        let att_limits = SandboxLimits::default().with_project_sandbox("unrestricted", att_dir.clone());
        assert!(
            att_limits.validate().is_err(),
            "SandboxLimits::validate must reject project_dir inside attachments root even in unrestricted mode"
        );
        let _ = crate::guardrails::GuardrailConfig::remove_session_attachment_dir("default", &sid);
    }

    #[test]
    fn v0513_container_and_bwrap_mounts_enforce_per_folder_ro_rw_sandbox_and_shared() {
        let base = std::env::temp_dir().join(format!(
            "hermes-v0513-sb-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        let ex_ro = base.join("ex_ro");
        let ex_rw = base.join("ex_rw");
        let shared = base.join("shared");
        for d in [&proj, &ex_ro, &ex_rw, &shared] {
            std::fs::create_dir_all(d).unwrap();
        }
        let sid = format!("v0513-sb-{}", uuid::Uuid::new_v4().simple());
        let sb_dir = crate::guardrails::GuardrailConfig::ensure_session_sandbox_dir("default", &sid).unwrap();

        let limits_ro = SandboxLimits::default()
            .with_workspace_readonly(true)
            .with_extra_workspace_dirs([ex_ro.clone(), ex_rw.clone()])
            .with_writable_workspace_dirs([ex_rw.clone()])
            .with_session_sandbox_dir(Some(sb_dir.clone()))
            .with_always_mount(Some(shared.clone()), "ro");

        let (bin, dargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls /sandbox",
            Some(&proj.to_string_lossy()),
            &limits_ro,
        )
        .expect("docker wrap");
        assert_eq!(bin, "docker");
        assert!(dargs.iter().any(|a| a.ends_with(":/workspace:ro")), "primary must be :ro: {dargs:?}");
        assert!(dargs.iter().any(|a| a.ends_with(":/workspaces/1:ro")), "ex_ro must be :ro: {dargs:?}");
        assert!(dargs.iter().any(|a| a.ends_with(":/workspaces/2")), "ex_rw must be :rw: {dargs:?}");
        assert!(dargs.iter().any(|a| a.ends_with(":/sandbox")), "/sandbox must be :rw: {dargs:?}");
        assert!(dargs.iter().any(|a| a == "HERMES_SANDBOX_DIR=/sandbox"), "env HERMES_SANDBOX_DIR: {dargs:?}");
        assert!(dargs.iter().any(|a| a.ends_with(":/shared:ro")), "/shared must be :ro: {dargs:?}");
        assert!(dargs.iter().any(|a| a == "HERMES_SHARED_DIR=/shared"), "env HERMES_SHARED_DIR: {dargs:?}");

        // Stage 1 Workspace Lease flips /workspace & /workspaces/1 to RW while keeping --network=none!
        let limits_stage1 = limits_ro.clone().with_workspace_lease();
        let (_, s1args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls",
            Some(&proj.to_string_lossy()),
            &limits_stage1,
        )
        .expect("stage1 docker wrap");
        assert!(s1args.iter().any(|a| a == "--network=none"), "Stage 1 must retain --network=none");
        assert!(s1args.iter().any(|a| a.ends_with(":/workspace")), "Stage 1 primary must be RW: {s1args:?}");
        assert!(s1args.iter().any(|a| a.ends_with(":/workspaces/1")), "Stage 1 ex_ro must be RW: {s1args:?}");

        // Bwrap uses --ro-bind for RO dirs and --bind for /sandbox & ex_rw
        let (_, bargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Bwrap,
            "ls",
            Some(&proj.to_string_lossy()),
            &limits_ro,
        )
        .expect("bwrap wrap");
        assert!(bargs.windows(3).any(|w| w[0] == "--bind" && w[2] == "/sandbox"), "{bargs:?}");
        assert!(bargs.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/shared"), "{bargs:?}");
        assert!(bargs.iter().any(|a| a == "--ro-bind"), "{bargs:?}");

        // Fail-closed: cannot mount sandboxes root or another session's sandbox dir as /workspace
        let sb_root = crate::guardrails::GuardrailConfig::hermes_sandboxes_root_dir();
        assert!(
            wrap_command_for_backend_with_limits(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                "ls",
                Some(&sb_root.to_string_lossy()),
                &limits_ro,
            )
            .is_none(),
            "sandboxes root must never be mounted as /workspace"
        );

        let _ = crate::guardrails::GuardrailConfig::remove_session_sandbox_dir("default", &sid);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v0516_skills_ro_mount_and_sanitized_container_tz() {
        // 1. TZ sanitizer (Audit L2) rejects traversal, absolute paths, degenerate forms, and shell metachars
        assert_eq!(sanitize_container_tz("Europe/Berlin").as_deref(), Some("Europe/Berlin"));
        assert_eq!(sanitize_container_tz("LOC-1").as_deref(), Some("LOC-1"));
        assert_eq!(sanitize_container_tz("CET-1CEST,M3.5.0,M10.5.0/3").as_deref(), Some("CET-1CEST,M3.5.0,M10.5.0/3"));
        for bad in [
            "",
            "/etc/shadow",
            "../../etc/passwd",
            ":Europe/Berlin",
            "Europe/Berlin;id",
            ".",
            "./foo",
            "-foo",
            "Europe/",
            "Europe//Berlin",
            "Europe/./Berlin",
            ",,,",
        ] {
            assert!(sanitize_container_tz(bad).is_none(), "must reject bad TZ '{bad}'");
        }

        // 2. POSIX TZ offset sign inversion & non-UTC prefix (Audit M4)
        assert_eq!(format_posix_tz_from_offset_secs(0), "UTC0");
        assert_eq!(format_posix_tz_from_offset_secs(30), "UTC0");
        assert_eq!(format_posix_tz_from_offset_secs(3600), "LOC-1");
        assert_eq!(format_posix_tz_from_offset_secs(7200), "LOC-2");
        assert_eq!(format_posix_tz_from_offset_secs(19800), "LOC-5:30");
        assert_eq!(format_posix_tz_from_offset_secs(-18000), "LOC+5");
        assert_eq!(format_posix_tz_from_offset_secs(i32::MAX), "LOC-23:59");
        assert_eq!(format_posix_tz_from_offset_secs(i32::MIN), "LOC+23:59");

        // Audit H3: embedded Dockerfile.sandbox includes tzdata for IANA timezone resolution
        assert!(
            SANDBOX_DOCKERFILE.contains("tzdata"),
            "Dockerfile.sandbox must install tzdata for IANA TZ support"
        );

        // 3. Docker, Podman & Bwrap mount /skills:ro + HERMES_SKILLS_DIR=/skills + TZ
        let base = std::env::temp_dir().join(format!(
            "hermes_v0516_sbx_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        let skills = base.join("skills");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&skills).unwrap();

        let limits = SandboxLimits::default()
            .with_working_dir(proj.to_str())
            .with_skills_dir(Some(skills.clone()))
            .with_container_tz(Some("Europe/Berlin".to_string()));

        // Built hermes-sandbox:dev image receives IANA TZ=Europe/Berlin verbatim
        let (_, dargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls /skills",
            proj.to_str(),
            &limits,
        )
        .expect("docker wrap");
        assert!(dargs.iter().any(|a| a.ends_with(":/skills:ro")), "{dargs:?}");
        assert!(dargs.iter().any(|a| a == "HERMES_SKILLS_DIR=/skills"), "{dargs:?}");
        assert!(dargs.iter().any(|a| a == "TZ=Europe/Berlin"), "{dargs:?}");

        // Audit H3 + F6: bare alpine (tag or digest, including library/alpine) falls back safely
        let (_, alpine_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BASE_SANDBOX_IMAGE.to_string()),
            "date",
            proj.to_str(),
            &limits,
        )
        .expect("alpine docker wrap");
        assert!(
            !alpine_args.iter().any(|a| a == "TZ=Europe/Berlin")
                && alpine_args.iter().any(|a| a.starts_with("TZ=LOC") || a == "TZ=UTC0"),
            "bare alpine must translate IANA TZ to POSIX fallback: {alpine_args:?}"
        );
        let utc_limits = limits.clone().with_container_tz(Some("Etc/UTC".to_string()));
        let (_, alpine_digest_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker("library/alpine@sha256:abcdef0123456789".to_string()),
            "date",
            proj.to_str(),
            &utc_limits,
        )
        .expect("alpine digest docker wrap");
        assert!(
            alpine_digest_args.iter().any(|a| a == "TZ=UTC0"),
            "bare library/alpine@sha256 with Etc/UTC must map explicitly to TZ=UTC0: {alpine_digest_args:?}"
        );

        // Podman parity
        let (pbin, pargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Podman(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls /skills",
            proj.to_str(),
            &limits,
        )
        .expect("podman wrap");
        assert_eq!(pbin, "podman");
        assert!(pargs.iter().any(|a| a.ends_with(":/skills:ro")), "{pargs:?}");
        assert!(pargs.iter().any(|a| a == "HERMES_SKILLS_DIR=/skills"), "{pargs:?}");

        // Bwrap with explicit TZ forwards --setenv TZ; without explicit TZ lets /etc/localtime govern (Audit M4)
        let (_, bargs) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Bwrap,
            "ls /skills",
            proj.to_str(),
            &limits,
        )
        .expect("bwrap wrap");
        assert!(bargs.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/skills"), "{bargs:?}");
        assert!(bargs.windows(3).any(|w| w[0] == "--setenv" && w[1] == "HERMES_SKILLS_DIR" && w[2] == "/skills"), "{bargs:?}");
        assert!(bargs.windows(3).any(|w| w[0] == "--setenv" && w[1] == "TZ" && w[2] == "Europe/Berlin"), "{bargs:?}");

        let mut implicit_tz_limits = limits.clone();
        implicit_tz_limits.container_tz = Some("LOC-1".to_string());
        implicit_tz_limits.container_tz_explicit = false;
        let (_, bargs_implicit) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Bwrap,
            "date",
            proj.to_str(),
            &implicit_tz_limits,
        )
        .expect("bwrap implicit tz wrap");
        assert!(
            !bargs_implicit.windows(2).any(|w| w[0] == "--setenv" && w[1] == "TZ"),
            "bwrap must not override /etc/localtime when TZ is not explicitly configured: {bargs_implicit:?}"
        );

        // Audit C1: directory containing hermes.db or broad root rejected for skills_dir
        let fake_state = base.join("fake_state");
        std::fs::create_dir_all(&fake_state).unwrap();
        std::fs::write(fake_state.join("hermes.db"), "db").unwrap();
        let state_limits = limits.clone().with_skills_dir(Some(fake_state));
        let (_, state_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls",
            proj.to_str(),
            &state_limits,
        )
        .expect("docker wrap state");
        assert!(
            !state_args.iter().any(|a| a.ends_with(":/skills:ro")),
            "directory containing hermes.db must never be mounted as /skills:ro: {state_args:?}"
        );

        let broad_limits = limits
            .clone()
            .with_skills_dir(Some(PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" })));
        assert!(
            broad_limits.validate().is_ok(),
            "Audit F6: unsafe broad skills_dir must be ignored rather than blocking a valid project"
        );
        let (_, broad_args) = wrap_command_for_backend_with_limits(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            "ls",
            proj.to_str(),
            &broad_limits,
        )
        .expect("docker wrap broad");
        assert!(
            !broad_args.iter().any(|a| a.ends_with(":/skills:ro")),
            "broad root must never be mounted as /skills:ro: {broad_args:?}"
        );

        // Audit C2: mounting skills_dir as /workspace or extra_workspace_dir is fail-closed rejected
        let bad_proj_limits = limits.clone().with_working_dir(skills.to_str());
        assert!(bad_proj_limits.validate().is_err(), "skills_dir as project_dir must fail validate()");
        assert!(
            wrap_command_for_backend_with_limits(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                "ls",
                skills.to_str(),
                &limits,
            )
            .is_none(),
            "skills_dir must never be mounted as /workspace"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn interactive_sandbox_shell_docker_hardening_and_mounts() {
        let base = std::env::temp_dir().join(format!("hermes-ishell-{}", std::process::id()));
        let proj = base.join("proj");
        let sb = base.join("sb");
        let att = base.join("att");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&sb).unwrap();
        std::fs::create_dir_all(&att).unwrap();

        let limits = SandboxLimits::from_configs(&HashMap::new())
            .with_working_dir(proj.to_str())
            .with_session_sandbox_dir(Some(sb.clone()))
            .with_session_attachments_dir(Some(att.clone()));

        let spec = build_interactive_sandbox_shell_command(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            proj.to_str(),
            &limits,
            false,
            Some("hermes-pty-abc123"),
        )
        .expect("docker interactive shell");
        assert_eq!(spec.program, "docker");
        assert_eq!(
            spec.container_cleanup,
            Some(("docker".to_string(), "hermes-pty-abc123".to_string()))
        );
        for req in [
            "run",
            "--rm",
            "--name",
            "hermes-pty-abc123",
            "-i",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "-w",
            "/sandbox",
            "sh",
        ] {
            assert!(spec.args.iter().any(|a| a == req), "missing {req} in {:?}", spec.args);
        }
        assert!(!spec.args.iter().any(|a| a == "-it"), "pipe mode must pass -i not -it");
        assert!(spec.args.iter().any(|a| a.ends_with(":/workspace:ro")));
        assert!(spec.args.iter().any(|a| a.ends_with(":/sandbox")));
        assert!(spec.args.iter().any(|a| a.ends_with(":/attachments:ro")));

        let spec_tty = build_interactive_sandbox_shell_command(
            &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
            proj.to_str(),
            &limits,
            true,
            None,
        )
        .expect("docker tty shell");
        assert!(spec_tty.args.iter().any(|a| a == "-it"));
        assert!(spec_tty.container_cleanup.is_none());

        assert!(
            build_interactive_sandbox_shell_command(&SandboxBackend::Os, proj.to_str(), &limits, false, None).is_err(),
            "OS backend must fail-closed for interactive sandbox shell"
        );
        assert!(
            build_interactive_sandbox_shell_command(
                &SandboxBackend::Docker("--privileged".to_string()),
                proj.to_str(),
                &limits,
                false,
                None,
            )
            .is_err(),
            "invalid image must fail-closed"
        );
        assert!(
            build_interactive_sandbox_shell_command(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                proj.to_str(),
                &limits,
                false,
                Some("-bad;name"),
            )
            .is_err(),
            "invalid container name must fail-closed"
        );

        // v0.5.17 Audit HIGH-2: blocked_paths und breite Host-Wurzeln dürfen niemals als Workspace gemountet werden
        let mut blocked_limits = limits.clone();
        blocked_limits
            .blocked_paths
            .push(proj.to_string_lossy().into_owned());
        assert!(
            build_interactive_sandbox_shell_command(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                proj.to_str(),
                &blocked_limits,
                false,
                None,
            )
            .is_err(),
            "blocked_paths workspace must fail-closed"
        );
        let broad_root = if cfg!(windows) { r"C:\" } else { "/" };
        assert!(
            build_interactive_sandbox_shell_command(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                Some(broad_root),
                &limits,
                false,
                None,
            )
            .is_err(),
            "broad root workspace must fail-closed"
        );
        // Audit Round-2 Finding 1: Windows UNC / NT device paths must fail-closed before canonicalize
        assert!(
            build_interactive_sandbox_shell_command(
                &SandboxBackend::Docker(DEFAULT_BUILT_SANDBOX_IMAGE.to_string()),
                Some(r"\\evil-server\share\proj"),
                &limits,
                false,
                None,
            )
            .is_err(),
            "UNC workspace must fail-closed"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v0518_live_sandbox_probe_reports_os_and_utf16_wsl_cleanly() {
        let os_probe = probe_os_backend_live();
        assert_eq!(os_probe.backend, "os");
        if cfg!(windows) {
            assert_eq!(os_probe.state, "os_only");
            assert!(!os_probe.isolated);
            assert!(os_probe.backend_label.contains("Nur Live-PC"));
        } else {
            assert_eq!(os_probe.backend_label, "Linux (OS)");
        }

        let summary = sandbox_isolation_summary_live("os", None, false);
        assert_eq!(summary["live_probe"]["backend"], "os");
        assert!(summary["live_probe"]["summary"].as_str().is_some_and(|s| !s.is_empty()));

        // UTF-16LE decoding for `wsl.exe --list --quiet`
        let utf16: Vec<u8> = "Ubuntu\r\n"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(decode_wsl_output(&utf16).trim(), "Ubuntu");

        // Invalid container image produces structured diagnostic error
        let bad = probe_container_engine_live("docker", "evil;rm -rf /");
        assert!(!bad.ok);
        assert!(bad.remediation_hint.is_some());
    }
}
