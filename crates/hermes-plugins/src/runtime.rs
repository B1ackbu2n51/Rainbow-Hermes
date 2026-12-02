//! Python plugin bridge runtime (WP-2.2) — full lifecycle on top of the WP-0.3 spike protocol.
//!
//! Spawns one OS process per plugin running `python/bridge_shim.py` (shipped with this crate),
//! which speaks line-oriented JSON-RPC over stdio and drives ONE upstream Python plugin through
//! its real entry point for all six kind families (general, memory-provider, model-provider,
//! context-engine, image-gen, delegation, platform-adapter). The runtime adds what the spike's
//! [`crate::bridge::BridgeClient`] deliberately left out:
//!
//! - a configurable interpreter path (vendored CPython by default, venvs for plugins with pip deps),
//! - per-call timeouts and structured errors ([`BridgeError`]) instead of plain `anyhow`,
//! - the full method surface (`load` / `call_hook` / `list_tools` / `call_tool` / `capabilities` /
//!   `unload`) mapped onto [`PluginRuntime`],
//! - a [`PluginManager`] that keeps many plugins alive concurrently (one process each, no
//!   cross-talk) and respawns a crashed plugin once by default (configurable).
//!
//! The WP-0.3 spike (`bridge.rs` + `_bridge/bootstrap.py`) is untouched; this module extends
//! alongside it with the richer shim at `python/bridge_shim.py`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

/// Path of the full-lifecycle shim script (shipped with this crate).
pub const SHIM_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/python/bridge_shim.py");

/// Default handshake (load) timeout — heavier than the spike's 10s because real provider
/// plugins import repo-level packages and may load dictionaries on first use.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-call timeout for hook/tool requests (provider tools may do network work).
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Structured bridge errors. Crashes and timeouts are distinct so callers can implement
/// restart policies; plugin-side exceptions arrive as [`BridgeError::PluginError`].
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// The child process died (exit status or closed stdout). Subsequent calls fail fast.
    #[error("bridge process died ({reason})")]
    Crashed { reason: String },
    /// A request exceeded its per-call timeout; the bridge may still be alive but desynced —
    /// treat the runtime as dead and respawn if a restart policy allows it.
    #[error("bridge request '{method}' timed out after {secs}s")]
    Timeout { method: String, secs: u64 },
    /// The plugin raised an exception (or reported a protocol-level failure) for one request;
    /// the bridge keeps serving. `kind` is the RPC method that failed.
    #[error("plugin error [{kind}]: {message}")]
    PluginError { kind: String, message: String },
    /// The named plugin is not running in this manager.
    #[error("plugin '{0}' is not running")]
    NotFound(String),
    /// Wire-format problem (invalid JSON on the bridge stdout).
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Result type for per-call operations on a live runtime.
pub type RuntimeResult<T> = std::result::Result<T, BridgeError>;

/// RH43-04: Vertrauensstufe eines Python-Plugins für die OS-Sandbox-Durchsetzung.
///
/// Interne/gebündelte bzw. explizit per CLI (`plugins.trusted`) freigegebene Plugins erhalten
/// `TrustedBuiltin`; alle externen/Drittanbieter-Plugins starten als `UntrustedThirdParty` und
/// verlangen bei `allow_network = false` echte OS-seitige Netzwerkdurchsetzung (Namespace/Container
/// oder Linux `seccomp-bpf` + Landlock v4 — nicht bloß den Python-PEP-578-Audit-Hook).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PluginTrustLevel {
    /// Gebündeltes Erstpartei-Plugin oder explizit per CLI (`plugins.trusted`) vertrautes Plugin.
    #[default]
    TrustedBuiltin,
    /// Externes/nicht vertrauenswürdiges Drittanbieter-Plugin.
    UntrustedThirdParty,
}

impl PluginTrustLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrustedBuiltin => "trusted_builtin",
            Self::UntrustedThirdParty => "untrusted_third_party",
        }
    }
}

/// RH43-04: Strukturierte, ehrliche Beschreibung der tatsächlich wirksamen Plugin-Isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginIsolationSummary {
    pub isolation_tier: &'static str,
    pub network_isolation_tier: &'static str,
    pub os_network_enforced: bool,
    pub restricted_token_applied: bool,
}

/// RH43-04: Reine, testbare Auswahl des stärksten verfügbaren Plugin-Sandbox-Backends (`auto`).
pub fn select_plugin_sandbox_backend_from_availability(
    is_windows: bool,
    has_bwrap: bool,
    has_wsl_bwrap: bool,
    has_docker: bool,
    has_podman: bool,
    container_image: Option<&str>,
) -> hermes_tools::sandbox::SandboxBackend {
    use hermes_tools::sandbox::{SandboxBackend, validate_container_image};
    let img = container_image
        .and_then(|s| validate_container_image(s).ok())
        .unwrap_or_else(|| "python:3.12-slim".to_string());
    if !is_windows && has_bwrap {
        return SandboxBackend::Bwrap;
    }
    if is_windows && has_wsl_bwrap {
        return SandboxBackend::WslBwrap;
    }
    if has_docker {
        return SandboxBackend::Docker(img);
    }
    if has_podman {
        return SandboxBackend::Podman(img);
    }
    SandboxBackend::Os
}

/// RH43-04: Ermittelt automatisch das stärkste verfügbare Namespace-/Container-Backend auf diesem Host
/// (`bwrap` unter Linux, `wsl_bwrap` unter Windows, sonst `docker`/`podman`, Fallback `Os`).
/// Ergebnis der Host-Verfügbarkeit wird pro Prozess zwischengespeichert, damit wiederholte UI-/API-Abfragen
/// keine wiederholten `wsl.exe`-Subprozesse auslösen.
pub fn resolve_auto_plugin_sandbox_backend(
    container_image: Option<&str>,
) -> hermes_tools::sandbox::SandboxBackend {
    static HOST_CAPS: std::sync::OnceLock<(bool, bool, bool, bool)> = std::sync::OnceLock::new();
    let &(has_bwrap, has_wsl_bwrap, has_docker, has_podman) = HOST_CAPS.get_or_init(|| {
        let binary_on_path = |names: &[&str]| -> bool {
            let Some(path_var) = std::env::var_os("PATH") else {
                return false;
            };
            for dir in std::env::split_paths(&path_var) {
                for name in names {
                    let cand = dir.join(name);
                    if cand.is_file() {
                        return true;
                    }
                }
            }
            false
        };
        let bwrap = cfg!(target_os = "linux") && binary_on_path(&["bwrap"]);
        let wsl_bwrap = cfg!(windows)
            && binary_on_path(&["wsl.exe"])
            && {
                let mut cmd = std::process::Command::new("wsl.exe");
                cmd.args(["--exec", "which", "bwrap"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                }
                cmd.status().is_ok_and(|s| s.success())
            };
        let docker = if cfg!(windows) {
            binary_on_path(&["docker.exe"])
        } else {
            binary_on_path(&["docker"])
        };
        let podman = if cfg!(windows) {
            binary_on_path(&["podman.exe"])
        } else {
            binary_on_path(&["podman"])
        };
        (bwrap, wsl_bwrap, docker, podman)
    });
    select_plugin_sandbox_backend_from_availability(
        cfg!(windows),
        has_bwrap,
        has_wsl_bwrap,
        has_docker,
        has_podman,
        container_image,
    )
}

/// RH43-04: Parst `plugins.sandbox.backend` strikt fail-closed (inkl. `"auto"`).
pub fn parse_plugin_sandbox_backend(
    raw: &str,
    container_image: Option<&str>,
) -> Result<hermes_tools::sandbox::SandboxBackend> {
    use hermes_tools::sandbox::{SandboxBackend, validate_container_image};
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" | "os" | "native" | "local" => Ok(SandboxBackend::Os),
        "auto" => Ok(resolve_auto_plugin_sandbox_backend(container_image)),
        "bwrap" | "bubblewrap" => Ok(SandboxBackend::Bwrap),
        "wsl_bwrap" | "wsl-bwrap" => Ok(SandboxBackend::WslBwrap),
        "docker" => {
            let img = match container_image {
                Some(s) if !s.trim().is_empty() => {
                    validate_container_image(s).map_err(|e| anyhow!(e))?
                }
                _ => "python:3.12-slim".to_string(),
            };
            Ok(SandboxBackend::Docker(img))
        }
        "podman" => {
            let img = match container_image {
                Some(s) if !s.trim().is_empty() => {
                    validate_container_image(s).map_err(|e| anyhow!(e))?
                }
                _ => "python:3.12-slim".to_string(),
            };
            Ok(SandboxBackend::Podman(img))
        }
        other => bail!(
            "Fail-Closed (RH43-04): Unbekanntes plugins.sandbox.backend '{other}' — erlaubt sind: auto, os, bwrap, wsl_bwrap, docker, podman"
        ),
    }
}

/// RH-002 + RH43-04: Sicherheits- & Isolations-Policy für Python-Plugin-Kindprozesse.
///
/// Kombiniert OS-Level-Isolation (Linux Landlock FS + ABI-v4-TCP-Sperre + `seccomp-bpf`
/// `AF_INET`/`AF_INET6`-Sperre + `setpgid`/`RLIMIT_AS`/`RLIMIT_NPROC`, Windows Zero-Race
/// `CREATE_SUSPENDED` Restricted Token + `ChildJobGuard`, optional `bwrap`/`wsl_bwrap`/`docker`/`podman`)
/// mit einem unveränderlichen PEP-578-Audit-Hook + Native-Extension-Loader-Guard im Python-Shim
/// sowie einem strikt isolierten Pro-Plugin-Arbeitsverzeichnis.
#[derive(Debug, Clone)]
pub struct PluginSandboxPolicy {
    /// Hauptschalter — standardmäßig `true` (Sandbox immer aktiv).
    pub enabled: bool,
    /// Ausgehender Netzwerkzugriff erlaubt (`false` als Least-Privilege-Default; aus Manifest-Capabilities abgeleitet).
    pub allow_network: bool,
    /// Interne Markierung, ob `allow_network` explizit vom Aufrufer gesetzt wurde.
    pub(crate) allow_network_explicit: bool,
    /// Kindprozesse (`subprocess`/`os.system`) erlaubt (`false` als Default; `true` bei `external_dependencies` oder `subprocess`-Capability).
    pub allow_subprocess: bool,
    /// Interne Markierung, ob `allow_subprocess` explizit vom Aufrufer gesetzt wurde.
    pub(crate) allow_subprocess_explicit: bool,
    /// RH-A03 / RH43-04: Native FFI (`ctypes`/`cffi`/`.pyd`/`.so`) erlaubt (`false` als Default; aus Manifest-Capability `native_ext`/`ctypes`/`ffi` abgeleitet).
    pub allow_native_ext: bool,
    /// Interne Markierung, ob `allow_native_ext` explizit vom Aufrufer gesetzt wurde.
    pub(crate) allow_native_ext_explicit: bool,
    /// RH-A03 (Windows): Startet Python-Plugins im `Os`-Backend per `CreateRestrictedToken` +
    /// `CreateProcessAsUserW` (deaktivierte Privilegien & Admin-SID + Zero-Race-`ChildJobGuard`).
    pub use_windows_restricted_token: bool,
    /// Speicherlimit in MiB (Windows Job Object / Unix `RLIMIT_AS`, Default `Some(1024)`).
    pub max_memory_mb: Option<u64>,
    /// Prozesslimit (Windows Job Object `ActiveProcessLimit`, Default `Some(16)`).
    pub max_processes: Option<u32>,
    /// Isoliertes Pro-Plugin-Arbeits-/Temp-/Home-Verzeichnis (`None` => temporäres isoliertes Verzeichnis).
    pub work_dir: Option<PathBuf>,
    /// Zusätzliche nur lesbare Verzeichnisse (z. B. `extra_sys_path`).
    pub extra_ro_dirs: Vec<PathBuf>,
    /// Zusätzliche explizit freigegebene Lese-/Schreib-Verzeichnisse (Default: leer).
    pub extra_rw_dirs: Vec<PathBuf>,
    /// Zusätzliche explizit gesperrte Host-/Profil-Pfade (ergänzt Standard-Sperrliste für fremde Profile, `~/.ssh`, `hermes.db`).
    pub denied_paths: Vec<PathBuf>,
    /// Ausführungs-Backend (`Os` Standard; optional `Bwrap`/`WslBwrap`/`Docker`/`Podman`).
    pub backend: hermes_tools::sandbox::SandboxBackend,
    /// Im Strict-Profil (`security.profile=strict`) wird `Os` ohne volle Namespace-Isolation fail-closed abgelehnt.
    pub strict_profile: bool,
    /// RH43-04: Vertrauensstufe (`TrustedBuiltin` vs. `UntrustedThirdParty`).
    pub trust_level: PluginTrustLevel,
    /// RH43-04: Verlangt bei `!allow_network` zwingend echte Netzwerk-Namespace-/Container-Isolation
    /// und lehnt `Os` plattformübergreifend (auch auf Linux) fail-closed ab.
    pub require_full_network_namespace: bool,
    /// RH43-04: Explizites CLI-Opt-in (`plugins.sandbox.allow_untrusted_os_fallback=true`), falls ein
    /// nicht vertrauenswürdiges Plugin ohne WSL-bwrap/Docker auf Windows gestartet werden soll.
    pub allow_untrusted_os_fallback: bool,
}

impl Default for PluginSandboxPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_network: false,
            allow_network_explicit: false,
            allow_subprocess: false,
            allow_subprocess_explicit: false,
            allow_native_ext: false,
            allow_native_ext_explicit: false,
            use_windows_restricted_token: true,
            max_memory_mb: Some(1024),
            max_processes: Some(16),
            work_dir: None,
            extra_ro_dirs: Vec::new(),
            extra_rw_dirs: Vec::new(),
            denied_paths: Vec::new(),
            backend: hermes_tools::sandbox::SandboxBackend::Os,
            strict_profile: false,
            trust_level: PluginTrustLevel::TrustedBuiltin,
            require_full_network_namespace: false,
            allow_untrusted_os_fallback: false,
        }
    }
}

impl PluginSandboxPolicy {
    /// Leitet eine Least-Privilege-Sandbox-Policy direkt aus einem geparsten `PluginManifest` ab.
    pub fn from_manifest(
        manifest: &crate::manifest::PluginManifest,
        work_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            allow_network: manifest.allows_network(),
            allow_network_explicit: true,
            allow_subprocess: manifest.allows_subprocess(),
            allow_subprocess_explicit: true,
            allow_native_ext: manifest.allows_native_ext(),
            allow_native_ext_explicit: true,
            work_dir,
            ..Self::default()
        }
    }

    pub fn with_allow_network(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self.allow_network_explicit = true;
        self
    }

    pub fn with_allow_subprocess(mut self, allow: bool) -> Self {
        self.allow_subprocess = allow;
        self.allow_subprocess_explicit = true;
        self
    }

    pub fn with_allow_native_ext(mut self, allow: bool) -> Self {
        self.allow_native_ext = allow;
        self.allow_native_ext_explicit = true;
        self
    }

    pub fn with_windows_restricted_token(mut self, enable: bool) -> Self {
        self.use_windows_restricted_token = enable;
        self
    }

    pub fn with_work_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.work_dir = Some(dir.into());
        self
    }

    pub fn with_extra_ro_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.extra_ro_dirs.push(dir.into());
        self
    }

    pub fn with_extra_rw_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.extra_rw_dirs.push(dir.into());
        self
    }

    pub fn with_denied_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.denied_paths.push(path.into());
        self
    }

    pub fn with_backend(mut self, backend: hermes_tools::sandbox::SandboxBackend) -> Self {
        self.backend = backend;
        self
    }

    pub fn with_strict_profile(mut self, strict: bool) -> Self {
        self.strict_profile = strict;
        self
    }

    pub fn with_trust_level(mut self, trust_level: PluginTrustLevel) -> Self {
        self.trust_level = trust_level;
        self
    }

    pub fn with_require_full_network_namespace(mut self, require: bool) -> Self {
        self.require_full_network_namespace = require;
        self
    }

    pub fn with_allow_untrusted_os_fallback(mut self, allow: bool) -> Self {
        self.allow_untrusted_os_fallback = allow;
        self
    }

    pub fn with_limits(mut self, max_memory_mb: Option<u64>, max_processes: Option<u32>) -> Self {
        self.max_memory_mb = max_memory_mb;
        self.max_processes = max_processes;
        self
    }

    /// RH43-04: Berechnet die ehrliche, plattformspezifisch wirksame Isolations- & Netzwerktiefe.
    pub fn effective_isolation_summary(&self) -> PluginIsolationSummary {
        use hermes_tools::sandbox::SandboxBackend;
        if !self.enabled {
            return PluginIsolationSummary {
                isolation_tier: "disabled",
                network_isolation_tier: "disabled",
                os_network_enforced: false,
                restricted_token_applied: false,
            };
        }
        let is_os = matches!(self.backend, SandboxBackend::Os);
        let linux_ll = if cfg!(target_os = "linux") {
            hermes_tools::sandbox::linux_landlock_abi_version()
        } else {
            None
        };
        let linux_seccomp =
            cfg!(target_os = "linux") && hermes_tools::sandbox::linux_seccomp_net_filter_supported();
        let restricted_token_applied =
            cfg!(windows) && is_os && self.use_windows_restricted_token;

        let isolation_tier = if !is_os {
            "container_or_namespace"
        } else if cfg!(target_os = "linux") {
            if linux_ll.is_some_and(|v| v >= 4) && linux_seccomp {
                "linux_landlock_v4_seccomp"
            } else if linux_ll.is_some_and(|v| v >= 4) {
                "linux_landlock_v4"
            } else if linux_ll.is_some() {
                "linux_landlock_v1"
            } else {
                "unix_rlimits"
            }
        } else if cfg!(windows) {
            if self.use_windows_restricted_token {
                "windows_restricted_token_job"
            } else {
                "windows_job_object"
            }
        } else {
            "unix_rlimits"
        };

        let (network_isolation_tier, os_network_enforced) = if self.allow_network {
            ("network_allowed", false)
        } else if !is_os {
            ("network_namespace", true)
        } else if cfg!(target_os = "linux") && linux_seccomp && linux_ll.is_some_and(|v| v >= 4) {
            ("linux_kernel_seccomp_landlock", true)
        } else if cfg!(target_os = "linux") && linux_ll.is_some_and(|v| v >= 4) {
            ("linux_landlock_tcp_only", false)
        } else {
            ("python_audit_hook_only", false)
        };

        PluginIsolationSummary {
            isolation_tier,
            network_isolation_tier,
            os_network_enforced,
            restricted_token_applied,
        }
    }

    /// Validiert fail-closed, ob das konfigurierte Backend den Sicherheitsanforderungen genügt
    /// (RH-002 + RH43-04: Strict-Profil, volle Netzwerk-Namespace-Anforderung und nicht
    /// vertrauenswürdige Drittanbieter-Plugins ohne OS-seitige Netzwerksperre).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled && self.strict_profile {
            bail!(
                "Fail-Closed (RH-002): Plugin-Sandbox darf im Strict-Profil (security.profile=strict) nicht deaktiviert werden."
            );
        }
        let rec = if cfg!(windows) {
            "wsl_bwrap, docker oder podman"
        } else {
            "bwrap, docker oder podman"
        };
        if self.strict_profile
            && matches!(self.backend, hermes_tools::sandbox::SandboxBackend::Os)
        {
            bail!(
                "Fail-Closed (RH-002): Plugin-Ausführung im Strict-Profil erfordert ein Namespace-/Container-Backend ({rec}), nicht 'os'."
            );
        }
        if self.enabled && matches!(self.backend, hermes_tools::sandbox::SandboxBackend::Os) {
            if self.require_full_network_namespace && !self.allow_network {
                bail!(
                    "Fail-Closed (RH43-04): Angeforderte vollständige Netzwerk-Namespace-Isolation für Plugins lehnt das OS-Backend ab — bitte plugins.sandbox.backend auf {rec} setzen."
                );
            }
            if self.trust_level == PluginTrustLevel::UntrustedThirdParty
                && !self.allow_network
                && !self.allow_untrusted_os_fallback
            {
                let summary = self.effective_isolation_summary();
                if !summary.os_network_enforced {
                    bail!(
                        "Fail-Closed (RH43-04): Nicht vertrauenswürdiges Drittanbieter-Plugin ohne Netzwerk-Capability kann im nativen OS-Backend auf diesem Host nicht auf Betriebssystemebene netzwerkisoliert werden (aktuell nur '{}'). Bitte plugins.sandbox.backend auf {rec} setzen oder das Plugin explizit per CLI über plugins.trusted freigeben.",
                        summary.network_isolation_tier
                    );
                }
            }
        }
        Ok(())
    }

    /// Übernimmt nicht explizit überschriebene Capability-Defaults aus `<plugin_dir>/plugin.yaml`
    /// sowie inhärente Netzwerk-Defaults für `model-provider` / `platform-adapter`.
    pub fn resolve_for_plugin(&self, plugin_dir: &Path, kind: &str) -> Self {
        let mut resolved = self.clone();
        let manifest_path = plugin_dir.join("plugin.yaml");
        let default_name = plugin_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("plugin");
        if manifest_path.is_file()
            && let Ok(text) = std::fs::read_to_string(&manifest_path)
            && let Ok(parsed) = crate::manifest::parse_manifest_text(&text, default_name)
        {
            if !resolved.allow_network_explicit {
                resolved.allow_network = parsed.manifest.allows_network();
            }
            if !resolved.allow_subprocess_explicit {
                resolved.allow_subprocess = parsed.manifest.allows_subprocess();
            }
            if !resolved.allow_native_ext_explicit {
                resolved.allow_native_ext = parsed.manifest.allows_native_ext();
            }
        } else if !resolved.allow_network_explicit
            && matches!(kind, "model-provider" | "platform-adapter" | "platform")
        {
            resolved.allow_network = true;
        }
        resolved
    }
}

/// Configuration for one plugin process. Cloneable so the manager can respawn with identical settings.
#[derive(Debug, Clone)]
pub struct ShimConfig {
    /// Python interpreter to spawn; `None` = vendored CPython (or `RUSTY_HERMES_PYTHON`).
    pub interpreter: Option<PathBuf>,
    /// Plugin directory (package dir for all kinds except platform-adapter).
    pub plugin_dir: PathBuf,
    /// One of the six upstream kind families (`PluginKind::as_str()` values) or `"platform-adapter"`.
    pub kind: String,
    /// Adapter module name for `platform-adapter` (default `"adapter"`).
    pub module_name: Option<String>,
    /// Extra directories appended to the child's sys.path — e.g. the upstream hermes-agent
    /// checkout root so `agent.*`, `tools.*`, `hermes_cli.*` resolve from the live tree.
    pub extra_sys_path: Vec<PathBuf>,
    /// Environment variables set on the child process only (e.g. `HERMES_HOME`).
    pub envs: Vec<(String, String)>,
    /// Timeout for the initial `load` handshake.
    pub handshake_timeout: Duration,
    /// Per-call timeout for hook/tool requests.
    pub call_timeout: Duration,
    /// RH-002: OS- & Capability-Sandbox-Policy für diesen Plugin-Prozess.
    pub sandbox: PluginSandboxPolicy,
}

impl ShimConfig {
    /// New config with production defaults (30s handshake / 60s per call, hardened sandbox active).
    pub fn new(plugin_dir: impl Into<PathBuf>, kind: impl Into<String>) -> Self {
        Self {
            interpreter: None,
            plugin_dir: plugin_dir.into(),
            kind: kind.into(),
            module_name: None,
            extra_sys_path: Vec::new(),
            envs: Vec::new(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            sandbox: PluginSandboxPolicy::default(),
        }
    }

    /// Set the Python interpreter (e.g. a venv with the plugin's pip dependencies).
    pub fn with_interpreter(mut self, interpreter: impl Into<PathBuf>) -> Self {
        self.interpreter = Some(interpreter.into());
        self
    }

    /// Append an extra sys.path directory for the child process.
    pub fn with_extra_sys_path(mut self, dir: impl Into<PathBuf>) -> Self {
        self.extra_sys_path.push(dir.into());
        self
    }

    /// Set one environment variable on the child process only.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    /// Override both timeouts (handshake, per-call).
    pub fn with_timeouts(mut self, handshake: Duration, call: Duration) -> Self {
        self.handshake_timeout = handshake;
        self.call_timeout = call;
        self
    }

    /// RH-002: Setzt eine vollständige [`PluginSandboxPolicy`].
    pub fn with_sandbox(mut self, sandbox: PluginSandboxPolicy) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// RH-002: Setzt das isolierte Pro-Plugin-Arbeitsverzeichnis.
    pub fn with_sandbox_work_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.sandbox = self.sandbox.with_work_dir(dir);
        self
    }

    /// RH-002: Überschreibt die Netzwerk-Capability explizit.
    pub fn with_sandbox_allow_network(mut self, allow: bool) -> Self {
        self.sandbox = self.sandbox.with_allow_network(allow);
        self
    }

    /// RH-002: Überschreibt die Subprocess-Capability explizit.
    pub fn with_sandbox_allow_subprocess(mut self, allow: bool) -> Self {
        self.sandbox = self.sandbox.with_allow_subprocess(allow);
        self
    }

    /// RH-002: Setzt das Sandbox-Backend (`Os`, `Bwrap`, `WslBwrap`, `Docker`, `Podman`).
    pub fn with_sandbox_backend(mut self, backend: hermes_tools::sandbox::SandboxBackend) -> Self {
        self.sandbox = self.sandbox.with_backend(backend);
        self
    }
}

enum ShimStdin {
    Child(tokio::process::ChildStdin),
    #[cfg(windows)]
    RestrictedPipe(tokio::fs::File),
}

impl tokio::io::AsyncWrite for ShimStdin {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Child(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::RestrictedPipe(f) => std::pin::Pin::new(f).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Child(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::RestrictedPipe(f) => std::pin::Pin::new(f).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Child(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::RestrictedPipe(f) => std::pin::Pin::new(f).poll_shutdown(cx),
        }
    }
}

enum ShimStdout {
    Child(tokio::process::ChildStdout),
    #[cfg(windows)]
    RestrictedPipe(tokio::fs::File),
}

impl tokio::io::AsyncRead for ShimStdout {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Child(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::RestrictedPipe(f) => std::pin::Pin::new(f).poll_read(cx, buf),
        }
    }
}

/// Client for one running bridge-shim process. Not `Clone`; wrap in [`PluginRuntime`] to share.
pub struct ShimClient {
    child: Option<Child>,
    #[cfg(windows)]
    suspended_child: Option<hermes_tools::sandbox::win_restricted_token::SuspendedJobChild>,
    child_pid: Option<u32>,
    stdin: Option<ShimStdin>,
    reader: tokio::io::BufReader<ShimStdout>,
    next_id: u64,
    info: Value,
    dead_reason: Option<String>,
    job_guard: Option<hermes_tools::sandbox::ChildJobGuard>,
    ephemeral_work_dir: Option<PathBuf>,
}

/// Resolved shim path: compile-time `SHIM_PATH`, falling back to installed exe/state locations.
pub fn resolve_shim_path() -> Option<PathBuf> {
    let compile_time = PathBuf::from(SHIM_PATH);
    if compile_time.is_file() {
        return Some(compile_time);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for rel in ["python/bridge_shim.py", "../python/bridge_shim.py", "bridge_shim.py"] {
            let cand = dir.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for env_var in ["RUSTY_HERMES_HOME", "LOCALAPPDATA", "HOME"] {
        if let Ok(base) = std::env::var(env_var) {
            let p = if env_var == "LOCALAPPDATA" {
                PathBuf::from(base).join("rusty-hermes").join("plugins").join("bridge_shim.py")
            } else if env_var == "HOME" {
                PathBuf::from(base).join(".hermes").join("plugins").join("bridge_shim.py")
            } else {
                PathBuf::from(base).join("plugins").join("bridge_shim.py")
            };
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Returns `true` if an env var is a dynamic-loader/interpreter code-injection hook or internal
/// sandbox control var that must never be overridden even via explicit plugin `envs`.
pub(crate) fn is_blocked_plugin_override_env(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "PYTHONSTARTUP"
            | "PYTHONINSPECT"
            | "BASH_ENV"
            | "ENV"
    ) || up.starts_with("HERMES_PLUGIN_SANDBOX_")
}

/// Returns `true` if a host environment variable holds sensitive credentials/config or
/// code-injection hooks that must never leak to plugin subprocesses.
pub(crate) fn is_sensitive_plugin_env(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    is_blocked_plugin_override_env(&up)
        || up == "HERMES_GATEWAY_TOKEN"
        || up == "HERMES_MASTER_KEY"
        || up == "HERMES_SIGNING_KEY"
        || up == "HERMES_KEYSTORE_PATH"
        || up == "DATABASE_URL"
        || up == "GOOGLE_APPLICATION_CREDENTIALS"
        || up.starts_with("AWS_")
        || up.starts_with("AZURE_")
        || up.ends_with("_API_KEY")
        || up.ends_with("_SECRET")
        || up.ends_with("_TOKEN")
        || up.ends_with("_PASSWORD")
        || up.ends_with("_PASS")
        || up.ends_with("_PRIVATE_KEY")
}

/// Strips sensitive host environment variables from plugin subprocesses before explicit plugin `envs` are applied.
pub(crate) fn sanitize_plugin_child_env(cmd: &mut Command) {
    for (k, _) in std::env::vars() {
        if is_sensitive_plugin_env(&k) {
            cmd.env_remove(&k);
        }
    }
}

fn default_host_denied_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let push_if = |list: &mut Vec<PathBuf>, p: PathBuf| {
        if !list.contains(&p) {
            list.push(p);
        }
    };
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let h = PathBuf::from(home);
        push_if(&mut out, h.join(".ssh"));
        push_if(&mut out, h.join(".aws"));
        push_if(&mut out, h.join(".gnupg"));
        push_if(&mut out, h.join(".hermes"));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        push_if(&mut out, PathBuf::from(local).join("rusty-hermes"));
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        push_if(
            &mut out,
            PathBuf::from(roaming).join("Microsoft").join("Protect"),
        );
    }
    if let Ok(rh) = std::env::var("RUSTY_HERMES_HOME")
        && !rh.trim().is_empty()
    {
        push_if(&mut out, PathBuf::from(rh));
    }
    if let Ok(sr) = std::env::var("RUSTY_HERMES_STATE_ROOT")
        && !sr.trim().is_empty()
    {
        push_if(&mut out, PathBuf::from(sr));
    }
    out
}

fn canonical_or_owned(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn join_path_list(paths: &[PathBuf]) -> String {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut seen = Vec::with_capacity(paths.len());
    for p in paths {
        let s = p.to_string_lossy().to_string();
        if !s.is_empty() && !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen.join(sep)
}

#[cfg(target_os = "linux")]
fn stage_readonly_shim_if_needed(shim: &Path) -> PathBuf {
    // On WSL2/Docker `9p` (`drvfs`) or network mounts, Linux Landlock's inode-anchored rules can
    // fail to match re-instantiated 9p directory inodes after `execve`. Staging a strictly
    // read-only copy on the local filesystem (`/tmp/hermes-bridge-shim-ro`, added ONLY to RO
    // Landlock rules, never RW) keeps Landlock airtight across both native ext4 and 9p mounts.
    let Ok(bytes) = std::fs::read(shim) else {
        return shim.to_path_buf();
    };
    let stage_dir = std::env::temp_dir().join("hermes-bridge-shim-ro");
    if std::fs::create_dir_all(&stage_dir).is_err() {
        return shim.to_path_buf();
    }
    let staged = stage_dir.join("bridge_shim.py");
    let already_matches = std::fs::read(&staged)
        .map(|existing| existing == bytes)
        .unwrap_or(false);
    if !already_matches {
        let tmp_file = stage_dir.join(format!(".bridge_shim.{}.tmp", std::process::id()));
        if std::fs::write(&tmp_file, &bytes).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o444));
            let _ = std::fs::rename(&tmp_file, &staged);
        }
    }
    if staged.is_file() {
        staged
    } else {
        shim.to_path_buf()
    }
}

#[cfg(not(target_os = "linux"))]
fn stage_readonly_shim_if_needed(shim: &Path) -> PathBuf {
    shim.to_path_buf()
}

fn allocate_ephemeral_plugin_work_dir() -> Result<PathBuf> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "hermes-plugin-sandbox-{}-{n}-{ts}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("tmp"))
        .with_context(|| format!("failed to create plugin sandbox work_dir: {}", dir.display()))?;
    Ok(dir)
}

/// RH-002: Baut gehärtete Wrapper-Argumente (`bwrap`, `wsl_bwrap`, `docker`, `podman`) für
/// einen isolierten Python-Plugin-Prozess.
#[allow(clippy::too_many_arguments)]
pub fn wrap_plugin_command_for_backend(
    backend: &hermes_tools::sandbox::SandboxBackend,
    interpreter: &Path,
    shim: &Path,
    plugin_dir: Option<&Path>,
    work_dir: &Path,
    extra_ro_dirs: &[PathBuf],
    allow_network: bool,
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
) -> Option<(String, Vec<String>)> {
    use hermes_tools::sandbox::SandboxBackend;
    let work_abs = canonical_or_owned(work_dir);
    let work_s = work_abs.to_string_lossy().to_string();
    let interp_s = interpreter.to_string_lossy().to_string();
    let shim_s = shim.to_string_lossy().to_string();
    match backend {
        SandboxBackend::Os => None,
        SandboxBackend::Bwrap => {
            let mut args = Vec::new();
            hermes_tools::sandbox::append_minimal_bwrap_fs_args(&mut args, allow_network);
            if let Some(rt_root) = hermes_tools::sandbox::bwrap_runtime_ro_root(interpreter)
                && rt_root.exists()
            {
                let rt_s = rt_root.to_string_lossy().to_string();
                args.extend(["--ro-bind".to_string(), rt_s.clone(), rt_s]);
            }
            if shim.exists() {
                let shim_ro = canonical_or_owned(shim).to_string_lossy().to_string();
                args.extend(["--ro-bind".to_string(), shim_ro.clone(), shim_ro]);
            }
            if let Some(pdir) = plugin_dir {
                let p_s = canonical_or_owned(pdir).to_string_lossy().to_string();
                args.extend(["--ro-bind".to_string(), p_s.clone(), p_s]);
            }
            for ro in extra_ro_dirs {
                if ro.exists() {
                    let ro_s = canonical_or_owned(ro).to_string_lossy().to_string();
                    args.extend(["--ro-bind".to_string(), ro_s.clone(), ro_s]);
                }
            }
            args.extend([
                "--dir".to_string(),
                work_s.clone(),
                "--bind".to_string(),
                work_s.clone(),
                work_s.clone(),
                "--chdir".to_string(),
                work_s,
                "--".to_string(),
                interp_s,
                shim_s,
            ]);
            Some(("bwrap".to_string(), args))
        }
        SandboxBackend::WslBwrap => {
            let wsl_work = hermes_tools::sandbox::windows_path_to_wsl(&work_s)?;
            let wsl_shim = hermes_tools::sandbox::windows_path_to_wsl(&shim_s)?;
            let mut args = vec!["--exec".to_string(), "bwrap".to_string()];
            hermes_tools::sandbox::append_minimal_bwrap_fs_args(&mut args, allow_network);
            args.extend(["--ro-bind".to_string(), wsl_shim.clone(), wsl_shim.clone()]);
            if let Some(pdir) = plugin_dir {
                let p_s = canonical_or_owned(pdir).to_string_lossy().to_string();
                if let Some(wsl_p) = hermes_tools::sandbox::windows_path_to_wsl(&p_s) {
                    args.extend(["--ro-bind".to_string(), wsl_p.clone(), wsl_p]);
                }
            }
            for ro in extra_ro_dirs {
                if ro.exists() {
                    let ro_s = canonical_or_owned(ro).to_string_lossy().to_string();
                    if let Some(wsl_ro) = hermes_tools::sandbox::windows_path_to_wsl(&ro_s) {
                        args.extend(["--ro-bind".to_string(), wsl_ro.clone(), wsl_ro]);
                    }
                }
            }
            args.extend([
                "--dir".to_string(),
                wsl_work.clone(),
                "--bind".to_string(),
                wsl_work.clone(),
                wsl_work.clone(),
                "--chdir".to_string(),
                wsl_work,
                "--".to_string(),
                "python3".to_string(),
                wsl_shim,
            ]);
            Some(("wsl.exe".to_string(), args))
        }
        SandboxBackend::Docker(image) | SandboxBackend::Podman(image) => {
            let bin = if matches!(backend, SandboxBackend::Docker(_)) {
                "docker"
            } else {
                "podman"
            };
            let safe_image = hermes_tools::sandbox::validate_container_image(image)
                .unwrap_or_else(|_| "python:3.12-slim".to_string());
            let mut args = vec![
                "run".to_string(),
                "--rm".to_string(),
                "-i".to_string(),
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges".to_string(),
                "--user=65534:65534".to_string(),
                format!("--pids-limit={}", max_processes.unwrap_or(16)),
                format!("--memory={}m", max_memory_mb.unwrap_or(1024)),
            ];
            if !allow_network {
                args.push("--network=none".to_string());
            }
            args.extend([
                "-v".to_string(),
                format!("{work_s}:/work:rw"),
                "-v".to_string(),
                format!("{shim_s}:/shim/bridge_shim.py:ro"),
            ]);
            if let Some(pdir) = plugin_dir {
                let p_s = canonical_or_owned(pdir).to_string_lossy().to_string();
                args.extend(["-v".to_string(), format!("{p_s}:/plugin:ro")]);
            }
            args.extend([
                "-w".to_string(),
                "/work".to_string(),
                safe_image,
                "python3".to_string(),
                "/shim/bridge_shim.py".to_string(),
            ]);
            Some((bin.to_string(), args))
        }
    }
}

const MAX_BRIDGE_RESPONSE_LINE_BYTES: usize = 16 * 1024 * 1024;

impl ShimClient {
    /// Spawn the shim process (no handshake yet) with default hardened [`PluginSandboxPolicy`].
    pub async fn spawn_process(interpreter: &Path, envs: &[(String, String)]) -> Result<Self> {
        Self::spawn_process_with_policy(
            interpreter,
            envs,
            None,
            &[],
            &PluginSandboxPolicy::default(),
        )
        .await
    }

    /// RH-002: Spawn the shim process with full OS & capability sandbox enforcement.
    pub async fn spawn_process_with_policy(
        interpreter: &Path,
        envs: &[(String, String)],
        plugin_dir: Option<&Path>,
        extra_sys_path: &[PathBuf],
        policy: &PluginSandboxPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        let raw_shim = resolve_shim_path()
            .ok_or_else(|| anyhow!("Bridge-Shim fehlt: {}", SHIM_PATH))?;
        let shim = if policy.enabled
            && matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os)
        {
            stage_readonly_shim_if_needed(&raw_shim)
        } else {
            raw_shim
        };

        let (work_dir, ephemeral_work_dir) = if let Some(ref explicit) = policy.work_dir {
            std::fs::create_dir_all(explicit.join("tmp")).with_context(|| {
                format!(
                    "failed to prepare plugin sandbox work_dir: {}",
                    explicit.display()
                )
            })?;
            (canonical_or_owned(explicit), None)
        } else {
            let eph = allocate_ephemeral_plugin_work_dir()?;
            (canonical_or_owned(&eph), Some(eph))
        };
        let work_tmp = work_dir.join("tmp");

        // Build minimal RO path set: system dirs (Linux), interpreter root, shim dir, plugin dir, extra_sys_path.
        let mut allowed_ro: Vec<PathBuf> = Vec::new();
        let mut push_ro = |p: PathBuf| {
            if p.exists() {
                let c = canonical_or_owned(&p);
                if !allowed_ro.contains(&c) {
                    allowed_ro.push(c);
                }
            }
        };
        if let Some(shim_dir) = shim.parent() {
            push_ro(shim_dir.to_path_buf());
        }
        if let Some(interp_dir) = interpreter.parent() {
            push_ro(interp_dir.to_path_buf());
            // Support venv layouts (<venv>/bin/python or <venv>/Scripts/python.exe)
            if let Some(venv_root) = interp_dir.parent()
                && (venv_root.join("pyvenv.cfg").is_file()
                    || venv_root.join("Lib").is_dir()
                    || venv_root.join("lib").is_dir())
            {
                push_ro(venv_root.to_path_buf());
            }
        }
        if let Some(pdir) = plugin_dir {
            push_ro(pdir.to_path_buf());
            // Mirror bridge_shim._prepare_sys_path bounded ancestor rule for plugins/platforms/<name>.
            let mut cur = pdir.parent();
            for _ in 0..3 {
                let Some(anc) = cur else { break };
                if anc.file_name().is_some_and(|n| n == "plugins") {
                    push_ro(anc.to_path_buf());
                    if let Some(repo_root) = anc.parent()
                        && repo_root.parent().is_some()
                        && repo_root != std::env::temp_dir()
                    {
                        push_ro(repo_root.to_path_buf());
                    }
                    break;
                }
                cur = anc.parent();
            }
        }
        for sp in extra_sys_path {
            push_ro(sp.clone());
        }
        for ro in &policy.extra_ro_dirs {
            push_ro(ro.clone());
        }

        let mut rw_dirs: Vec<PathBuf> = vec![work_dir.clone()];
        for rw in &policy.extra_rw_dirs {
            if rw.exists() {
                let c = canonical_or_owned(rw);
                if !rw_dirs.contains(&c) {
                    rw_dirs.push(c);
                }
            }
        }

        // Denied roots: default host sensitive paths + policy.denied_paths (never denying work_dir itself).
        let mut denied_roots = default_host_denied_paths();
        for d in &policy.denied_paths {
            let c = canonical_or_owned(d);
            if !denied_roots.contains(&c) {
                denied_roots.push(c);
            }
        }
        denied_roots.retain(|d| {
            let dc = canonical_or_owned(d);
            !work_dir.starts_with(&dc)
                && !plugin_dir.is_some_and(|p| canonical_or_owned(p).starts_with(&dc))
        });

        let caller_sets_hermes_home = envs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("HERMES_HOME"));
        let debug_stderr = std::env::var_os("HERMES_PLUGIN_DEBUG_STDERR").is_some();

        let iso = policy.effective_isolation_summary();
        let isolation_tier = iso.isolation_tier;

        let mut env_pairs: Vec<(String, String)> = vec![
            ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
            ("HERMES_PLUGIN_WORK_DIR".to_string(), work_dir.to_string_lossy().to_string()),
            ("TEMP".to_string(), work_tmp.to_string_lossy().to_string()),
            ("TMP".to_string(), work_tmp.to_string_lossy().to_string()),
            ("TMPDIR".to_string(), work_tmp.to_string_lossy().to_string()),
        ];
        if !cfg!(windows) {
            env_pairs.push(("HOME".to_string(), work_dir.to_string_lossy().to_string()));
        }
        if !caller_sets_hermes_home {
            env_pairs.push(("HERMES_HOME".to_string(), work_dir.to_string_lossy().to_string()));
        }
        for (key, value) in envs {
            if !is_blocked_plugin_override_env(key) {
                env_pairs.push((key.clone(), value.clone()));
            }
        }
        if policy.enabled {
            env_pairs.extend([
                ("HERMES_PLUGIN_SANDBOX_ACTIVE".to_string(), "1".to_string()),
                (
                    "HERMES_PLUGIN_SANDBOX_ALLOW_NETWORK".to_string(),
                    if policy.allow_network { "1" } else { "0" }.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_ALLOW_SUBPROCESS".to_string(),
                    if policy.allow_subprocess { "1" } else { "0" }.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_ALLOW_NATIVE_EXT".to_string(),
                    if policy.allow_native_ext { "1" } else { "0" }.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_ISOLATION_TIER".to_string(),
                    isolation_tier.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_NETWORK_TIER".to_string(),
                    iso.network_isolation_tier.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_OS_NET_ENFORCED".to_string(),
                    if iso.os_network_enforced { "1" } else { "0" }.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_TRUST_LEVEL".to_string(),
                    policy.trust_level.as_str().to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_RESTRICTED_TOKEN".to_string(),
                    if iso.restricted_token_applied { "1" } else { "0" }.to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_WORK_DIR".to_string(),
                    work_dir.to_string_lossy().to_string(),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_ALLOWED_RO".to_string(),
                    join_path_list(&allowed_ro),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_EXTRA_RW".to_string(),
                    join_path_list(&policy.extra_rw_dirs),
                ),
                (
                    "HERMES_PLUGIN_SANDBOX_DENIED_ROOTS".to_string(),
                    join_path_list(&denied_roots),
                ),
            ]);
        }

        // RH-A03 + RH43-03 (Windows): Spawn ALL sandboxed Python plugins strictly zero-race via
        // `CREATE_SUSPENDED` → `ChildJobGuard::try_new` → `assign_handle` → `ResumeThread`
        // (under `Os` + `use_windows_restricted_token=true` with a real Win32 Restricted Token).
        #[cfg(windows)]
        if policy.enabled {
            let use_restricted =
                matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os)
                    && policy.use_windows_restricted_token;
            let (prog, spawn_args) =
                if !matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os) {
                    let Some((wprog, wargs)) = wrap_plugin_command_for_backend(
                        &policy.backend,
                        interpreter,
                        &shim,
                        plugin_dir,
                        &work_dir,
                        &allowed_ro,
                        policy.allow_network,
                        policy.max_memory_mb,
                        policy.max_processes,
                    ) else {
                        bail!(
                            "Fail-Closed (RH-002): Plugin-Sandbox-Backend {:?} konnte nicht konfiguriert werden",
                            policy.backend
                        );
                    };
                    (wprog, wargs)
                } else {
                    (
                        interpreter.to_string_lossy().to_string(),
                        vec![shim.to_string_lossy().to_string()],
                    )
                };
            let limits = hermes_tools::sandbox::SandboxLimits {
                max_memory_mb: policy.max_memory_mb,
                max_processes: policy.max_processes,
                sandbox_mode: if matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os)
                {
                    Some("project".to_string())
                } else {
                    None
                },
                project_dir: Some(work_dir.clone()),
                allow_network: policy.allow_network,
                windows_restricted_token: use_restricted,
                ..Default::default()
            };
            let stderr_mode = if debug_stderr {
                hermes_tools::sandbox::win_restricted_token::StderrMode::Inherit
            } else {
                hermes_tools::sandbox::win_restricted_token::StderrMode::Null
            };
            let mut schild = hermes_tools::sandbox::win_restricted_token::spawn_in_job_suspended(
                &prog,
                &spawn_args,
                Some(&work_dir),
                &env_pairs,
                true,
                stderr_mode,
                &limits,
                use_restricted,
                false,
            )
            .with_context(|| {
                format!(
                    "Fail-Closed (RH-A03/RH43-03): failed to spawn suspended Python bridge: {}",
                    interpreter.display()
                )
            })?;
            let child_pid = Some(schild.pid);
            let stdin_std = schild.stdin.take().context("suspended bridge stdin missing")?;
            let stdout_std = schild.stdout.take().context("suspended bridge stdout missing")?;
            let admin_sid_disabled = schild
                .restricted_token_report
                .as_ref()
                .is_some_and(|r| r.admin_sid_disabled);
            let privileges_before = schild
                .restricted_token_report
                .as_ref()
                .map_or(0, |r| r.privilege_count_before);
            let privileges_after = schild
                .restricted_token_report
                .as_ref()
                .map_or(0, |r| r.privilege_count_after);
            tracing::info!(
                target: "hermes_plugins.sandbox",
                pid = ?child_pid,
                backend = ?policy.backend,
                isolation_tier,
                restricted_token = use_restricted,
                admin_sid_disabled,
                privileges_before,
                privileges_after,
                allow_network = policy.allow_network,
                allow_subprocess = policy.allow_subprocess,
                allow_native_ext = policy.allow_native_ext,
                work_dir = %work_dir.display(),
                "Spawned Windows zero-race suspended Python plugin bridge"
            );
            return Ok(Self {
                child: None,
                suspended_child: Some(schild),
                child_pid,
                stdin: Some(ShimStdin::RestrictedPipe(tokio::fs::File::from_std(stdin_std))),
                reader: tokio::io::BufReader::new(ShimStdout::RestrictedPipe(
                    tokio::fs::File::from_std(stdout_std),
                )),
                next_id: 1,
                info: Value::Null,
                dead_reason: None,
                job_guard: None,
                ephemeral_work_dir,
            });
        }

        let mut cmd = if policy.enabled
            && !matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os)
        {
            let Some((prog, args)) = wrap_plugin_command_for_backend(
                &policy.backend,
                interpreter,
                &shim,
                plugin_dir,
                &work_dir,
                &allowed_ro,
                policy.allow_network,
                policy.max_memory_mb,
                policy.max_processes,
            ) else {
                bail!(
                    "Fail-Closed (RH-002): Plugin-Sandbox-Backend {:?} konnte nicht konfiguriert werden",
                    policy.backend
                );
            };
            let mut c = Command::new(prog);
            c.args(args);
            c
        } else {
            let mut c = Command::new(interpreter);
            c.arg(&shim);
            c
        };

        let stderr_cfg = if debug_stderr {
            Stdio::inherit()
        } else {
            Stdio::null()
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr_cfg)
            .current_dir(&work_dir);
        sanitize_plugin_child_env(&mut cmd);

        for (k, v) in &env_pairs {
            cmd.env(k, v);
        }

        // Apply OS-level sandbox before spawn (Unix: setpgid + RLIMIT_AS + RLIMIT_NPROC + Linux
        // Landlock FS with minimal /dev nodes + ABI v4 TCP; Windows: fail-closed ChildJobGuard).
        let mut job_guard = None;
        if policy.enabled && matches!(policy.backend, hermes_tools::sandbox::SandboxBackend::Os) {
            #[cfg(unix)]
            {
                let mut linux_ro = allowed_ro.clone();
                for sys_path in hermes_tools::sandbox::MINIMAL_LINUX_LANDLOCK_RO_PATHS {
                    let p = PathBuf::from(sys_path);
                    if p.exists() && !linux_ro.contains(&p) {
                        linux_ro.push(p);
                    }
                }
                if policy.allow_network {
                    let resolv = PathBuf::from("/etc/resolv.conf");
                    if resolv.exists() && !linux_ro.contains(&resolv) {
                        linux_ro.push(resolv);
                    }
                }
                // RH-A05: Nur minimale Geräteknoten (/dev/null, /dev/zero, /dev/urandom, /dev/random)
                // statt pauschaler Freigabe von `/dev`.
                let mut linux_rw = rw_dirs.clone();
                for dev_file in hermes_tools::sandbox::MINIMAL_LINUX_RW_DEV_FILES {
                    let p = PathBuf::from(dev_file);
                    if p.exists() && !linux_rw.contains(&p) {
                        linux_rw.push(p);
                    }
                }
                hermes_tools::sandbox::configure_unix_custom_sandbox_with_limits(
                    &mut cmd,
                    policy.max_memory_mb,
                    policy.max_processes,
                    &linux_rw,
                    &linux_ro,
                    !policy.allow_network,
                );
            }
            let limits = hermes_tools::sandbox::SandboxLimits {
                max_memory_mb: policy.max_memory_mb,
                max_processes: policy.max_processes,
                sandbox_mode: Some("project".to_string()),
                project_dir: Some(work_dir.clone()),
                allow_network: policy.allow_network,
                ..Default::default()
            };
            job_guard = Some(
                hermes_tools::sandbox::ChildJobGuard::try_new(&limits)
                    .context("Fail-Closed (RH-A02): Plugin ChildJobGuard konnte nicht erstellt werden")?,
            );
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Python bridge: {}", interpreter.display()))?;
        let child_pid = child.id();
        #[cfg(not(windows))]
        if let (Some(g), Some(pid)) = (job_guard.as_mut(), child_pid) {
            let _ = g.assign_pid(pid);
        }

        tracing::info!(
            target: "hermes_plugins.sandbox",
            pid = ?child_pid,
            backend = ?policy.backend,
            isolation_tier,
            sandbox_enabled = policy.enabled,
            allow_network = policy.allow_network,
            allow_subprocess = policy.allow_subprocess,
            allow_native_ext = policy.allow_native_ext,
            max_memory_mb = ?policy.max_memory_mb,
            max_processes = ?policy.max_processes,
            work_dir = %work_dir.display(),
            "Spawned sandboxed Python plugin bridge"
        );

        let stdin = child.stdin.take().context("bridge stdin not piped")?;
        let stdout = child.stdout.take().context("bridge stdout not piped")?;
        Ok(Self {
            child: Some(child),
            #[cfg(windows)]
            suspended_child: None,
            child_pid,
            stdin: Some(ShimStdin::Child(stdin)),
            reader: tokio::io::BufReader::new(ShimStdout::Child(stdout)),
            next_id: 1,
            info: Value::Null,
            dead_reason: None,
            job_guard,
            ephemeral_work_dir,
        })
    }

    /// True while the process has not been observed to die (updated on pipe I/O).
    pub fn is_alive(&self) -> bool {
        self.dead_reason.is_none()
    }

    /// The `load` handshake info for the currently loaded plugin.
    pub fn info(&self) -> &Value {
        &self.info
    }

    /// Store the `load` handshake result (called once by [`PluginRuntime::spawn`]).
    pub fn set_info(&mut self, value: Value) {
        self.info = value;
    }

    /// Send one request and wait for its response within `timeout`.
    pub async fn request(
        &mut self,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> RuntimeResult<Value> {
        if let Some(reason) = &self.dead_reason {
            return Err(BridgeError::Crashed {
                reason: reason.clone(),
            });
        }
        let id = self.next_id;
        self.next_id += 1;
        let line = format!(
            "{}\n",
            json!({ "id": id, "method": method, "params": params })
        );

        {
            let stdin = match self.stdin.as_mut() {
                Some(stdin) => stdin,
                None => return Err(BridgeError::Protocol("bridge stdin unavailable".into())),
            };
            if let Err(err) = stdin.write_all(line.as_bytes()).await {
                self.mark_dead(&format!("stdin write failed: {err}"));
                return Err(BridgeError::Crashed {
                    reason: format!("stdin write failed: {err}"),
                });
            }
            if let Err(err) = stdin.flush().await {
                self.mark_dead(&format!("stdin flush failed: {err}"));
                return Err(BridgeError::Crashed {
                    reason: format!("stdin flush failed: {err}"),
                });
            }
        }

        match tokio::time::timeout(timeout, self.read_response(id, method)).await {
            Ok(result) => result,
            // A timed-out call desyncs the request/response pairing; mark dead so callers respawn.
            Err(_) => {
                self.mark_dead(&format!("request '{method}' timed out"));
                Err(BridgeError::Timeout {
                    method: method.to_string(),
                    secs: timeout.as_secs(),
                })
            }
        }
    }

    /// Read lines until the response tagged with `expected_id` arrives; stale responses are
    /// skipped. EOF marks the bridge dead (with the child's exit status when available).
    async fn read_response(&mut self, expected_id: u64, method: &str) -> RuntimeResult<Value> {
        loop {
            use tokio::io::AsyncReadExt;
            let mut raw = Vec::new();
            let read_res = (&mut self.reader)
                .take((MAX_BRIDGE_RESPONSE_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw)
                .await;
            if raw.len() > MAX_BRIDGE_RESPONSE_LINE_BYTES {
                self.mark_dead("bridge response exceeded 16 MiB line limit");
                return Err(BridgeError::Protocol(
                    "bridge response exceeded 16 MiB line limit".into(),
                ));
            }
            let line = String::from_utf8_lossy(&raw).into_owned();
            match read_res {
                Ok(0) => {
                    // stdout is only closed when the child exits (or detaches); wait briefly for
                    // the real exit status so crashes report it instead of a bare "stdout closed".
                    let mut detail = "stdout closed".to_string();
                    if let Some(child) = self.child.as_mut()
                        && let Ok(Ok(status)) =
                            tokio::time::timeout(Duration::from_secs(2), child.wait()).await
                    {
                        detail = match status.code() {
                            // Normalize across platforms (tokio prints "exit code: N" on Windows).
                            Some(code) => format!("exit status {code}"),
                            None => format!("terminated by signal ({status})"),
                        };
                    }
                    #[cfg(windows)]
                    if let Some(ref rchild) = self.suspended_child
                        && let Some(code) = rchild.wait_exit_code(2000)
                    {
                        detail = format!("exit status {code}");
                    }
                    self.mark_dead(&detail);
                    return Err(BridgeError::Crashed { reason: detail });
                }
                Ok(_) => {}
                Err(err) => {
                    self.mark_dead(&format!("stdout read failed: {err}"));
                    return Err(BridgeError::Crashed {
                        reason: format!("stdout read failed: {err}"),
                    });
                }
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|err| BridgeError::Protocol(format!("bridge sent invalid JSON: {err}")))?;
            if value.get("id").and_then(Value::as_u64) != Some(expected_id) {
                continue; // stale response from a previously timed-out request — skip it
            }
            let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if !ok {
                let message = value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("<keine Fehlermeldung>")
                    .to_string();
                return Err(BridgeError::PluginError {
                    kind: method.to_string(),
                    message,
                });
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn mark_dead(&mut self, reason: &str) {
        if self.dead_reason.is_none() {
            tracing::warn!(target: "hermes_plugins.runtime", "Bridge-Prozess beendet: {reason}");
            self.dead_reason = Some(reason.to_string());
        }
        self.stdin = None;
        if let Some(pid) = self.child_pid {
            let _ = hermes_tools::sandbox::kill_process_group(pid);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
        #[cfg(windows)]
        {
            if let Some(rchild) = self.suspended_child.take() {
                rchild.terminate();
                drop(rchild);
            }
        }
        self.job_guard = None;
    }
}

impl Drop for ShimClient {
    fn drop(&mut self) {
        self.stdin = None;
        if let Some(pid) = self.child_pid {
            let _ = hermes_tools::sandbox::kill_process_group(pid);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
        #[cfg(windows)]
        {
            if let Some(rchild) = self.suspended_child.take() {
                rchild.terminate();
                drop(rchild);
            }
        }
        self.job_guard = None;
        if let Some(ref eph) = self.ephemeral_work_dir {
            let _ = std::fs::remove_dir_all(eph);
        }
    }
}

/// A running plugin: one OS process speaking the shim protocol. Cheaply cloneable handle; all
/// calls serialize on an internal mutex (one in-flight request per plugin, like upstream's
/// per-provider instance).
#[derive(Clone)]
pub struct PluginRuntime {
    inner: Arc<Mutex<ShimClient>>,
    config: ShimConfig,
}

impl PluginRuntime {
    /// Spawn the process and complete the `load` handshake (imports the plugin for its kind).
    pub async fn spawn(config: &ShimConfig) -> Result<Self> {
        let interpreter = resolve_interpreter(&config.interpreter)?;
        let effective_policy = config
            .sandbox
            .resolve_for_plugin(&config.plugin_dir, &config.kind);
        let mut client = ShimClient::spawn_process_with_policy(
            &interpreter,
            &config.envs,
            Some(&config.plugin_dir),
            &config.extra_sys_path,
            &effective_policy,
        )
        .await?;

        let params = json!({
            "plugin_dir": config.plugin_dir.to_string_lossy(),
            "kind": config.kind,
            "module_name": config.module_name,
            "extra_sys_path": config.extra_sys_path.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        });
        let info = client
            .request("load", &params, config.handshake_timeout)
            .await
            .map_err(|err| anyhow!(err.to_string()))?;
        client.set_info(info);

        Ok(Self {
            inner: Arc::new(Mutex::new(client)),
            config: config.clone(),
        })
    }

    /// The `load` handshake info (name, hooks/tools/profiles per kind).
    pub async fn info(&self) -> Value {
        self.inner.lock().await.info().clone()
    }

    /// True while the process has not been observed to die.
    pub async fn is_alive(&self) -> bool {
        self.inner.lock().await.is_alive()
    }

    /// Call a registered hook (general plugins) or an instance lifecycle method (provider kinds).
    pub async fn call_hook(&self, name: &str, payload: &Value) -> RuntimeResult<Value> {
        let params = json!({ "name": name, "payload": payload });
        self.request("call_hook", &params).await
    }

    /// List the plugin's tools (registered tool names for general plugins; `get_tool_schemas()`
    /// for memory providers; empty otherwise).
    pub async fn list_tools(&self) -> RuntimeResult<Vec<Value>> {
        let result = self.request("list_tools", &json!({})).await?;
        Ok(result.as_array().cloned().unwrap_or_default())
    }

    /// Call a tool: registered handler (general), `handle_tool_call` (memory providers) or the
    /// named instance method (image-gen / delegation / context-engine).
    pub async fn call_tool(&self, name: &str, args: &Value) -> RuntimeResult<Value> {
        let params = json!({ "name": name, "args": args });
        self.request("call_tool", &params).await
    }

    /// The `capabilities` surface: load info + python version, plugin dir and kind.
    pub async fn capabilities(&self) -> RuntimeResult<Value> {
        self.request("capabilities", &json!({})).await
    }

    /// Unload the plugin in-process (drops module/instance state); the process stays alive for
    /// a subsequent `load`. Dropping the runtime kills the process outright.
    pub async fn unload(&self) -> RuntimeResult<()> {
        self.request("unload", &json!({})).await?;
        Ok(())
    }

    /// The config this runtime was spawned with (used for respawns).
    pub fn config(&self) -> &ShimConfig {
        &self.config
    }

    async fn request(&self, method: &str, params: &Value) -> RuntimeResult<Value> {
        let mut client = self.inner.lock().await;
        client
            .request(method, params, self.config.call_timeout)
            .await
    }
}

/// Manager for many concurrently running plugins. One OS process per plugin — isolation is the
/// operating system's, so two plugins can never share Python state or crash each other.
#[derive(Clone)]
pub struct PluginManager {
    runtimes: Arc<Mutex<HashMap<String, PluginRuntime>>>,
    respawns_used: Arc<Mutex<HashMap<String, u32>>>,
    /// How many times a crashed plugin may be respawned automatically (default 1).
    pub max_respawns: u32,
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginManager {
    /// New manager with the default restart policy (one automatic respawn per plugin).
    pub fn new() -> Self {
        Self::with_max_respawns(1)
    }

    /// New manager with an explicit restart budget (`0` = never auto-respawn).
    pub fn with_max_respawns(max_respawns: u32) -> Self {
        Self {
            runtimes: Arc::new(Mutex::new(HashMap::new())),
            respawns_used: Arc::new(Mutex::new(HashMap::new())),
            max_respawns,
        }
    }

    /// Spawn a plugin process and complete its load handshake. Fails if the name is already running.
    pub async fn spawn_plugin(&self, name: &str, config: ShimConfig) -> Result<()> {
        if self.runtimes.lock().await.contains_key(name) {
            bail!("Plugin '{name}' läuft bereits");
        }
        let runtime = PluginRuntime::spawn(&config).await?;
        let mut runtimes = self.runtimes.lock().await;
        if runtimes.contains_key(name) {
            drop(runtimes);
            drop(runtime);
            bail!("Plugin '{name}' läuft bereits");
        }
        runtimes.insert(name.to_string(), runtime);
        Ok(())
    }

    /// Handle for a running plugin (cloned; cheap).
    pub async fn get(&self, name: &str) -> RuntimeResult<PluginRuntime> {
        self.runtimes
            .lock()
            .await
            .get(name)
            .cloned()
            .ok_or_else(|| BridgeError::NotFound(name.to_string()))
    }

    /// Names of all running plugins (sorted for determinism).
    pub async fn list_plugins(&self) -> Vec<String> {
        let mut names: Vec<String> = self.runtimes.lock().await.keys().cloned().collect();
        names.sort();
        names
    }

    /// Call a hook on a running plugin, auto-respawning once (per the restart budget) if it crashed.
    pub async fn call_hook(
        &self,
        plugin: &str,
        hook: &str,
        payload: &Value,
    ) -> RuntimeResult<Value> {
        let runtime = self.get(plugin).await?;
        match runtime.call_hook(hook, payload).await {
            Ok(value) => Ok(value),
            Err(err @ BridgeError::Crashed { .. }) | Err(err @ BridgeError::Timeout { .. }) => {
                if self.try_respawn(plugin).await? {
                    let fresh = self.get(plugin).await?;
                    return fresh.call_hook(hook, payload).await;
                }
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Call a tool on a running plugin (same restart policy as [`Self::call_hook`]).
    pub async fn call_tool(&self, plugin: &str, name: &str, args: &Value) -> RuntimeResult<Value> {
        let runtime = self.get(plugin).await?;
        match runtime.call_tool(name, args).await {
            Ok(value) => Ok(value),
            Err(err @ BridgeError::Crashed { .. }) | Err(err @ BridgeError::Timeout { .. }) => {
                if self.try_respawn(plugin).await? {
                    let fresh = self.get(plugin).await?;
                    return fresh.call_tool(name, args).await;
                }
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Unload the plugin in-process (state cleared, process kept).
    pub async fn unload_plugin(&self, name: &str) -> RuntimeResult<()> {
        let runtime = self.get(name).await?;
        runtime.unload().await
    }

    /// Stop a plugin's process and forget it.
    pub async fn remove_plugin(&self, name: &str) -> bool {
        self.runtimes.lock().await.remove(name).is_some()
    }

    /// Respawn a crashed plugin if its restart budget allows; returns whether a fresh runtime is now running.
    async fn try_respawn(&self, name: &str) -> RuntimeResult<bool> {
        let config = match self
            .runtimes
            .lock()
            .await
            .get(name)
            .map(|rt| rt.config().clone())
        {
            Some(config) => config,
            None => return Ok(false),
        };
        let mut used = self.respawns_used.lock().await;
        let count = used.entry(name.to_string()).or_insert(0);
        if *count >= self.max_respawns {
            return Ok(false);
        }
        *count += 1;

        tracing::info!(target: "hermes_plugins.runtime", plugin = name, respawn = *count, max = self.max_respawns, "Plugin-Prozess wird neu gestartet");
        let runtime = match PluginRuntime::spawn(&config).await {
            Ok(runtime) => runtime,
            Err(err) => {
                return Err(BridgeError::Crashed {
                    reason: format!("respawn failed: {err}"),
                });
            }
        };
        self.runtimes.lock().await.insert(name.to_string(), runtime);
        Ok(true)
    }
}

/// Repository root, two levels above this crate's manifest dir.
fn repo_root() -> Option<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(|path| path.to_path_buf())
}

/// Resolve the Python interpreter: explicit config first, then `RUSTY_HERMES_PYTHON`, then the
/// newest vendored `tools/python-*/python.exe` (or `python3`) — same resolution as the spike.
pub fn resolve_interpreter(explicit: &Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit
        && path.is_file()
    {
        return Ok(path.clone());
    }
    if let Some(path) = explicit {
        bail!("Interpreter ist keine Datei: {}", path.display());
    }

    if let Ok(path) = std::env::var("RUSTY_HERMES_PYTHON") {
        let candidate = PathBuf::from(&path);
        if candidate.is_file() {
            return Ok(candidate);
        }
        bail!("RUSTY_HERMES_PYTHON ist keine Datei: {path}");
    }

    if let Some(root) = repo_root() {
        let tools_dir = root.join("tools");
        if let Ok(entries) = std::fs::read_dir(&tools_dir) {
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_dir()
                        && path
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with("python-"))
                })
                .map(|dir| {
                    dir.join(if cfg!(windows) {
                        "python.exe"
                    } else {
                        "python3"
                    })
                })
                .filter(|path| path.is_file())
                .collect();
            if !candidates.is_empty() {
                candidates.sort();
                return Ok(candidates.pop().expect("candidates non-empty"));
            }
        }
    }

    if let Some(sys_py) = probe_system_python_on_path() {
        return Ok(sys_py);
    }

    bail!("Kein Python-Interpreter gefunden (weder vendoriertes tools/python-* noch System-Python im PATH)")
}

/// Scans `PATH` for a runnable system Python executable without spawning subprocesses
/// (skips 0-byte Microsoft Store `WindowsApps` reparse stubs).
pub fn probe_system_python_on_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let names: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe", "py.exe"]
    } else {
        &["python3", "python"]
    };
    for dir in std::env::split_paths(&path_var) {
        for exe in names {
            let candidate = dir.join(exe);
            if candidate.is_file()
                && let Ok(meta) = std::fs::metadata(&candidate)
                && meta.len() > 0
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Returns `true` when either vendored or system Python is available for legacy plugin bridges.
pub fn system_python_available() -> bool {
    resolve_interpreter(&None).is_ok()
}

/// The live upstream hermes-agent checkout (read-only reference for contract modules and the
/// `plugins/platforms/*` adapter dirs). Resolution: `HERMES_AGENT_ROOT` first, then the default
/// install locations — same rule as the WP-2.2 real-plugin E2E tests.
pub fn upstream_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("HERMES_AGENT_ROOT") {
        let path = PathBuf::from(&path);
        if path.join("agent").is_dir() && path.join("plugins").is_dir() {
            return Some(path);
        }
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    [
        Path::new(&home)
            .join("AppData")
            .join("Local")
            .join("hermes")
            .join("hermes-agent"),
        Path::new(&home).join(".hermes").join("hermes-agent"),
    ]
    .into_iter()
    .find(|candidate| candidate.join("agent").is_dir() && candidate.join("plugins").is_dir())
}

/// The shared test venv Python (`tests/data/.venv-plugins`) when it exists and carries the
/// platform-adapter dependencies (aiohttp + httpx); `None` otherwise so callers fall back to
/// [`resolve_interpreter`] (vendored CPython — missing third-party deps then auto-stub).
pub fn plugins_venv_python() -> Option<PathBuf> {
    let venv = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(".venv-plugins");
    [
        venv.join("Scripts").join("python.exe"),
        venv.join("bin").join("python"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file() && python_imports_ok(candidate, &["aiohttp", "httpx"]))
}

fn python_imports_ok(python: &Path, modules: &[&str]) -> bool {
    let code = format!("import {}", modules.join(", "));
    std::process::Command::new(python)
        .arg("-c")
        .arg(&code)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shim_script_exists() {
        assert!(
            Path::new(SHIM_PATH).is_file(),
            "Bridge-Shim fehlt: {SHIM_PATH}"
        );
    }

    #[test]
    fn resolve_interpreter_finds_vendored_python() {
        let python = resolve_interpreter(&None).expect("vendored Python");
        assert!(python.is_file());
    }

    #[test]
    fn config_builder_chains() {
        let config = ShimConfig::new("/tmp/plugin", "general")
            .with_env("K", "V")
            .with_extra_sys_path("/tmp/extra")
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(7));
        assert_eq!(config.kind, "general");
        assert_eq!(config.envs, vec![("K".to_string(), "V".to_string())]);
        assert_eq!(config.extra_sys_path.len(), 1);
        assert_eq!(config.handshake_timeout, Duration::from_secs(5));
        assert_eq!(config.call_timeout, Duration::from_secs(7));
    }

    #[test]
    fn bridge_error_display_shapes() {
        let err = BridgeError::Crashed {
            reason: "exit status 3".into(),
        };
        assert!(err.to_string().contains("died"));
        let err = BridgeError::Timeout {
            method: "call_hook".into(),
            secs: 5,
        };
        assert!(err.to_string().contains("timed out"));
        let err = BridgeError::PluginError {
            kind: "load".into(),
            message: "boom".into(),
        };
        assert!(err.to_string().contains("[load]"));
    }

    #[test]
    fn sensitive_plugin_env_vars_are_identified() {
        for key in [
            "HERMES_GATEWAY_TOKEN",
            "HERMES_MASTER_KEY",
            "OPENAI_API_KEY",
            "DB_PASSWORD",
            "SMTP_PASS",
            "DATABASE_URL",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AWS_SECRET_ACCESS_KEY",
            "AZURE_CLIENT_SECRET",
            "SSH_PRIVATE_KEY",
        ] {
            assert!(is_sensitive_plugin_env(key), "should strip {key}");
        }
        for safe in ["PATH", "HOME", "USERPROFILE", "LANG", "HERMES_HOME"] {
            assert!(!is_sensitive_plugin_env(safe), "should preserve {safe}");
        }
    }

    #[test]
    fn bridge_shim_prepare_sys_path_bounds_ancestor_walk_and_never_exposes_roots_or_tmp() {
        let Ok(python) = resolve_interpreter(&None) else {
            return; // skip only if no Python interpreter is available in minimal CI
        };
        let tmp = tempfile::tempdir().unwrap();
        let pkg_root = tmp.path().join("workspace_root");
        let adapter_dir = pkg_root.join("plugins").join("platforms").join("slack");
        std::fs::create_dir_all(&adapter_dir).unwrap();

        let py_code = r#"
import importlib.util, json, os, sys, tempfile
spec = importlib.util.spec_from_file_location("bridge_shim", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
before = list(sys.path)
mod._prepare_sys_path(sys.argv[2], [], True)
added_adapter = sys.path[len(before):]
sys.path[:] = before
# Direct child of system tempdir: tempdir itself MUST NOT be added!
tmp_child = os.path.join(tempfile.gettempdir(), "isolated_plugin_test")
mod._prepare_sys_path(tmp_child, [], False)
added_general = sys.path[len(before):]
sys.path[:] = before
print(json.dumps({"adapter": added_adapter, "general": added_general, "tmp": os.path.realpath(tempfile.gettempdir())}))
"#;
        let out = std::process::Command::new(&python)
            .args([
                "-c",
                py_code,
                SHIM_PATH,
                &adapter_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn python for shim test");
        assert!(
            out.status.success(),
            "python shim test failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        let adapter_paths: Vec<String> = parsed["adapter"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let tmp_real = parsed["tmp"].as_str().unwrap();

        // Must expose `<pkg_root>/plugins` and `<pkg_root>`, skip `platforms`, and NEVER climb to `tmp.path()`, system temp, or `/` / `C:\`!
        assert!(adapter_paths.iter().any(|p| p.ends_with("workspace_root")));
        assert!(adapter_paths.iter().any(|p| p.ends_with("plugins")));
        assert!(!adapter_paths.iter().any(|p| p.ends_with("platforms")));
        assert!(
            !adapter_paths.iter().any(|p| p == tmp.path().to_string_lossy().as_ref()),
            "must stop at parent of plugins, got: {adapter_paths:?}"
        );
        assert!(
            !adapter_paths.iter().any(|p| p == "/" || p.ends_with(":\\") || p == tmp_real),
            "must never expose filesystem or temp root: {adapter_paths:?}"
        );

        let general_paths: Vec<String> = parsed["general"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(
            !general_paths.iter().any(|p| os_path_eq(p, tmp_real)),
            "general plugin directly under tempdir must not add tempdir to sys.path: {general_paths:?}"
        );
    }

    fn os_path_eq(a: &str, b: &str) -> bool {
        let na = a.trim_end_matches(['/', '\\']);
        let nb = b.trim_end_matches(['/', '\\']);
        if cfg!(windows) {
            na.eq_ignore_ascii_case(nb)
        } else {
            na == nb
        }
    }

    #[test]
    fn rh43_01_plugin_bwrap_never_binds_host_root_and_binds_shim_explicitly() {
        use hermes_tools::sandbox::SandboxBackend;
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("my_plugin");
        let work_dir = tmp.path().join("work");
        let shim = tmp.path().join("bridge_shim.py");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(&shim, "# shim").unwrap();

        let (bin, args) = wrap_plugin_command_for_backend(
            &SandboxBackend::Bwrap,
            Path::new("/usr/bin/python3"),
            &shim,
            Some(&plugin_dir),
            &work_dir,
            &[],
            false,
            Some(512),
            Some(16),
        )
        .expect("bwrap wrapper");
        assert_eq!(bin, "bwrap");
        assert!(
            !args
                .windows(3)
                .any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try") && w[1] == "/"),
            "RH43-01: Plugin bwrap must NEVER bind host root `/`: {args:?}"
        );
        for forbidden in ["/mnt", "/media", "/run", "/var", "/opt", "/etc/resolv.conf"] {
            assert!(
                !args.iter().any(|a| a == forbidden),
                "RH43-01: Plugin bwrap must not expose {forbidden}: {args:?}"
            );
        }
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind" && w[1].ends_with("bridge_shim.py")),
            "Plugin bwrap must explicitly ro-bind bridge_shim.py: {args:?}"
        );
        assert!(
            args.windows(2).any(|w| w[0] == "--ro-bind" && w[1].ends_with("my_plugin")),
            "Plugin bwrap must explicitly ro-bind plugin_dir: {args:?}"
        );

        #[cfg(windows)]
        {
            let (wbin, wargs) = wrap_plugin_command_for_backend(
                &SandboxBackend::WslBwrap,
                Path::new("python3"),
                &shim,
                Some(&plugin_dir),
                &work_dir,
                &[],
                false,
                Some(512),
                Some(16),
            )
            .expect("wsl_bwrap wrapper");
            assert_eq!(wbin, "wsl.exe");
            assert!(
                !wargs
                    .windows(3)
                    .any(|w| (w[0] == "--ro-bind" || w[0] == "--ro-bind-try") && w[1] == "/"),
                "RH43-01: Plugin wsl_bwrap must NEVER bind host root `/`: {wargs:?}"
            );
            assert!(
                wargs.windows(2).any(|w| w[0] == "--ro-bind" && w[1].ends_with("bridge_shim.py")),
                "Plugin wsl_bwrap must explicitly ro-bind bridge_shim.py: {wargs:?}"
            );
            assert!(
                wargs.windows(2).any(|w| w[0] == "--ro-bind" && w[1].ends_with("my_plugin")),
                "Plugin wsl_bwrap must explicitly ro-bind plugin_dir: {wargs:?}"
            );
        }
    }
}
