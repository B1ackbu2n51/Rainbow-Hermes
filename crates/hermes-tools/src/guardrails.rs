//! WP-0.1 Part B: Guardrails — config-gesteuerte Sicherheitsregeln für die Tool-Ausführung.
//!
//! Konsumiert die Permissions-/Security-/Browser-Einstellungen der Desktop-UI, die zuvor nur
//! persistiert, aber nie gelesen wurden (Belege: old_dont_use/_audit/parity-report.md §2.3). Alle Regeln sind
//! pro Agent-Lauf aus der Config-Map aufgebaut (`GuardrailConfig::from_configs`) und werden in
//! `hermes-agent::execute_tool` angewendet:
//! - `prevent_destructive`: destruktive Terminal-Patterns werden hart blockiert (statt nur prompted)
//! - `command_allowlist`: erlaubte Befehle laufen ohne Freigabe
//! - `blocked_paths` / `sandbox_mode`: Pfad-Guards für Datei-Tools und Terminal
//! - `redact_secrets` / `redact_passwords`: Maskierung von Keys/Passwörtern in Tool-Outputs
//! - `output_clip_chars`: Zeichen-Limit zusätzlich zum Byte-Limit
//! - URL-Guards: private/LAN/Localhost-Zugriffe + Domain-Whitelist für Web-Tools

use std::collections::HashMap;

/// Eingebaute Standard-Blockliste für sensible Pfade (SSH, AWS, GPG, `.env`, Browser-Profile,
/// Windows DPAPI/Credential-Manager, Hermes-Vault). Wird automatisch mit `permissions.blocked_paths`
/// zusammengeführt (nur abschaltbar via `HERMES_ALLOW_DISABLE_DEFAULT_BLOCKED_PATHS=1` +
/// `permissions.disable_default_blocked_paths=true`).
pub const DEFAULT_BLOCKED_PATHS: &[&str] = &[
    ".ssh",
    r".ssh\*",
    r"*\.ssh",
    r"*\.ssh\*",
    ".aws",
    r".aws\*",
    r"*\.aws",
    r"*\.aws\*",
    ".gnupg",
    r".gnupg\*",
    r"*\.gnupg",
    r"*\.gnupg\*",
    ".env",
    r"*\.env",
    "*.env",
    ".env.*",
    r"*\.env.*",
    "*.env.*",
    ".master.key",
    r"*\.master.key",
    "master.key",
    r"*\master.key",
    r"*\rusty-hermes-keystore*",
    r"*\.rusty-hermes-keystore*",
    "hermes.db",
    "hermes.db-*",
    "hermes.db.*",
    r"*\hermes.db",
    r"*\hermes.db-*",
    r"*\hermes.db.*",
    "hermes_desktop_fallback.db*",
    r"*\hermes_desktop_fallback.db*",
    "auth.json",
    r"*\auth.json",
    "mcp.json",
    r"*\mcp.json",
    "*/mcp.json",
    r"*\mcp-tokens*",
    "*/mcp-tokens*",
    r"*\AppData\Local\Google\Chrome\User Data*",
    r"*\AppData\Local\Microsoft\Edge\User Data*",
    r"*\AppData\Roaming\Mozilla\Firefox\Profiles*",
    r"*\AppData\Local\BraveSoftware\Brave-Browser\User Data*",
    r"*\AppData\Roaming\Microsoft\Credentials*",
    r"*\AppData\Local\Microsoft\Credentials*",
    r"*\AppData\Roaming\Microsoft\Protect*",
    r"*\AppData\Local\Microsoft\Vault*",
    r"*\Windows\System32\config*",
    "/etc/shadow",
    r"*\rusty-hermes\vault*",
    r"*\.hermes\vault*",
    r"*\rusty-hermes\auth.json",
    r"*\.hermes\auth.json",
    r"*\.config\google-chrome*",
    r"*\.config\chromium*",
    r"*\.config\BraveSoftware*",
    r"*\.mozilla\firefox*",
    r"*\.local\share\keyrings*",
    r"*\Library\Keychains*",
    r"*\Library\Application Support\Google\Chrome*",
    ".kube",
    r".kube\*",
    r"*\.kube",
    r"*\.kube\*",
    ".docker",
    r".docker\*",
    r"*\.docker",
    r"*\.docker\*",
    r"*\.docker\config.json",
    ".git-credentials",
    r"*\.git-credentials",
    ".netrc",
    r"*\.netrc",
    ".npmrc",
    r"*\.npmrc",
    ".pypirc",
    r"*\.pypirc",
    "*.pem",
    "*.pfx",
    "*.p12",
    "*.kdbx",
    "*.jks",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*id_dsa*",
];

/// Destruktive Terminal-Patterns (case-insensitive, Defense-in-Depth / Best-Effort).
/// Die eigentliche Sicherheitsgrenze bilden `sandbox_mode`, `blocked_paths` und `manual` Approval.
fn destructive_patterns() -> &'static [(regex::Regex, &'static str)] {
    static PATTERNS: std::sync::OnceLock<Vec<(regex::Regex, &'static str)>> =
        std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            // Jedes rekursive `rm` (z. B. `rm -rf .`, `rm -rf *`, `rm -rf /home`, `rm -r foo`),
            // während einfaches nicht-rekursives `rm file.txt` erlaubt bleibt.
            (
                r"(?i)\brm\s+(?:.*\s)?(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)\b",
                "Rekursives Löschen (rm -r / -rf)",
            ),
            (
                r"(?i)\brm\s+.*--no-preserve-root\b",
                "Root-Löschung (rm --no-preserve-root)",
            ),
            (
                r"(?i)\bfind\s+.*\s-delete(?:\s|$)",
                "Dateisuche mit direktem Löschen (find -delete)",
            ),
            (
                r"(?i)\bfind\s+.*-exec\s+rm\b",
                "Dateisuche mit Löschbefehl (find -exec rm)",
            ),
            (
                r"(?i)\bdrop\s+(table|database|schema)\b",
                "Datenbank-/Tabellen-Löschung (DROP TABLE/DATABASE/SCHEMA)",
            ),
            (
                r"(?i)\btruncate\s+table\b",
                "Tabellen-Leeren (TRUNCATE TABLE)",
            ),
            (
                r"(?i)git\s+push\s+.*(--force|-f)(\s|$)",
                "Erzwungener Git-Push (git push --force / -f)",
            ),
            (
                r"(?i)git\s+reset\s+--hard\b",
                "Unwiderruflicher Git-Reset (git reset --hard)",
            ),
            (
                r"(?i)\bgit\s+clean\s+.*(?:-[a-zA-Z]*f|--force)",
                "Erzwungenes Löschen ungetrackter Dateien (git clean -f)",
            ),
            (
                r"(?i)\bmkfs(\.[a-zA-Z0-9]+)?\b",
                "Dateisystem-Formatierung (mkfs)",
            ),
            (
                r"(?i)\bdd\s+if=",
                "Direkter Block-/Rohdaten-Schreibzugriff (dd if=)",
            ),
            (
                r"(?i)\bformat\s+[a-z]:",
                "Laufwerks-Formatierung (format X:)",
            ),
            (
                r"(?i)>\s*/dev/(sd|nvme|hd)",
                "Direktes Überschreiben eines Blockgeräts (/dev/sd|/dev/nvme)",
            ),
            (
                r"(?i)\bdel(?:ete)?\b.*?\s/[sfq]\b",
                "Rekursives/erzwungenes Löschen unter Windows (del /s|/f|/q)",
            ),
            (
                r"(?i)\b(?:rmdir|rd)\s+.*?/s\b",
                "Rekursives Ordner-Löschen unter Windows (rmdir /s)",
            ),
            (
                r"(?i)\b(?:remove-item|ri)\b.*(?:-recurse\b|\s-r\b)",
                "Rekursives PowerShell-Löschen (Remove-Item -Recurse)",
            ),
            (
                r"(?i)\bshutil\.rmtree\s*\(",
                "Rekursives Python-Ordnerlöschen (shutil.rmtree)",
            ),
            (
                r"(?i)\b(?:rimraf|rmSync\s*\(.*recursive\s*:\s*true)\b",
                "Rekursives Node/JS-Löschen (rimraf / rmSync recursive)",
            ),
            (r":\(\)\{", "Fork-Bomb-Muster (:(){)"),
            (
                r"(?i)\bchmod\s+(-[a-zA-Z]+\s+)*777\s+/",
                "Globale Rechteöffnung im Root-Dateisystem (chmod 777 /)",
            ),
            (r"(?i)\bdiskpart\b", "Datenträger-Partitionierung (diskpart)"),
            (r"(?i)\bshutdown\b", "System-Herunterfahren (shutdown)"),
        ]
        .iter()
        .map(|(p, label)| {
            (
                regex::Regex::new(p).expect("gültiges Destructive-Pattern"),
                *label,
            )
        })
        .collect()
    })
}

/// Muster für OS-Credential-Store-Dump- und Secret-Manager-Extraktionsbefehle.
fn credential_store_patterns() -> &'static [(regex::Regex, &'static str)] {
    static PATTERNS: std::sync::OnceLock<Vec<(regex::Regex, &'static str)>> =
        std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            // Linux libsecret / GNOME Keyring CLI (`secret-tool` — jede Invocation)
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])secret-tool(?:\.exe)?(?:\s|$|[;|&)'"`])"#,
                "Linux secret-tool / libsecret credential store access",
            ),
            // macOS Keychain CLI
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])security\s+(?:find-generic-password|find-internet-password|dump-keychain|export)\b"#,
                "macOS Keychain credential dump",
            ),
            // Windows Credential Manager (`cmdkey /list`, `cmdkey -list`)
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])cmdkey(?:\.exe)?\s+[-/]list\b"#,
                "Windows Credential Manager (cmdkey) listing",
            ),
            // Windows Vault CLI (`vaultcmd`)
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])vaultcmd(?:\.exe)?(?:\s|$|[;|&)'"`])"#,
                "Windows Vault (vaultcmd) credential access",
            ),
            // Windows DPAPI PowerShell / .NET (`[System.Security.Cryptography.ProtectedData]::Unprotect`)
            (
                r"(?i)ProtectedData\s*\]\s*::\s*Unprotect\b",
                "Windows DPAPI ProtectedData::Unprotect",
            ),
            // Windows DPAPI Win32 API (`CryptUnprotectData`)
            (
                r"(?i)\bCryptUnprotectData\b",
                "Windows DPAPI CryptUnprotectData",
            ),
            // KDE KWallet CLI
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])kwallet-query(?:\s|$|[;|&)'"`])"#,
                "KDE KWallet credential store access",
            ),
            // GPG Secret-Key-Export (`gpg --export-secret-key(s)`, `gpg --export-secret-subkeys`)
            (
                r#"(?i)(?:^|[\s;|&(/\\'"`])gpg2?(?:\.exe)?\b[^\n;|&]*--export-secret-(?:keys?|subkeys?)\b"#,
                "GPG secret key export",
            ),
            // Unix password-store (`pass show`)
            (
                r#"(?i)(?:^|[\s;|&(/'"`])pass\s+show\b"#,
                "Unix password-store (pass show) secret read",
            ),
            // Linux /proc/*/environ Auslesen fremder Prozess-Umgebungsvariablen
            (
                r"(?i)/proc/[^/\s]+/environ\b",
                "Linux /proc/*/environ process environment dump",
            ),
        ]
        .iter()
        .map(|(p, label)| {
            (
                regex::Regex::new(p).expect("gültiges Credential-Store-Pattern"),
                *label,
            )
        })
        .collect()
    })
}

/// Erkennt Befehle, die OS-Credential-Stores, Keychains, DPAPI, Secret-Manager oder
/// `/proc/*/environ` auslesen bzw. dumpen (`Some(Grund)` wenn blockiert, sonst `None`).
pub fn is_credential_store_command(cmd: &str) -> Option<&'static str> {
    credential_store_patterns()
        .iter()
        .find_map(|(re, label)| re.is_match(cmd).then_some(*label))
}

/// Liefert den konkreten menschlich lesbaren Grund, welches destruktive Muster im Befehl erkannt wurde.
pub fn destructive_pattern_reason(cmd: &str) -> Option<&'static str> {
    destructive_patterns()
        .iter()
        .find_map(|(re, label)| re.is_match(cmd).then_some(*label))
}

/// true, wenn der Terminal-Befehl ein destruktives Pattern oder einen OS-Credential-Store-Dump enthält.
pub fn is_destructive_command(cmd: &str) -> bool {
    destructive_pattern_reason(cmd).is_some() || is_credential_store_command(cmd).is_some()
}

/// Parst eine Liste zusätzlicher Arbeitsverzeichnisse (`terminal.workspace_dirs`).
/// Akzeptiert JSON-Arrays (`["D:\\code", "C:\\docs"]`) sowie zeilen- oder semikolongetrennte Pfade,
/// bereinigt umschließende Anführungszeichen, verwirft NUL/Steuerzeichen und dedupliziert stabil.
pub fn parse_workspace_dirs(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let candidates: Vec<String> = if trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(trimmed) {
            arr
        } else {
            trimmed
                .split(['\n', '\r', ';'])
                .map(ToString::to_string)
                .collect()
        }
    } else {
        trimmed
            .split(['\n', '\r', ';'])
            .map(ToString::to_string)
            .collect()
    };
    let mut out: Vec<String> = Vec::new();
    for item in candidates {
        let clean = item
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        if clean.is_empty() || clean.contains(['\0', '\n', '\r']) {
            continue;
        }
        let norm_key = GuardrailConfig::normalize_path(&clean).to_ascii_lowercase();
        let dup = out
            .iter()
            .any(|e| GuardrailConfig::normalize_path(e).to_ascii_lowercase() == norm_key);
        if !dup {
            out.push(clean);
        }
    }
    out
}

/// v0.5.11: Bereinigt ein einzelnes Pfadsegment (Profilname, Session-ID oder Dateiname)
/// für das isolierte Chat-Anhangsverzeichnis: nur ASCII-Alphanumerik plus `.`/`-`/`_`,
/// kein `..`, keine reservierten Windows-Gerätenamen und max. 80 Zeichen (mit erhaltener Dateiendung).
pub fn sanitize_attachment_segment(raw: &str, fallback: &str) -> String {
    let mut sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", "_");
    }
    let trimmed = sanitized.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let mut clean = trimmed.to_string();
    let stem_upper = clean
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        clean = format!("att_{clean}");
    }
    const MAX_LEN: usize = 80;
    if clean.len() <= MAX_LEN {
        return clean;
    }
    if let Some(dot_idx) = clean.rfind('.') {
        let ext = &clean[dot_idx..];
        if ext.len() >= 2 && ext.len() <= 16 && dot_idx > 0 {
            let max_stem = MAX_LEN - ext.len();
            let stem = clean[..dot_idx.min(max_stem)].trim_end_matches(['.', '_']);
            if !stem.is_empty() {
                return format!("{stem}{ext}");
            }
        }
    }
    let truncated = clean[..MAX_LEN].trim_end_matches(['.', '_']);
    if truncated.is_empty() {
        fallback.to_string()
    } else {
        truncated.to_string()
    }
}

/// v0.5.11 (Audit M4): Kollisionsfreier, stabiler Verzeichnis-Schlüssel für Profil- und Session-IDs
/// (`<safe_prefix_max_40>_<16hex_sha256>`). Verhindert Many-to-One-Kollisionen wie
/// `telegram:12345` vs. `telegram_12345`, `default` vs. `___` oder `SessA` vs. `sessa` auf
/// case-insensitiven Dateisystemen.
pub fn attachment_scope_key(raw: &str, fallback: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(raw.as_bytes());
    let mut hash_hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hash_hex, "{b:02x}");
    }
    let safe_prefix: String = sanitize_attachment_segment(raw, fallback)
        .chars()
        .take(40)
        .collect();
    format!("{safe_prefix}_{hash_hex}")
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn ensure_attachment_dir_no_symlink(
    path: &std::path::Path,
    unix_mode: u32,
    strict_private: bool,
) -> bool {
    let verify_existing = |meta: &std::fs::Metadata| -> bool {
        if GuardrailConfig::is_symlink_or_reparse_meta(meta) || !meta.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            if meta.uid() != unsafe { libc::geteuid() } {
                return false;
            }
            if std::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode)).is_err() {
                return false;
            }
            if let Ok(after) = std::fs::symlink_metadata(path) {
                if after.file_type().is_symlink() || !after.is_dir() || after.uid() != meta.uid() {
                    return false;
                }
                if strict_private && (after.permissions().mode() & 0o077) != 0 {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    };

    match std::fs::symlink_metadata(path) {
        Ok(meta) => verify_existing(&meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(unix_mode);
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return false,
            }
            std::fs::symlink_metadata(path)
                .map(|m| verify_existing(&m))
                .unwrap_or(false)
        }
        Err(_) => false,
    }
}

fn insert_attachment_collision_suffix(safe_name: &str, short_id: &str) -> String {
    if let Some(dot_idx) = safe_name.rfind('.')
        && dot_idx > 0
        && safe_name.len() - dot_idx <= 16
    {
        let stem = &safe_name[..dot_idx];
        let ext = &safe_name[dot_idx..];
        let max_stem = 80usize.saturating_sub(ext.len() + short_id.len() + 1);
        let trimmed_stem = &stem[..stem.len().min(max_stem)];
        return format!("{trimmed_stem}_{short_id}{ext}");
    }
    let max_stem = 80usize.saturating_sub(short_id.len() + 1);
    let trimmed = &safe_name[..safe_name.len().min(max_stem)];
    format!("{trimmed}_{short_id}")
}

fn clear_readonly_recursive_no_symlink(dir: &std::path::Path, depth: usize) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            clear_readonly_recursive_no_symlink(&p, depth + 1);
        }
        #[cfg(windows)]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                // Auf Windows löscht `set_readonly(false)` ausschließlich das lokale
                // `FILE_ATTRIBUTE_READONLY`-Bit unmittelbar vor `remove_dir_all` (kein Unix-0o777).
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(&p, perms);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if meta.is_dir() { 0o700 } else { 0o600 };
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
        }
    }
}

/// v0.5.13: Normalisiert den Modus des optionalen Sandbox-Immer-Mounts (`off` | `ro` | `rw`).
/// Unbekannte Werte fallen fail-closed auf `"off"` zurück.
pub fn parse_always_mount_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ro" | "readonly" | "read-only" | "read_only" => "ro",
        "rw" | "readwrite" | "read-write" | "read_write" | "write" => "rw",
        _ => "off",
    }
}

/// Config-gesteuerte Guardrails für einen Agent-Lauf (WP-0.1).
#[derive(Debug, Clone)]
pub struct GuardrailConfig {
    /// Kommaseparierte Allowlist-Einträge (Prefix-Match) — `permissions.command_allowlist`.
    pub command_allowlist: Vec<String>,
    /// Gesperrte Pfade mit `*`-Wildcard — `permissions.blocked_paths`.
    pub blocked_paths: Vec<String>,
    /// "project" | "home" | "unrestricted" — `permissions.sandbox_mode` (UI-Labels werden gemappt).
    pub sandbox_mode: String,
    /// Primäres Basisverzeichnis für sandbox_mode="project" — `terminal.cwd` (oder Chat-CWD).
    pub project_dir: Option<String>,
    /// Zusätzliche allgemein freigegebene Arbeitsverzeichnisse — `terminal.workspace_dirs` (v0.5.7).
    pub extra_workspace_dirs: Vec<String>,
    /// v0.5.13: Standardmäßig schreibgeschützte Projekt-/Arbeitsverzeichnisse im Sandbox-Modus
    /// ohne aktiven Workspace-/Live-PC-Lease (`permissions.sandbox_workspace_readonly`, Default: `true`).
    /// Schreiben ist dann nur in `/sandbox`, explizit in `sandbox_writable_dirs` freigegebenen
    /// Ordnern sowie einem optionalen RW-Immer-Mount (`/shared`) erlaubt.
    pub sandbox_workspace_readonly: bool,
    /// v0.6.0 (Paket B): Bei aktivem Stufe-1-Workspace-Lease (`WorkspaceOnly`) sind nur die
    /// konfigurierten Projekt-/Arbeitsverzeichnisse schreibbar — auch im `sandbox_mode="home"`
    /// darf nicht der gesamte Benutzerordner (`%USERPROFILE%`) beschrieben werden.
    pub workspace_lease_only: bool,
    /// v0.5.13: Explizit je Ordner auch im Sandbox-Modus (ohne Lease) schreibbare Verzeichnisse —
    /// `terminal.sandbox_writable_dirs`.
    pub sandbox_writable_dirs: Vec<String>,
    /// v0.5.13: Optionales dediziertes Verzeichnis für den Immer-Mount (`/shared`) —
    /// `terminal.sandbox_always_mount_dir`.
    pub always_mount_dir: Option<String>,
    /// v0.5.13: Modus des optionalen Immer-Mounts (`off` | `ro` | `rw`) —
    /// `terminal.sandbox_always_mount_mode` (Default: `off`).
    pub always_mount_mode: String,
    /// v0.5.13: Isoliertes persistentes RW-Sandbox-Arbeitsverzeichnis der aktiven Session
    /// (`<hermes_data>/sandboxes/<profile_key>/<session_key>`), im Container als `/sandbox:rw` gemountet.
    pub session_sandbox_dir: Option<String>,
    /// v0.5.13: Optional geerbtes Read-Only-Sandbox-Verzeichnis einer authentischen Eltern-Session
    /// (für Subagenten — lesend unter `/parent-sandbox:ro`).
    pub parent_sandbox_dir: Option<String>,
    /// v0.5.11: Isoliertes Read-Only-Ablageverzeichnis für Chat-Anhänge der aktiven Session
    /// (`<scratch>/attachments/<profile>/<session_id>`), in Container-/bwrap-Sandboxes unter `/attachments:ro` gemountet.
    pub session_attachments_dir: Option<String>,
    /// v0.5.11: Optional geerbtes Read-Only-Anhangsverzeichnis einer authentischen Eltern-Session (für Subagenten).
    pub parent_attachments_dir: Option<String>,
    /// v0.5.16: Read-Only-Skill-Verzeichnis (`<hermes_data>/skills`), in Container-/bwrap-Sandboxes
    /// als `/skills:ro` (`$HERMES_SKILLS_DIR`) gemountet und für `fs_read`/`fs_list` unter `/skills/...` lesbar.
    pub skills_dir: Option<String>,
    /// Destruktive Patterns hart blockieren — `permissions.prevent_destructive` (Default true).
    pub prevent_destructive: bool,
    /// Read-only-Operationen ohne Freigabe — `permissions.auto_approve_readonly` (Default true).
    pub auto_approve_readonly: bool,
    /// API-Keys/Tokens in Outputs maskieren — `security.redact_secrets` ODER `permissions.redact_api_keys`.
    pub redact_secrets: bool,
    /// Passwort-Parameter in Outputs/Befehlen maskieren — `permissions.redact_passwords`.
    pub redact_passwords: bool,
    /// Zusätzliches Zeichen-Limit für Tool-Outputs — `permissions.output_clip_chars` (None = aus).
    pub output_clip_chars: Option<usize>,
    /// Private/Loopback-URLs erlauben — `security.allow_private_urls`, `browser.allow_private_urls` & `browser.auto_local_for_private_urls`.
    pub allow_private_urls: bool,
    /// Lokale Chromium-Instanz automatisch für interne/private URLs nutzen — `browser.auto_local_for_private_urls`.
    pub browser_auto_local_for_private_urls: bool,
    /// LAN-Bereiche (192.168.*, 10.*, 172.16-31.*) erlauben — `permissions.allow_lan`.
    pub allow_lan: bool,
    /// Localhost/Loopback erlauben — `permissions.allow_localhost`.
    pub allow_localhost: bool,
    /// Externe Domain-Whitelist (leer = alle öffentlichen Domains erlaubt) — `permissions.url_domain_whitelist`.
    pub url_domain_whitelist: Vec<String>,
    /// Phase 1B (Opt-in, Default false): Erlaubt nicht-verkettete Projekt-Build-/Test-Befehle
    /// (`cargo build/check/test/clippy`, `npm run build/test`, `dotnet build/test`, `pytest`, `go test`)
    /// innerhalb des Projektverzeichnisses ohne wiederholte Einzel-Freigaben.
    pub allow_workspace_builds: bool,
    /// Phase 1B (Opt-in, Default false): Erlaubt nicht-verkettete Projekt-Skripte
    /// (`./scripts/*.ps1|.sh|.py|.mjs`, `./build*.ps1`) deren kanonischer Zielpfad im Projekt liegt.
    pub allow_workspace_scripts: bool,
}

impl Default for GuardrailConfig {
    fn default() -> Self {
        Self::from_configs(&HashMap::new())
    }
}

impl GuardrailConfig {
    /// Baut die Guardrails aus der Config-Map. Fehlende Keys → Legacy-Verhalten bzw. UI-Default,
    /// dokumentiert pro Feld (safety-increasing Defaults werden aktiviert, Verhaltensänderungen nicht).
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let list = |key: &str| -> Vec<String> {
            configs
                .get(key)
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let bool_cfg = |key: &str, default: bool| -> bool {
            configs
                .get(key)
                .map(|v| v == "true" || v == "1")
                .unwrap_or(default)
        };

        // F-02 (Fail-Closed): sandbox_mode strikt über `sandbox::parse_sandbox_mode` parsen;
        // fehlend = UI-Default ("project"), unbekannte Werte → "invalid:<raw>" (niemals "unrestricted").
        let raw_sandbox = configs
            .get("permissions.sandbox_mode")
            .cloned()
            .unwrap_or_default();
        let trimmed_sandbox = raw_sandbox.trim();
        let sandbox_mode = match crate::sandbox::parse_sandbox_mode(trimmed_sandbox) {
            Ok(mode) => mode.to_string(),
            Err(_) => format!("invalid:{trimmed_sandbox}"),
        };

        let redact_secrets = match (
            configs.get("security.redact_secrets"),
            configs.get("permissions.redact_api_keys"),
        ) {
            (Some(a), Some(b)) => a == "true" || b == "true",
            (Some(a), None) => a == "true",
            (None, Some(b)) => b == "true",
            (None, None) => true, // UI-Default: an
        };

        let mut blocked_paths = Vec::new();
        let allow_disable_env = std::env::var("HERMES_ALLOW_DISABLE_DEFAULT_BLOCKED_PATHS")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
        if !(allow_disable_env && bool_cfg("permissions.disable_default_blocked_paths", false)) {
            blocked_paths.extend(DEFAULT_BLOCKED_PATHS.iter().map(|s| (*s).to_string()));
        }
        for entry in list("permissions.blocked_paths") {
            if !blocked_paths.iter().any(|e| e.eq_ignore_ascii_case(&entry)) {
                blocked_paths.push(entry);
            }
        }

        let project_dir = configs
            .get("terminal.cwd")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::current_dir().ok().map(|p| p.display().to_string()));
        let extra_workspace_dirs = configs
            .get("terminal.workspace_dirs")
            .map(|v| parse_workspace_dirs(v))
            .unwrap_or_default();
        let sandbox_workspace_readonly = configs
            .get("permissions.sandbox_workspace_readonly")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off"))
            .unwrap_or(true);
        let sandbox_writable_dirs = configs
            .get("terminal.sandbox_writable_dirs")
            .map(|v| parse_workspace_dirs(v))
            .unwrap_or_default();
        let always_mount_dir = configs
            .get("terminal.sandbox_always_mount_dir")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let always_mount_mode = configs
            .get("terminal.sandbox_always_mount_mode")
            .map(|s| parse_always_mount_mode(s).to_string())
            .unwrap_or_else(|| "off".to_string());

        let explicit_allow_private = bool_cfg("security.allow_private_urls", false)
            || bool_cfg("browser.allow_private_urls", false);
        GuardrailConfig {
            command_allowlist: list("permissions.command_allowlist"),
            blocked_paths,
            sandbox_mode,
            project_dir,
            extra_workspace_dirs,
            sandbox_workspace_readonly,
            sandbox_writable_dirs,
            always_mount_dir,
            always_mount_mode,
            session_sandbox_dir: None,
            parent_sandbox_dir: None,
            session_attachments_dir: None,
            parent_attachments_dir: None,
            skills_dir: None,
            prevent_destructive: bool_cfg("permissions.prevent_destructive", true),
            auto_approve_readonly: bool_cfg("permissions.auto_approve_readonly", true),
            redact_secrets,
            redact_passwords: bool_cfg("permissions.redact_passwords", true),
            output_clip_chars: configs
                .get("permissions.output_clip_chars")
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| *n >= 1000),
            browser_auto_local_for_private_urls: bool_cfg(
                "browser.auto_local_for_private_urls",
                true,
            ),
            allow_private_urls: explicit_allow_private,
            allow_lan: bool_cfg("permissions.allow_lan", false),
            allow_localhost: bool_cfg("permissions.allow_localhost", false),
            url_domain_whitelist: list("permissions.url_domain_whitelist"),
            allow_workspace_builds: bool_cfg("permissions.allow_workspace_builds", false),
            allow_workspace_scripts: bool_cfg("permissions.allow_workspace_scripts", false),
            workspace_lease_only: false,
        }
    }

    /// Option A (v0.5.7): Bindet diese Guardrail-Instanz an ein chat-spezifisches Arbeitsverzeichnis.
    /// Wenn `session_cwd` gesetzt ist, ersetzt es `project_dir`, während allgemein freigegebene
    /// `extra_workspace_dirs` erhalten bleiben (ein fremdes globales `terminal.cwd` wird NICHT
    /// automatisch hinzugefügt).
    pub fn with_session_workspace(mut self, session_cwd: Option<&str>) -> Self {
        if let Some(dir) = session_cwd.map(str::trim).filter(|s| !s.is_empty()) {
            self.project_dir = Some(dir.to_string());
        }
        self
    }

    /// v0.5.11: Bindet diese Guardrail-Instanz an das isolierte Read-Only-Anhangsverzeichnis der aktiven Session.
    pub fn with_session_attachments_dir(mut self, dir: Option<&str>) -> Self {
        self.session_attachments_dir = dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    /// v0.5.11: Bindet optional das Read-Only-Anhangsverzeichnis einer authentischen Eltern-Session (für Subagenten).
    pub fn with_parent_attachments_dir(mut self, dir: Option<&str>) -> Self {
        self.parent_attachments_dir = dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    /// v0.5.13: Bindet diese Guardrail-Instanz an das isolierte RW-Sandbox-Arbeitsverzeichnis der aktiven Session.
    pub fn with_session_sandbox_dir(mut self, dir: Option<&str>) -> Self {
        self.session_sandbox_dir = dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    /// v0.5.13: Bindet optional das schreibgeschützte Sandbox-Verzeichnis einer authentischen Eltern-Session (für Subagenten).
    pub fn with_parent_sandbox_dir(mut self, dir: Option<&str>) -> Self {
        self.parent_sandbox_dir = dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    /// v0.5.16: Bindet das schreibgeschützte Skill-Verzeichnis (`/skills:ro`, `$HERMES_SKILLS_DIR`).
    pub fn with_skills_dir(mut self, dir: Option<&str>) -> Self {
        self.skills_dir = dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self
    }

    /// v0.5.16: Liefert das primäre lokale Skill-Verzeichnis, sofern es als echter Ordner (kein Symlink) existiert.
    pub fn primary_skills_dir() -> Option<std::path::PathBuf> {
        let mut cands: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME")
            && !v.trim().is_empty()
        {
            cands.push(std::path::PathBuf::from(v.trim()).join("skills"));
        } else if let Ok(v) = std::env::var("HERMES_SKILLS_DIR")
            && !v.trim().is_empty()
        {
            cands.push(std::path::PathBuf::from(v.trim()));
        } else if let Ok(v) = std::env::var("LOCALAPPDATA")
            && !v.trim().is_empty()
        {
            cands.push(
                std::path::PathBuf::from(v.trim())
                    .join("rusty-hermes")
                    .join("skills"),
            );
        } else if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
            && !v.trim().is_empty()
        {
            cands.push(
                std::path::PathBuf::from(v.trim())
                    .join(".hermes")
                    .join("skills"),
            );
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            cands.push(dir.join("skills"));
        }
        cands.into_iter().find(|cand| {
            let Some(raw) = cand.to_str() else {
                return false;
            };
            // Audit F2: UNC-/System-Kandidaten VOR `symlink_metadata` ablehnen (kein SMB-Outbound-Leak).
            if Self::is_unsafe_skills_mount_candidate(raw, raw) {
                return false;
            }
            std::fs::symlink_metadata(cand)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        })
    }

    /// v0.5.16 (Audit C1 + F1): Sammelt alle bekannten Standard-Hermes-State-Roots (`RUSTY_HERMES_HOME`,
    /// `%LOCALAPPDATA%\rusty-hermes`, `~/.hermes`), unabhängig davon, ob `HERMES_SKILLS_DIR` überschrieben wurde.
    pub(crate) fn standard_hermes_state_roots() -> Vec<std::path::PathBuf> {
        let mut roots = Vec::new();
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
            let t = v.trim();
            if !t.is_empty() {
                roots.push(std::path::PathBuf::from(t));
            }
        }
        if let Ok(v) = std::env::var("LOCALAPPDATA") {
            let t = v.trim();
            if !t.is_empty() {
                roots.push(std::path::PathBuf::from(t).join("rusty-hermes"));
            }
        }
        for env_key in ["HOME", "USERPROFILE"] {
            if let Ok(v) = std::env::var(env_key) {
                let t = v.trim();
                if !t.is_empty() {
                    let cand = std::path::PathBuf::from(t).join(".hermes");
                    if !roots.contains(&cand) {
                        roots.push(cand);
                    }
                }
            }
        }
        roots
    }

    /// v0.5.16 (Audit C1 + M1 + F1 + F2): Prüft strikt, ob ein Kandidat für `/skills:ro` unsicher ist.
    /// Lehnt UNC-Pfade (case-insensitiv inkl. `\\?\unc\`, `\??\`), breite Host-/Systemwurzeln,
    /// sensible System-/Config-Bäume (`/etc`, `/private/etc`, `/var`, `/private/var` [ohne macOS-Temp],
    /// `/root`, `%WINDIR%`, `%LOCALAPPDATA%`, `%APPDATA%`, `$XDG_CONFIG_HOME`, `~/.config`),
    /// Hermes-State-Roots (inkl. Nicht-`skills`-Unterordner wie `profiles`/`vault`), Verzeichnisse
    /// mit direkten Hermes-State-/Secret-Markern sowie Anhangs-/Sandbox-Überlappungen ab.
    /// Audit F2 + NEW-8: Rein lexikalische Prüfung (ZERO Syscalls) auf UNC-/NT-Device-Pfade
    /// (`\\host\share`, `//host/share`, `\/host\share`, `/\host/share`, `\\.\...`, `\??\...`,
    /// `/??/...`, sowie jedes `\\?\...` außer exakt literalem `\\?\C:\...`).
    /// Verhindert Win32-Outbound-SMB/NTLMv2-Leaks und Device-Handle-Opens vor jedem Syscall.
    pub fn is_unc_or_nt_device_path(s: &str) -> bool {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return false;
        }
        let bs = trimmed.replace('/', "\\");
        if bs.starts_with(r"\??\") || bs.starts_with(r"\\.\") {
            return true;
        }
        if bs.starts_with(r"\\?\") {
            // Nur exakt literales `\\?\C:\...` (ohne gemischte Slashes im Präfix) zulassen;
            // alles andere (`\\?\UNC\...`, `\\?\GLOBALROOT\...`, `\/?\C:\...`, `\\?/C:/...`) blockieren.
            let Some(rest) = trimmed.strip_prefix(r"\\?\") else {
                return true;
            };
            let bytes = rest.as_bytes();
            let is_drive_verbatim = bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\';
            return !is_drive_verbatim;
        }
        bs.starts_with(r"\\")
    }

    pub fn is_unsafe_skills_mount_candidate(raw: &str, canonical_or_abs: &str) -> bool {
        let has_sensitive_system_prefix = |s: &str| {
            let t = s.trim();
            let clean = t
                .strip_prefix(r"\\?\")
                .unwrap_or(t)
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            // Audit F2: macOS `std::env::temp_dir()` liegt unter `/var/folders/...` bzw.
            // `/private/var/folders/...`, aber NIEMALS mit `..`-Traversal-Segmenten.
            let has_dotdot = clean.split('/').any(|seg| seg == "..");
            let is_macos_user_temp = cfg!(target_os = "macos")
                && !has_dotdot
                && (clean.starts_with("/var/folders/")
                    || clean.starts_with("/private/var/folders/"));
            for prefix in [
                "/etc",
                "/private/etc",
                "/var",
                "/private/var",
                "/proc",
                "/sys",
                "/dev",
                "/root",
                "c:/windows",
            ] {
                if is_macos_user_temp && matches!(prefix, "/var" | "/private/var") {
                    continue;
                }
                if clean == prefix || clean.starts_with(&format!("{prefix}/")) {
                    return true;
                }
            }
            false
        };
        // Rein lexikalische Vorprüfungen (ZERO Syscalls -> kein SMB-/NTLM-Outbound-Leak!).
        if Self::is_unc_or_nt_device_path(raw) || Self::is_unc_or_nt_device_path(canonical_or_abs) {
            return true;
        }
        let raw_norm = Self::normalize_path(raw);
        let abs_norm = Self::normalize_path(canonical_or_abs);
        for cand in [raw, canonical_or_abs, raw_norm.as_str(), abs_norm.as_str()] {
            if Self::is_broad_forbidden_workspace_root(cand) || has_sensitive_system_prefix(cand) {
                return true;
            }
        }
        if Self::path_overlaps_any_attachments_root(raw)
            || Self::path_overlaps_any_attachments_root(canonical_or_abs)
            || Self::path_overlaps_any_sandboxes_root(raw)
            || Self::path_overlaps_any_sandboxes_root(canonical_or_abs)
        {
            return true;
        }
        let cand_real = Self::canonical_or_normalized(canonical_or_abs);
        if Self::is_unc_or_nt_device_path(&cand_real)
            || Self::is_broad_forbidden_workspace_root(&cand_real)
            || has_sensitive_system_prefix(&cand_real)
        {
            return true;
        }
        for env_key in ["SystemRoot", "WINDIR"] {
            if let Ok(v) = std::env::var(env_key) {
                let t = v.trim();
                if !t.is_empty() {
                    let wr = Self::canonical_or_normalized(t);
                    if Self::path_within_root(&cand_real, &wr)
                        || Self::path_within_root(&wr, &cand_real)
                    {
                        return true;
                    }
                }
            }
        }
        // Audit F1: Lehnt jeden Hermes-State-Root, dessen Überordner UND jeden Nicht-`skills`-Unterordner
        // innerhalb eines Hermes-State-Roots (z. B. `<hermes_data>/profiles`, `<RUSTY_HERMES_HOME>/vault`) ab.
        for st_root in Self::standard_hermes_state_roots() {
            let st_real = Self::canonical_or_normalized(&st_root.to_string_lossy());
            let st_skills_real =
                Self::canonical_or_normalized(&st_root.join("skills").to_string_lossy());
            if Self::path_within_root(&st_real, &cand_real)
                || (Self::path_within_root(&cand_real, &st_real)
                    && !Self::path_within_root(&cand_real, &st_skills_real))
            {
                return true;
            }
        }
        // `%LOCALAPPDATA%` selbst (und Überordner) sperren; `%APPDATA%` und `$XDG_CONFIG_HOME` bidirektional sperren.
        if let Ok(v) = std::env::var("LOCALAPPDATA") {
            let t = v.trim();
            if !t.is_empty() {
                let r = Self::canonical_or_normalized(t);
                if Self::path_within_root(&r, &cand_real) {
                    return true;
                }
            }
        }
        for env_key in ["APPDATA", "XDG_CONFIG_HOME"] {
            if let Ok(v) = std::env::var(env_key) {
                let t = v.trim();
                if !t.is_empty() {
                    let r = Self::canonical_or_normalized(t);
                    if Self::path_within_root(&r, &cand_real)
                        || Self::path_within_root(&cand_real, &r)
                    {
                        return true;
                    }
                }
            }
        }
        for env_key in ["HOME", "USERPROFILE"] {
            if let Ok(home) = std::env::var(env_key) {
                let t = home.trim();
                if !t.is_empty() {
                    for sub in [".config", ".ssh", ".gnupg", ".aws"] {
                        let sub_real = Self::canonical_or_normalized(
                            &std::path::PathBuf::from(t).join(sub).to_string_lossy(),
                        );
                        if Self::path_within_root(&sub_real, &cand_real)
                            || Self::path_within_root(&cand_real, &sub_real)
                        {
                            return true;
                        }
                    }
                }
            }
        }
        // Reject any directory directly containing Hermes state/secret markers
        let dir_path = std::path::Path::new(canonical_or_abs);
        for marker in [
            "hermes.db",
            ".master.key",
            "auth.json",
            "loopback.token",
            "vault",
            "profiles",
            "attachments",
            "sandboxes",
        ] {
            if dir_path.join(marker).exists() {
                return true;
            }
        }
        false
    }

    /// v0.5.16 (Audit C2): Prüft bidirektional nach Best-Effort-Kanonisierung, ob `raw`
    /// innerhalb des primären Skill-Verzeichnisses liegt ODER ein Überordner davon ist.
    pub fn path_overlaps_any_skills_root(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if Self::is_virtual_skills_path(trimmed) {
            return true;
        }
        let cand_real = Self::canonical_or_normalized(trimmed);
        if let Some(primary) = Self::primary_skills_dir() {
            let p_str = primary.to_string_lossy();
            let sk_real = Self::canonical_or_normalized(&p_str);
            if !Self::is_unsafe_skills_mount_candidate(&p_str, &sk_real)
                && (Self::path_within_root(&cand_real, &sk_real)
                    || Self::path_within_root(&sk_real, &cand_real))
            {
                return true;
            }
        }
        for st_root in Self::standard_hermes_state_roots() {
            let sk = st_root.join("skills");
            let sk_real = Self::canonical_or_normalized(&sk.to_string_lossy());
            if Self::path_within_root(&cand_real, &sk_real)
                || (sk.exists() && Self::path_within_root(&sk_real, &cand_real))
            {
                return true;
            }
        }
        false
    }

    /// v0.5.16 (Audit C2): Instanz-Prüfung (inkl. `self.skills_dir`), ob `raw` den
    /// schreibgeschützten Skill-Bereich überlappt.
    pub fn is_path_in_skills_area(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if Self::is_virtual_skills_path(trimmed) {
            return true;
        }
        let effective = if !std::path::Path::new(trimmed).is_absolute()
            && !trimmed.starts_with('/')
            && !trimmed.starts_with('\\')
            && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        {
            if let Some(base) = &self.project_dir {
                std::path::Path::new(base)
                    .join(trimmed)
                    .to_string_lossy()
                    .into_owned()
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        if Self::path_overlaps_any_skills_root(&effective) {
            return true;
        }
        if let Some(raw_sk) = self
            .skills_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let target_real = Self::canonical_or_normalized(&effective);
            let sk_real = Self::canonical_or_normalized(raw_sk);
            if !Self::is_unsafe_skills_mount_candidate(raw_sk, &sk_real)
                && (Self::path_within_root(&target_real, &sk_real)
                    || Self::path_within_root(&sk_real, &target_real))
            {
                return true;
            }
        }
        false
    }

    /// v0.5.13: Schaltet den Projekt-/Arbeitsverzeichnis-Schreibschutz um (`writable = true` z. B. bei aktivem Stage-1-Workspace- oder Stage-2-Live-PC-Lease).
    pub fn with_workspace_writable(mut self, writable: bool) -> Self {
        self.sandbox_workspace_readonly = !writable;
        self
    }

    /// v0.5.13: Prüft, ob ein kanonisierter Zielpfad in einem explizit für den Sandbox-Modus
    /// freigegebenen Schreibverzeichnis (`terminal.sandbox_writable_dirs`) liegt.
    pub fn is_path_in_sandbox_writable_dir(&self, target_real: &str) -> bool {
        self.sandbox_writable_dirs.iter().any(|dir| {
            let trimmed = dir.trim();
            if trimmed.is_empty()
                || self.path_blocked(trimmed)
                || Self::path_overlaps_any_attachments_root(trimmed)
                || Self::path_overlaps_any_sandboxes_root(trimmed)
                || self.is_path_in_skills_area(trimmed)
            {
                return false;
            }
            let dir_real = Self::canonical_or_normalized(trimmed);
            !self.path_blocked(&dir_real) && Self::path_within_root(target_real, &dir_real)
        })
    }

    /// v0.5.13: Prüft, ob ein konfigurierter Arbeitsordner im aktuellen Modus (ohne/mit Lease)
    /// schreibbar (`rw`) gemountet bzw. beschrieben werden darf.
    pub fn is_dir_sandbox_writable(&self, dir_raw: &str) -> bool {
        let trimmed = dir_raw.trim();
        if trimmed.is_empty() || self.path_blocked(trimmed) {
            return false;
        }
        if !self.sandbox_workspace_readonly || self.sandbox_mode == "unrestricted" {
            return true;
        }
        let dir_real = Self::canonical_or_normalized(trimmed);
        !self.path_blocked(&dir_real) && self.is_path_in_sandbox_writable_dir(&dir_real)
    }

    /// v0.5.13 (Audit H5/H6): Gemeinsame Sperre für breite Host-/System-/Laufwerkswurzeln,
    /// die weder als Workspace noch als Always-Mount (`/shared`) noch als Container-Mount zulässig sind.
    pub fn is_broad_forbidden_workspace_root(posix_or_win: &str) -> bool {
        let trimmed = posix_or_win
            .trim()
            .strip_prefix(r"\\?\")
            .unwrap_or(posix_or_win.trim())
            .trim_end_matches(['/', '\\']);
        let lower_posix = trimmed.replace('\\', "/").to_ascii_lowercase();
        if lower_posix.is_empty()
            || matches!(
                lower_posix.as_str(),
                "/" | "/home"
                    | "/users"
                    | "/root"
                    | "/mnt"
                    | "/media"
                    | "/etc"
                    | "/var"
                    | "/usr"
                    | "/bin"
                    | "/sbin"
                    | "/lib"
                    | "/lib64"
                    | "/proc"
                    | "/sys"
                    | "/dev"
            )
        {
            return true;
        }
        // Bare Windows drive roots (`C:`, `D:`) and WSL drive roots (`/mnt/c`)
        if lower_posix.len() == 2
            && lower_posix.as_bytes()[0].is_ascii_alphabetic()
            && lower_posix.as_bytes()[1] == b':'
        {
            return true;
        }
        if lower_posix.starts_with("/mnt/")
            && lower_posix.len() == 6
            && lower_posix.as_bytes()[5].is_ascii_alphabetic()
        {
            return true;
        }
        if lower_posix == "c:/windows"
            || lower_posix.starts_with("c:/windows/")
            || lower_posix.starts_with("/mnt/c/windows")
            || lower_posix == "c:/program files"
            || lower_posix == "c:/program files (x86)"
            || lower_posix == "c:/users"
            || lower_posix == "/mnt/c/users"
        {
            return true;
        }
        // Reject bare user home root (`$HOME` / `USERPROFILE`) itself (subdirs like `$HOME/proj` are allowed)
        for env_key in ["USERPROFILE", "HOME"] {
            if let Ok(home) = std::env::var(env_key) {
                let h = home
                    .trim()
                    .replace('\\', "/")
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                if !h.is_empty() && lower_posix == h {
                    return true;
                }
            }
        }
        false
    }

    /// v0.5.13 (Audit C2): Prüft ab `candidate` aufwärts bis einschließlich `root`, ob eine
    /// existierende Komponente ein Symlink (inkl. dangling Symlink / Junction) ist.
    /// v0.5.18 (Audit HIGH-1): Erkennt Symlinks UND Windows-NTFS-Junctions/Reparse-Points
    /// (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`), da Rusts `file_type().is_symlink()` unter
    /// Windows Directory-Junctions (`mklink /J`) sonst als normale Verzeichnisse meldet.
    pub fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & 0x0400) != 0 {
                return true;
            }
        }
        false
    }

    /// v0.6.0 (Paket B): Prüft, ob ein Windows-Reparse-Tag zu einem harmlosen Cloud-Files-/OneDrive-
    /// Platzhalter (`IO_REPARSE_TAG_CLOUD*` = `0x9000_001A..0x9000_F01A` oder `IO_REPARSE_TAG_ONEDRIVE`
    /// = `0x8000_0021`) gehört. Symlinks (`0xA000_000C`), NTFS-Junctions (`0xA000_0003`),
    /// AppExecLinks (`0x8000_001B`) sowie unbekannte Tags liefern fail-closed `false`.
    pub fn is_benign_windows_cloud_reparse_tag(tag: u32) -> bool {
        (tag & !0x0000_F000) == 0x9000_001A || tag == 0x8000_0021
    }

    #[cfg(windows)]
    fn windows_reparse_tag_for_path(path: &std::path::Path) -> Option<u32> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindFirstFileW, WIN32_FIND_DATAW,
        };
        let raw = path.to_string_lossy();
        let after_verbatim = raw.strip_prefix(r"\\?\").unwrap_or(raw.as_ref());
        // Wildcards (`*`, `?`) würden FindFirstFileW auf fremde Einträge matchen → fail-closed ablehnen.
        if after_verbatim.is_empty() || after_verbatim.contains(['*', '?']) {
            return None;
        }
        // Laufwerkswurzel (`C:\` oder `\\?\C:\`) nicht kürzen; sonst abschließende Slashes entfernen.
        let is_drive_root = after_verbatim.len() == 3
            && after_verbatim.as_bytes()[0].is_ascii_alphabetic()
            && after_verbatim.as_bytes()[1] == b':'
            && matches!(after_verbatim.as_bytes()[2], b'\\' | b'/');
        let trimmed = if is_drive_root {
            raw.as_ref()
        } else {
            raw.trim_end_matches(['\\', '/'])
        };
        if trimmed.is_empty() {
            return None;
        }
        let wide: Vec<u16> = std::ffi::OsStr::new(trimmed)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; `data` is POD and closed immediately on valid handle.
        unsafe {
            let mut data: WIN32_FIND_DATAW = std::mem::zeroed();
            let handle = FindFirstFileW(wide.as_ptr(), &mut data);
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            FindClose(handle);
            // Laut MSDN ist `dwReserved0` nur gültig, wenn `FILE_ATTRIBUTE_REPARSE_POINT` (0x0400) gesetzt ist.
            if (data.dwFileAttributes & 0x0400) == 0 {
                return None;
            }
            Some(data.dwReserved0)
        }
    }

    /// v0.6.0 (Paket B): Pfad-bewusste Symlink-/NTFS-Junction-Erkennung.
    /// Unter Windows werden OneDrive-/Cloud-Files-Platzhalter (`IO_REPARSE_TAG_CLOUD*`,
    /// `IO_REPARSE_TAG_ONEDRIVE`) erlaubt, während Symlinks, NTFS-Junctions (`mklink /J`),
    /// AppExecLinks und nicht abfragbare Reparse-Points weiterhin fail-closed blockiert bleiben.
    pub fn is_symlink_or_reparse_at(path: &std::path::Path, meta: &std::fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & 0x0400) != 0 {
                if let Some(tag) = Self::windows_reparse_tag_for_path(path)
                    && Self::is_benign_windows_cloud_reparse_tag(tag)
                {
                    return false;
                }
                return true;
            }
        }
        #[cfg(not(windows))]
        {
            let _ = path;
        }
        false
    }

    /// v0.6.0 (Paket B): Normalisiert Host-Pfad-Eingaben (z. B. WSL-`/mnt/<drive>/...` → `<DRIVE>:\...`
    /// auf Windows sowie führendes `~/` / `~\` → Benutzerprofil), ohne virtuelle Sandbox-Präfixe
    /// (`/workspace`, `/sandbox`, `/shared`, `/skills`, `/attachments`) zu verändern.
    pub fn normalize_host_path_input(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        #[cfg(windows)]
        {
            let b = trimmed.as_bytes();
            if b.len() >= 6
                && b[0..5].eq_ignore_ascii_case(b"/mnt/")
                && b[5].is_ascii_alphabetic()
                && (b.len() == 6 || b[6] == b'/' || b[6] == b'\\')
            {
                let drive = (b[5] as char).to_ascii_uppercase();
                let rest = trimmed.get(6..).unwrap_or("").trim_start_matches(['/', '\\']);
                if rest.is_empty() {
                    return format!("{drive}:\\");
                }
                return format!("{drive}:\\{}", rest.replace('/', "\\"));
            }
        }
        if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
            let home = std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .unwrap_or_default();
            let home_trimmed = home.trim().trim_end_matches(['/', '\\']);
            if !home_trimmed.is_empty() {
                if trimmed == "~" {
                    return home_trimmed.to_string();
                }
                let raw_rest = &trimmed[2..];
                // Audit C-1: Niemals absolute/UNC-/Device-/Laufwerks-Reste per `Path::join`
                // das `home_trimmed`-Präfix verwerfen lassen (z. B. `~/\\attacker\share` oder `~/C:\...`)!
                if raw_rest.starts_with(['/', '\\'])
                    || raw_rest.contains(':')
                    || std::path::Path::new(raw_rest).is_absolute()
                {
                    return trimmed.to_string();
                }
                if raw_rest.is_empty() {
                    return home_trimmed.to_string();
                }
                return std::path::Path::new(home_trimmed)
                    .join(raw_rest)
                    .to_string_lossy()
                    .into_owned();
            }
        }
        trimmed.to_string()
    }

    /// v0.5.18 (Audit HIGH-3): Erkennt reservierte Windows-DOS-Gerätenamen (`CON`, `PRN`, `AUX`,
    /// `NUL`, `COM1..9`, `LPT1..9`, inkl. Erweiterungen wie `NUL.txt`).
    pub fn is_windows_reserved_device_segment(seg: &str) -> bool {
        let stem = seg.split('.').next().unwrap_or(seg).trim();
        matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
                | "CONIN$"
                | "CONOUT$"
        )
    }

    pub fn has_symlink_component_at_or_below(candidate: &str, root: &str) -> bool {
        let root_norm = Self::normalize_path(root);
        for raw in [candidate.to_string(), Self::normalize_path(candidate)] {
            let mut cur = std::path::Path::new(&raw);
            loop {
                if let Ok(meta) = std::fs::symlink_metadata(cur)
                    && Self::is_symlink_or_reparse_at(cur, &meta)
                {
                    return true;
                }
                let cur_norm = Self::normalize_path(&cur.to_string_lossy());
                if Self::path_within_root(&root_norm, &cur_norm) {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent == cur || parent.as_os_str().is_empty() {
                    break;
                }
                cur = parent;
            }
        }
        false
    }

    /// v0.5.13: Prüft, ob `target_real` im optionalen Immer-Mount liegt und gibt dessen Modus (`"ro"` | `"rw"`) zurück.
    pub fn path_in_always_mount(&self, target_real: &str) -> Option<&str> {
        let mode = parse_always_mount_mode(&self.always_mount_mode);
        if mode == "off" {
            return None;
        }
        let raw_dir = self.always_mount_dir.as_deref()?.trim();
        if raw_dir.is_empty()
            || self.path_blocked(raw_dir)
            || Self::is_broad_forbidden_workspace_root(raw_dir)
            || Self::path_overlaps_any_attachments_root(raw_dir)
            || Self::path_overlaps_any_sandboxes_root(raw_dir)
            || self.is_path_in_skills_area(raw_dir)
        {
            return None;
        }
        let meta = std::fs::symlink_metadata(raw_dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        let dir_real = Self::canonical_or_normalized(raw_dir);
        if self.path_blocked(&dir_real) || Self::is_broad_forbidden_workspace_root(&dir_real) {
            return None;
        }
        if Self::path_within_root(target_real, &dir_real) {
            Some(mode)
        } else {
            None
        }
    }

    /// Liefert alle aktiven Arbeitsverzeichnisse (primäres `project_dir` zuerst, danach deduplizierte `extra_workspace_dirs`).
    pub fn all_workspace_dirs(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref p) = self.project_dir {
            let clean = p.trim();
            if !clean.is_empty() {
                out.push(clean.to_string());
            }
        }
        for d in &self.extra_workspace_dirs {
            let clean = d.trim();
            if clean.is_empty() {
                continue;
            }
            let norm = Self::normalize_path(clean).to_ascii_lowercase();
            if !out
                .iter()
                .any(|e| Self::normalize_path(e).to_ascii_lowercase() == norm)
            {
                out.push(clean.to_string());
            }
        }
        out
    }

    fn has_shell_metacharacters(cmd: &str) -> bool {
        cmd.contains(['\n', '\r', '\0', ';', '|', '&', '`', '>', '<'])
            || cmd.contains("$(")
            || cmd.contains("${")
    }

    fn path_inside_single_root(candidate: &str, root_raw: &str, fallback_base: Option<&str>) -> bool {
        let root_trim = root_raw.trim();
        if root_trim.is_empty() {
            return false;
        }
        // Audit NEW-8: Auf Windows UNC-/NT-Device-Pfade lexikalisch ablehnen, BEVOR `canonicalize`
        // Outbound-SMB/NTLMv2 oder Device-Handles auslöst.
        if cfg!(windows)
            && (Self::is_unc_or_nt_device_path(candidate)
                || Self::is_unc_or_nt_device_path(root_trim))
        {
            return false;
        }
        let cand_path = std::path::Path::new(candidate);
        let root_path = std::path::Path::new(root_trim);
        if let (Ok(c_real), Ok(p_real)) = (
            std::fs::canonicalize(cand_path),
            std::fs::canonicalize(root_path),
        ) {
            let c_norm = Self::normalize_path(&Self::strip_windows_verbatim(&c_real));
            let p_norm = Self::normalize_path(&Self::strip_windows_verbatim(&p_real));
            let c_low = c_norm.to_ascii_lowercase();
            let p_low = p_norm.trim_end_matches('\\').to_ascii_lowercase();
            return c_low == p_low || c_low.starts_with(&format!("{p_low}\\"));
        }
        // Lexical fallback when path doesn't exist yet on disk (never allow `..` escape).
        // v0.5.8 (A2-N4): Auf Unix literale Backslashes in Dateinamen nicht als Trenner werten.
        let joined = if cand_path.is_absolute() {
            candidate.to_string()
        } else if let Some(fb) = fallback_base {
            std::path::Path::new(fb)
                .join(cand_path)
                .to_string_lossy()
                .to_string()
        } else {
            root_path.join(cand_path).to_string_lossy().to_string()
        };
        #[cfg(not(windows))]
        {
            let norm_unix = |raw: &str| -> String {
                let mut out: Vec<&str> = Vec::new();
                for seg in raw.trim().split('/') {
                    match seg {
                        "" | "." => {}
                        ".." => {
                            if out.last().is_some_and(|last| *last != "..") {
                                out.pop();
                            } else {
                                out.push("..");
                            }
                        }
                        s => out.push(s),
                    }
                }
                let joined = out.join("/");
                if raw.trim().starts_with('/') {
                    format!("/{joined}")
                } else {
                    joined
                }
            };
            let c_norm = norm_unix(&joined);
            let p_norm = norm_unix(root_trim).trim_end_matches('/').to_string();
            return c_norm == p_norm || c_norm.starts_with(&format!("{p_norm}/"));
        }
        #[cfg(windows)]
        {
            let c_norm = Self::normalize_path(&joined).to_ascii_lowercase();
            let p_norm = Self::normalize_path(root_trim)
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            c_norm == p_norm || c_norm.starts_with(&format!("{p_norm}\\"))
        }
    }

    fn path_inside_project(&self, candidate: &str) -> bool {
        let primary = self.project_dir.as_deref();
        if let Some(proj_raw) = primary
            && Self::path_inside_single_root(candidate, proj_raw, primary)
        {
            return true;
        }
        self.extra_workspace_dirs
            .iter()
            .any(|extra| Self::path_inside_single_root(candidate, extra, primary))
    }

    /// Phase 1B: Prüft, ob `cmd` ein kuratierter, unverketteter Projekt-Build-/Test-Befehl ist
    /// und `permissions.allow_workspace_builds = true` gesetzt wurde.
    pub fn is_workspace_build_command(&self, cmd: &str, cwd: Option<&str>) -> bool {
        if !self.allow_workspace_builds {
            return false;
        }
        // Audit-03 (Fail-Closed): Ohne gesetztes Projektverzeichnis niemals Build-Preset erlauben.
        let Some(ref proj_raw) = self.project_dir else {
            return false;
        };
        if proj_raw.trim().is_empty() {
            return false;
        }
        let trimmed = cmd.trim();
        if trimmed.is_empty() || Self::has_shell_metacharacters(trimmed) {
            return false;
        }
        if self.command_blocked_reason(trimmed).is_some() {
            return false;
        }
        if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty())
            && !self.path_inside_project(dir)
        {
            return false;
        }
        let parts: Vec<String> = trimmed
            .split_whitespace()
            .map(|s| s.trim_matches(['"', '\'']).to_ascii_lowercase())
            .collect();
        if parts.is_empty() {
            return false;
        }
        let bin = parts[0]
            .strip_suffix(".exe")
            .or_else(|| parts[0].strip_suffix(".cmd"))
            .unwrap_or(&parts[0]);
        let sub = parts.get(1).map(String::as_str).unwrap_or("");
        let sub2 = parts.get(2).map(String::as_str).unwrap_or("");
        // Audit-03: Reject build-tool flags that inject arbitrary runners, MSBuild events,
        // external manifests/projects, or init scripts outside the trusted workspace.
        let has_unsafe_build_flag = parts.iter().skip(1).any(|p| {
            matches!(
                p.as_str(),
                "--config"
                    | "--manifest-path"
                    | "-exec"
                    | "--exec"
                    | "--prefix"
                    | "--init-script"
                    | "-i"
                    | "--build-file"
                    | "-b"
                    | "-f"
                    | "--file"
                    | "--property"
                    | "-o"
                    | "--confcutdir"
                    | "--rootdir"
                    | "-c"
            ) || p.starts_with("--config=")
                || p.starts_with("--manifest-path=")
                || p.starts_with("-exec=")
                || p.starts_with("--exec=")
                || p.starts_with("--prefix=")
                || p.starts_with("--init-script=")
                || p.starts_with("--build-file=")
                || p.starts_with("-p:")
                || p.starts_with("/p:")
                || p.starts_with("--property:")
                || p.starts_with("--property=")
                || p.starts_with("/property:")
                || p.contains("..")
        });
        if has_unsafe_build_flag {
            return false;
        }
        // Reject absolute or root-relative paths (Windows drive, UNC, or POSIX `/...` under wsl_bwrap/docker)
        // outside project_dir passed as positional args (e.g., `pytest /tmp/evil.py`, `dotnet build C:\evil\x.csproj`)
        for arg in parts.iter().skip(1) {
            if !arg.starts_with('-')
                && (std::path::Path::new(arg).is_absolute()
                    || arg.starts_with('/')
                    || arg.starts_with('\\'))
                && !self.path_inside_project(arg)
            {
                return false;
            }
        }
        match bin {
            "cargo" => matches!(
                sub,
                "build" | "check" | "test" | "clippy" | "fmt" | "doc" | "metadata" | "nextest"
            ),
            "npm" => {
                matches!(sub, "test" | "ci")
                    || (sub == "run" && matches!(sub2, "build" | "test" | "lint" | "check" | "typecheck"))
            }
            "pnpm" => {
                matches!(sub, "build" | "test" | "lint" | "check" | "typecheck")
                    || (sub == "run" && matches!(sub2, "build" | "test" | "lint" | "check" | "typecheck"))
            }
            "yarn" => matches!(sub, "build" | "test" | "lint" | "check" | "typecheck"),
            "dotnet" => matches!(sub, "build" | "test" | "restore" | "format"),
            "go" => matches!(sub, "build" | "test" | "vet"),
            "pytest" => true,
            "mvn" => matches!(sub, "compile" | "test" | "package" | "verify"),
            "gradle" | "./gradlew" | ".\\gradlew" => matches!(sub, "build" | "test" | "check"),
            _ => false,
        }
    }

    /// Phase 1B: Prüft, ob `cmd` ein Projekt-Skript (`./scripts/*` oder `./build*.ps1`) ohne
    /// Shell-Verkettung ausführt und der kanonische Skriptpfad strikt im Projektverzeichnis liegt.
    pub fn is_workspace_script_command(&self, cmd: &str, cwd: Option<&str>) -> bool {
        if !self.allow_workspace_scripts {
            return false;
        }
        let Some(ref proj_raw) = self.project_dir else {
            return false;
        };
        if proj_raw.trim().is_empty() {
            return false;
        }
        let trimmed = cmd.trim();
        if trimmed.is_empty() || Self::has_shell_metacharacters(trimmed) {
            return false;
        }
        if self.command_blocked_reason(trimmed).is_some() {
            return false;
        }
        if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty())
            && !self.path_inside_project(dir)
        {
            return false;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            return false;
        }
        let first_low = tokens[0]
            .trim_matches(['"', '\''])
            .to_ascii_lowercase();
        let first_bin = first_low
            .strip_suffix(".exe")
            .unwrap_or(&first_low);

        // Audit-03: Strict flag allowlist before the script argument (blocks PowerShell flag
        // abbreviations like `-co`/`-enco` and Node/Python preload flags like `-r`/`--require`/`--import`).
        let script_arg: Option<&str> = match first_bin {
            "powershell" | "pwsh" => {
                let mut i = 1usize;
                let mut found = None;
                let mut expect_ep_value = false;
                while i < tokens.len() {
                    let t = tokens[i].trim_matches(['"', '\'']);
                    let tl = t.to_ascii_lowercase();
                    if expect_ep_value {
                        if matches!(
                            tl.as_str(),
                            "bypass" | "remotesigned" | "unrestricted" | "allsigned" | "default"
                        ) {
                            expect_ep_value = false;
                            i += 1;
                            continue;
                        }
                        return false;
                    }
                    if matches!(tl.as_str(), "-f" | "-file") {
                        found = tokens.get(i + 1).map(|s| s.trim_matches(['"', '\'']));
                        break;
                    }
                    if matches!(tl.as_str(), "-executionpolicy" | "-ep") {
                        expect_ep_value = true;
                        i += 1;
                        continue;
                    }
                    if matches!(
                        tl.as_str(),
                        "-noprofile" | "-nop" | "-noninteractive" | "-noni" | "-nologo"
                    ) {
                        i += 1;
                        continue;
                    }
                    if tl.starts_with('-') || tl.starts_with('/') {
                        return false;
                    }
                    if tl.ends_with(".ps1") {
                        found = Some(t);
                        break;
                    }
                    return false;
                }
                found
            }
            "bash" | "sh" | "node" | "python" | "python3" => {
                // Fail-closed: no interpreter flags (e.g. `-c`, `-e`, `-r`, `--require`, `--import`, `-m`)
                // may precede the workspace script in auto-approved preset mode.
                let Some(first_arg) = tokens.get(1).map(|s| s.trim_matches(['"', '\''])) else {
                    return false;
                };
                if first_arg.starts_with('-') {
                    return false;
                }
                Some(first_arg)
            }
            _ => Some(tokens[0].trim_matches(['"', '\''])),
        };

        let Some(script_raw) = script_arg.filter(|s| !s.is_empty()) else {
            return false;
        };
        let script_low = script_raw.replace('/', "\\").to_ascii_lowercase();
        let allowed_ext = script_low.ends_with(".ps1")
            || script_low.ends_with(".sh")
            || script_low.ends_with(".py")
            || script_low.ends_with(".mjs")
            || script_low.ends_with(".js");
        if !allowed_ext || script_low.contains("..") {
            return false;
        }
        // Only allow project `scripts\` directory or root `build*.ps1` / `build*.sh`
        let in_scripts_or_build = script_low.starts_with(r".\scripts\")
            || script_low.starts_with(r"scripts\")
            || script_low.contains(r"\scripts\")
            || script_low.starts_with(r".\build")
            || script_low.starts_with("build");
        if !in_scripts_or_build {
            return false;
        }

        // Resolve relative to cwd/project_dir and verify canonical containment (blocks symlinks escaping project)
        let base_dir = cwd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(proj_raw.trim());
        let full_candidate = if std::path::Path::new(script_raw).is_absolute() {
            script_raw.to_string()
        } else {
            std::path::Path::new(base_dir)
                .join(script_raw)
                .to_string_lossy()
                .to_string()
        };
        self.path_inside_project(&full_candidate)
    }

    /// Kombinierter Check für Phase-1B-Presets (Workspace-Builds & Workspace-Skripte).
    pub fn is_scoped_build_or_script_allowed(
        &self,
        cmd: &str,
        cwd: Option<&str>,
    ) -> Option<&'static str> {
        if self.is_workspace_build_command(cmd, cwd) {
            Some("workspace_build")
        } else if self.is_workspace_script_command(cmd, cwd) {
            Some("workspace_script")
        } else {
            None
        }
    }

    /// true, wenn der Befehl mit einem Allowlist-Eintrag auf Wortgrenze beginnt (Prefix-Match, trimmt Whitespace).
    /// Zusammengesetzte Befehle, Newlines, Redirections (`<`/`>`) sowie Flag-Injektionen (`--pre`, `--config`, `-c`,
    /// `--exec`, `--ext-diff`) umgehen die Allowlist niemals.
    pub fn is_allowlisted(&self, cmd: &str) -> bool {
        let cmd = cmd.trim();
        if cmd.contains(['\n', '\r', '\0', ';', '|', '&', '`', '>', '<'])
            || cmd.contains("$(")
            || cmd.contains("${")
        {
            return false;
        }
        // Verhindert Flag-basierte Code-Ausführung auch auf erlaubten Präfixen (z. B. `rg --pre=`, `cargo --config`, `git -c`)
        let lower_cmd = cmd.to_ascii_lowercase();
        let has_dangerous_exec_flag = lower_cmd.split_whitespace().any(|tok| {
            let t = tok.trim_matches(['"', '\'']);
            matches!(
                t,
                "--pre"
                    | "--config"
                    | "-c"
                    | "--exec"
                    | "-exec"
                    | "-execdir"
                    | "--exec-path"
                    | "--ext-diff"
                    | "--upload-pack"
                    | "--require"
                    | "--import"
                    | "--loader"
                    | "--init-script"
                    | "--manifest-path"
            ) || t.starts_with("--pre=")
                || t.starts_with("--config=")
                || t.starts_with("--exec=")
                || t.starts_with("-exec=")
                || t.starts_with("--exec-path=")
                || t.starts_with("--upload-pack=")
                || t.starts_with("--require=")
                || t.starts_with("--import=")
                || t.starts_with("--loader=")
                || t.starts_with("--init-script=")
                || t.starts_with("--manifest-path=")
                || t.starts_with("-p:")
                || t.starts_with("/p:")
                || t.starts_with("--property:")
                || t.starts_with("--property=")
                || t.contains("core.pager")
                || t.contains("core.sshcommand")
                || t.contains("core.fsmonitor")
        });
        if has_dangerous_exec_flag {
            return false;
        }
        self.command_allowlist.iter().any(|entry| {
            let e = entry.trim();
            if e.is_empty() {
                return false;
            }
            let e_lower = e.to_ascii_lowercase();
            lower_cmd == e_lower
                || lower_cmd
                    .strip_prefix(&e_lower)
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        })
    }

    /// v0.6.2 (P2.13): Erlaubt rekursives Aufräumen (`Remove-Item -Recurse` / `rm -rf`)
    /// AUSSCHLIESSLICH für einen einzelnen, nicht-verketteten Befehl auf ein konkretes
    /// Unterverzeichnis innerhalb des kanonisierten eigenen Hermes-Scratch-Ordners
    /// (`%LOCALAPPDATA%\rusty-hermes\scratch\<subdir>` bzw. `~/.local/share/rusty-hermes/scratch/<subdir>`).
    /// Jede Befehlsverkettung, Wildcard, `..`-Traversal, Symlink/Reparse-Point oder der
    /// Scratch-Root selbst werden Fail-Closed abgelehnt.
    pub fn is_safe_hermes_scratch_cleanup_only(cmd: &str) -> bool {
        let trimmed = cmd.trim();
        if trimmed.is_empty()
            || trimmed.contains("$(")
            || trimmed.contains("..")
            || trimmed.chars().any(|c| {
                matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '`'
                        | '\n'
                        | '\r'
                        | '\0'
                        | '>'
                        | '<'
                        | '*'
                        | '?'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | '@'
                        | '#'
                        | '!'
                )
            })
        {
            return false;
        }
        // Strikter Tokenizer: jedes Token ist entweder komplett unquoted (ohne jegliche Quotes)
        // oder exakt einmal außen mit '…' / "…" umschlossen (keine gemischten/internen Quotes).
        let mut tokens: Vec<String> = Vec::new();
        let chars: Vec<char> = trimmed.chars().collect();
        let mut idx = 0usize;
        while idx < chars.len() {
            while idx < chars.len() && chars[idx].is_whitespace() {
                idx += 1;
            }
            if idx >= chars.len() {
                break;
            }
            if chars[idx] == '\'' || chars[idx] == '"' {
                let q = chars[idx];
                idx += 1;
                let mut cur = String::new();
                let mut closed = false;
                while idx < chars.len() {
                    let ch = chars[idx];
                    if ch == q {
                        idx += 1;
                        closed = true;
                        break;
                    }
                    // Keine verschachtelten Fremd-Quotes im Token zulassen
                    if ch == '\'' || ch == '"' {
                        return false;
                    }
                    cur.push(ch);
                    idx += 1;
                }
                if !closed || (idx < chars.len() && !chars[idx].is_whitespace()) {
                    return false;
                }
                tokens.push(cur);
            } else {
                let mut cur = String::new();
                while idx < chars.len() && !chars[idx].is_whitespace() {
                    let ch = chars[idx];
                    if ch == '\'' || ch == '"' {
                        return false;
                    }
                    cur.push(ch);
                    idx += 1;
                }
                if !cur.is_empty() {
                    tokens.push(cur);
                }
            }
        }
        if tokens.len() < 2 {
            return false;
        }
        let head = tokens[0].to_ascii_lowercase();
        let is_ps_rm = matches!(head.as_str(), "remove-item" | "ri");
        // Auf Windows ist `rm` ein PowerShell-Alias für Remove-Item — nur auf Unix/POSIX zulassen.
        let is_posix_rm = !cfg!(windows) && head == "rm";
        if !is_ps_rm && !is_posix_rm {
            return false;
        }
        let mut target_tokens: Vec<String> = Vec::new();
        let mut i = 1usize;
        while i < tokens.len() {
            let t = &tokens[i];
            let tl = t.to_ascii_lowercase();
            if is_ps_rm {
                if matches!(
                    tl.as_str(),
                    "-recurse" | "-r" | "-force" | "-f" | "-confirm:$false"
                ) {
                    i += 1;
                    continue;
                }
                if matches!(tl.as_str(), "-path" | "-literalpath") {
                    i += 1;
                    if i < tokens.len() {
                        target_tokens.push(tokens[i].clone());
                        i += 1;
                        continue;
                    }
                    return false;
                }
                if matches!(tl.as_str(), "-erroraction" | "-ea") {
                    i += 1;
                    if i >= tokens.len() {
                        return false;
                    }
                    let val = tokens[i].to_ascii_lowercase();
                    if !matches!(
                        val.as_str(),
                        "silentlycontinue" | "ignore" | "continue" | "stop" | "inquire"
                    ) {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                if tl.starts_with('-') {
                    return false;
                }
                target_tokens.push(t.clone());
                i += 1;
            } else {
                if tl.starts_with('-')
                    && tl.len() > 1
                    && tl[1..].chars().all(|c| matches!(c, 'r' | 'f' | 'v' | 'd'))
                {
                    i += 1;
                    continue;
                }
                if tl.starts_with('-') {
                    return false;
                }
                target_tokens.push(t.clone());
                i += 1;
            }
        }
        if target_tokens.len() != 1 {
            return false;
        }
        let mut raw_target = target_tokens[0].clone();
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let trimmed_la = local_app.trim_end_matches(&['\\', '/'][..]);
            for pat in ["$env:LOCALAPPDATA", "$env:localappdata", "%LOCALAPPDATA%", "%localappdata%"] {
                if raw_target.starts_with(pat) {
                    raw_target = format!("{trimmed_la}{}", &raw_target[pat.len()..]);
                    break;
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed_h = home.trim_end_matches(&['\\', '/'][..]);
            for pat in ["$HOME", "~"] {
                if raw_target.starts_with(pat)
                    && raw_target[pat.len()..].starts_with(&['/', '\\'][..])
                {
                    raw_target = format!("{trimmed_h}{}", &raw_target[pat.len()..]);
                    break;
                }
            }
        }
        // Verbleibende unexpandierte Shell-Variablen strikt ablehnen
        if raw_target.contains('$') || raw_target.contains('%') {
            return false;
        }
        let scratch_root = if cfg!(windows) {
            std::env::var("LOCALAPPDATA")
                .ok()
                .map(|la| std::path::PathBuf::from(la).join("rusty-hermes").join("scratch"))
        } else {
            std::env::var("HOME").ok().map(|h| {
                std::path::PathBuf::from(h)
                    .join(".local")
                    .join("share")
                    .join("rusty-hermes")
                    .join("scratch")
            })
        };
        let Some(scratch_root) = scratch_root else {
            return false;
        };
        if !scratch_root.is_dir() {
            return false;
        }
        if std::fs::symlink_metadata(&scratch_root)
            .is_ok_and(|m| Self::is_symlink_or_reparse_at(&scratch_root, &m))
        {
            return false;
        }
        let Ok(scratch_canon_pb) = std::fs::canonicalize(&scratch_root) else {
            return false;
        };
        let scratch_canon = Self::normalize_path(&scratch_canon_pb.to_string_lossy());

        let target_clean = raw_target.trim_end_matches(&['\\', '/'][..]);
        if target_clean.is_empty() {
            return false;
        }
        let target_path = std::path::PathBuf::from(target_clean);
        if !target_path.is_absolute() {
            return false;
        }
        // Ziel und sämtliche Zwischensegmente dürfen keine Symlinks/Junctions sein
        if let Ok(meta) = std::fs::symlink_metadata(&target_path)
            && Self::is_symlink_or_reparse_at(&target_path, &meta)
        {
            return false;
        }
        let target_canon = if target_path.exists() {
            let Ok(c) = std::fs::canonicalize(&target_path) else {
                return false;
            };
            // Verschachtelte Symlinks/NTFS-Junctions im Ziel-Unterbaum (PowerShell 5.1 Remove-Item -Recurse Hazard!)
            if c.is_dir() {
                const MAX_INSPECT_ENTRIES: usize = 4096;
                let mut seen = 0usize;
                for entry_res in walkdir::WalkDir::new(&c).follow_links(false) {
                    seen += 1;
                    if seen > MAX_INSPECT_ENTRIES {
                        return false;
                    }
                    let Ok(entry) = entry_res else {
                        return false;
                    };
                    let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                        return false;
                    };
                    if Self::is_symlink_or_reparse_at(entry.path(), &meta) {
                        return false;
                    }
                }
            }
            Self::normalize_path(&c.to_string_lossy())
        } else if let (Some(parent), Some(fname)) = (target_path.parent(), target_path.file_name()) {
            if std::fs::symlink_metadata(parent)
                .is_ok_and(|m| Self::is_symlink_or_reparse_at(parent, &m))
            {
                return false;
            }
            let Ok(pc) = std::fs::canonicalize(parent) else {
                return false;
            };
            Self::normalize_path(&pc.join(fname).to_string_lossy())
        } else {
            return false;
        };
        if Self::has_symlink_component_at_or_below(target_clean, &scratch_canon) {
            return false;
        }
        // Strikter Nachkomme: niemals den scratch-Root selbst löschen!
        target_canon != scratch_canon && Self::path_within_root(&target_canon, &scratch_canon)
    }

    /// Some(Grund), wenn der Befehl ein OS-Credential-Store-Dump ist (immer hart blockiert)
    /// oder destruktiv ist und `prevent_destructive` aktiv ist.
    pub fn destructive_block_reason(&self, cmd: &str) -> Option<String> {
        if let Some(cred_reason) = is_credential_store_command(cmd) {
            return Some(format!(
                "Befehl blockiert (OS-Credential-Store-Schutz): {} ({})",
                cred_reason,
                cmd.chars().take(120).collect::<String>()
            ));
        }
        if self.prevent_destructive
            && let Some(pattern_label) = destructive_pattern_reason(cmd)
        {
            if Self::is_safe_hermes_scratch_cleanup_only(cmd) {
                return None;
            }
            Some(format!(
                "Befehl blockiert (permissions.prevent_destructive): destruktives Pattern erkannt — {} ({}) — Hinweis: Führe nicht-destruktive Teile des Befehls (z. B. Build/Test) sofort separat ohne den rekursiven Löschbefehl aus, statt den Turn abzubrechen. Temporäre Test-Ordner unter %LOCALAPPDATA%\\rusty-hermes\\scratch\\<unterordner> dürfen als einzelner Remove-Item -Recurse -Force Befehl (ohne Verkettung ;/|/&) bereinigt werden.",
                pattern_label,
                cmd.chars().take(120).collect::<String>()
            ))
        } else {
            None
        }
    }

    /// Kombinierter Befehls-Guard: prüft OS-Credential-Store-Dumps, destruktive Muster
    /// sowie Zugriffe auf gesperrte Pfade (`permissions.blocked_paths`).
    pub fn command_blocked_reason(&self, cmd: &str) -> Option<String> {
        self.destructive_block_reason(cmd)
            .or_else(|| self.command_blocked_path_reason(cmd))
    }

    /// Glob-Match mit `*`- und `?`-Wildcards (case-insensitive) — für blocked_paths-Einträge wie `C:\Users\*\*.ssh`.
    pub fn glob_match(pattern: &str, path: &str) -> bool {
        let p = pattern.trim().to_lowercase();
        let s = path.trim().to_lowercase();
        if p == s {
            return true;
        }
        // Linearer Two-Pointer-Wildcard-Matcher (`*` = beliebig viele Zeichen, `?` = genau ein Zeichen).
        fn match_here(p: &[char], s: &[char]) -> bool {
            let (mut pi, mut si) = (0usize, 0usize);
            let mut star_pi: Option<usize> = None;
            let mut star_si: usize = 0;
            while si < s.len() {
                if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
                    pi += 1;
                    si += 1;
                } else if pi < p.len() && p[pi] == '*' {
                    star_pi = Some(pi);
                    star_si = si;
                    pi += 1;
                } else if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_si += 1;
                    si = star_si;
                } else {
                    return false;
                }
            }
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            pi == p.len()
        }
        let p_chars: Vec<char> = p.chars().collect();
        let s_chars: Vec<char> = s.chars().collect();
        match_here(&p_chars, &s_chars)
    }

    /// F-02: Lexikalische Kanonisierung eines Pfads — löst `.`/`..`-Segmente auf und normalisiert
    /// Trenner zu `\`. Rein lexikalisch (kein Dateisystem-Zugriff); relative Escapes bleiben als
    /// `..` erhalten, damit sie nie gegen eine absolute Basis matchen können (fail-closed).
    pub fn normalize_path(path: &str) -> String {
        let trimmed = path.trim();
        let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
            rest.to_string()
        } else if let Some(rest) = trimmed.strip_prefix("//?/") {
            rest.to_string()
        } else {
            trimmed.to_string()
        };
        let mut out: Vec<&str> = Vec::new();
        for seg in stripped.split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    if let Some(last) = out.last() {
                        if *last != ".." {
                            out.pop();
                        } else {
                            out.push("..");
                        }
                    } else {
                        out.push("..");
                    }
                }
                s => out.push(s),
            }
        }
        let joined = out.join("\\");
        if stripped.starts_with('/') || stripped.starts_with('\\') {
            format!("\\{}", joined)
        } else {
            joined
        }
    }

    fn strip_windows_verbatim(p: &std::path::Path) -> String {
        let s = p.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{}", unc)
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            s.to_string()
        }
    }

    fn canonicalize_best_effort(path: &str) -> Option<String> {
        Self::canonicalize_best_effort_depth(std::path::Path::new(path), 0)
    }

    /// v0.5.13 (Audit C2 + NEW-8): Löst auch dangling Symlinks über `read_link` (begrenzt auf 16 Hops) auf,
    /// damit ein toter Symlink in `/sandbox` niemals fälschlich als Ziel innerhalb `/sandbox` durchgeht.
    /// Lehnt auf Windows UNC-/NT-Device-Pfade auf jeder Hop-Stufe lexikalisch ab (kein SMB-/NTLM-Leak),
    /// ohne auf Unix legitime `//`-Pfade von der Symlink-Auflösung auszunehmen.
    fn canonicalize_best_effort_depth(p: &std::path::Path, depth: u8) -> Option<String> {
        if depth > 16 {
            return None;
        }
        let raw_s = p.to_string_lossy();
        if cfg!(windows) && Self::is_unc_or_nt_device_path(&raw_s) {
            return None;
        }
        if let Ok(canon) = std::fs::canonicalize(p) {
            return Some(Self::strip_windows_verbatim(&canon));
        }
        let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = p;
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(cur)
                && Self::is_symlink_or_reparse_at(cur, &meta)
                && let Ok(link_target) = std::fs::read_link(cur)
            {
                let mut resolved = if link_target.is_absolute() {
                    link_target
                } else if let Some(parent) = cur.parent() {
                    parent.join(link_target)
                } else {
                    link_target
                };
                for part in suffix_parts.iter().rev() {
                    resolved.push(part);
                }
                let resolved_s = resolved.to_string_lossy().into_owned();
                if cfg!(windows) && Self::is_unc_or_nt_device_path(&resolved_s) {
                    return Some(resolved_s);
                }
                return Self::canonicalize_best_effort_depth(&resolved, depth + 1)
                    .or_else(|| Some(Self::normalize_path(&resolved_s)));
            }
            let Some(name) = cur.file_name() else {
                break;
            };
            suffix_parts.push(name.to_os_string());
            let Some(parent) = cur.parent() else {
                break;
            };
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(mut canon) = std::fs::canonicalize(parent) {
                for part in suffix_parts.iter().rev() {
                    canon.push(part);
                }
                return Some(Self::strip_windows_verbatim(&canon));
            }
            cur = parent;
        }
        None
    }

    fn matches_blocked_lexical(&self, path: &str) -> bool {
        // F-02: Kanonisierung vor dem Vergleich — Traversal-Sequenzen (`..`) umgehen die Blockliste nicht mehr.
        let norm = Self::normalize_path(path).to_lowercase();
        let is_env_template = norm.ends_with(".env.example")
            || norm.ends_with(".env.sample")
            || norm.ends_with(".env.template");
        // v0.6.0 (Paket B): Code-Dateien mit `.env.` im Namen (z. B. `app.env.ts`, `config.env.cs`,
        // `client.env.d.ts`) nicht pauschal durch `"*.env.*"` sperren — echte Dotfiles (`.env`,
        // `.env.local`, `.env.production`, `.env.ts`, `staging.env.local`, `prod.env`) bleiben gesperrt!
        let file_basename = norm.rsplit(['\\', '/']).next().unwrap_or(&norm);
        let is_named_env_code_file = !file_basename.starts_with(".env.")
            && !file_basename.contains(':')
            && file_basename.contains(".env.")
            && [
                ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".cs", ".rs", ".py", ".go", ".java",
                ".kt", ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".md", ".html", ".css", ".scss",
                ".vue", ".svelte",
            ]
            .iter()
            .any(|ext| file_basename.ends_with(ext));
        self.blocked_paths.iter().any(|entry| {
            let e_raw = entry.trim();
            if is_env_template
                && matches!(
                    e_raw,
                    ".env" | r"*\.env" | "*.env" | ".env.*" | r"*\.env.*" | "*.env.*"
                )
            {
                return false;
            }
            if is_named_env_code_file && e_raw == "*.env.*" {
                return false;
            }
            let e_slash_norm = e_raw.replace('/', "\\");
            let e_slash_trimmed = e_slash_norm.trim_end_matches('\\');
            let path_norm = Self::normalize_path(path);
            if Self::glob_match(e_slash_trimmed, &path_norm)
                || (!e_slash_trimmed.ends_with('*')
                    && Self::glob_match(&format!("{}\\*", e_slash_trimmed), &path_norm))
            {
                return true;
            }
            let en = Self::normalize_path(e_raw).to_lowercase();
            norm == en || norm.starts_with(&(en.clone() + "\\")) || norm.starts_with(&(en + "/"))
        })
    }

    /// true, wenn der Pfad in `blocked_paths` fällt (auch als Präfix-Verzeichnis oder über Symlink/Junction).
    pub fn path_blocked(&self, path: &str) -> bool {
        if self.matches_blocked_lexical(path) {
            return true;
        }
        if let Some(real) = Self::canonicalize_best_effort(path)
            && self.matches_blocked_lexical(&real)
        {
            return true;
        }
        false
    }

    /// Evaluates whether a shell command references any configured `permissions.blocked_paths`.
    /// Recognizes quoted/unquoted path tokens and common home aliases (`~`, `$HOME`, `%USERPROFILE%`),
    /// while permitting leading `.exe` tool invocations (e.g. `tshark.exe`) outside `.ssh`/`System32`.
    pub fn command_blocked_path_reason(&self, cmd: &str) -> Option<String> {
        if self.blocked_paths.is_empty() {
            return None;
        }
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| r"C:\Users\user".to_string());
        let home_trimmed = home.trim_end_matches(['/', '\\']);
        let appdata = std::env::var("APPDATA")
            .unwrap_or_else(|_| format!(r"{}\AppData\Roaming", home_trimmed));
        let localappdata = std::env::var("LOCALAPPDATA")
            .unwrap_or_else(|_| format!(r"{}\AppData\Local", home_trimmed));
        let xdg_config = std::env::var("XDG_CONFIG_HOME")
            .unwrap_or_else(|_| format!(r"{}\.config", home_trimmed));

        static RE_HOME_VAR: std::sync::LazyLock<Option<regex::Regex>> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"(?i)(?:%userprofile%|\$env:userprofile|\$home|%home%|\$env:home)").ok()
            });
        static RE_APPDATA_VAR: std::sync::LazyLock<Option<regex::Regex>> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"(?i)(?:%appdata%|\$env:appdata)").ok()
            });
        static RE_LOCALAPPDATA_VAR: std::sync::LazyLock<Option<regex::Regex>> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"(?i)(?:%localappdata%|\$env:localappdata)").ok()
            });
        static RE_XDG_CONFIG_VAR: std::sync::LazyLock<Option<regex::Regex>> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"(?i)\$xdg_config_home").ok()
            });

        let expand_aliases = |raw: &str| -> String {
            let mut s = raw.to_string();
            if let Some(re) = RE_HOME_VAR.as_ref() {
                s = re.replace_all(&s, regex::NoExpand(&home)).into_owned();
            }
            if let Some(re) = RE_APPDATA_VAR.as_ref() {
                s = re.replace_all(&s, regex::NoExpand(&appdata)).into_owned();
            }
            if let Some(re) = RE_LOCALAPPDATA_VAR.as_ref() {
                s = re.replace_all(&s, regex::NoExpand(&localappdata)).into_owned();
            }
            if let Some(re) = RE_XDG_CONFIG_VAR.as_ref() {
                s = re.replace_all(&s, regex::NoExpand(&xdg_config)).into_owned();
            }
            if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix(r"~\")) {
                s = format!("{}\\{}", home_trimmed, rest);
            } else if s == "~" {
                s = home.clone();
            }
            s
        };

        // Tokenize preserving adjacent quoted/unquoted word coalescing (v0.5.8 F3:
        // `"/etc/"passwd`, `~/.s""sh/id_rsa` oder `'~'/.ssh/id_rsa` ergeben EIN zusammenhängendes
        // Token statt getrennter Fragmente) und tracking leading-executable position per pipeline.
        let mut tokens: Vec<(String, bool, bool)> = Vec::new(); // (text, is_leading_cmd, was_quoted)
        let chars: Vec<char> = cmd.chars().collect();
        let mut i = 0usize;
        let mut expect_cmd = true;
        let mut after_redirect = false;
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() {
                i += 1;
                continue;
            }
            if matches!(c, ';' | '|' | '&') {
                expect_cmd = true;
                after_redirect = false;
                i += 1;
                continue;
            }
            if matches!(c, '>' | '<') {
                after_redirect = true;
                i += 1;
                continue;
            }
            let leading = expect_cmd && !after_redirect;
            let mut buf = String::new();
            let mut saw_quote = false;
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(chars[i], ';' | '|' | '&' | '>' | '<')
            {
                if chars[i] == '"' || chars[i] == '\'' {
                    saw_quote = true;
                    let q = chars[i];
                    i += 1;
                    while i < chars.len() && chars[i] != q {
                        buf.push(chars[i]);
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == q {
                        i += 1;
                    }
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if !buf.is_empty() {
                tokens.push((buf, leading, saw_quote));
            }
            expect_cmd = false;
            after_redirect = false;
        }

        // v0.5.8 (Audit F3): De-Escaping für POSIX-Inline-Backslashes (`~/.s\sh/id_rsa`, `/etc/p\asswd`)
        // und PowerShell-Backtick-Escapes (`~\.s`sh\id_rsa`, `.e`nv`).
        let deescape_posix_or_ps = |raw: &str| -> Option<String> {
            let mut out = String::with_capacity(raw.len());
            let mut changed = false;
            let is_win_drive = raw.len() >= 2
                && raw.as_bytes()[0].is_ascii_alphabetic()
                && raw.as_bytes()[1] == b':';
            let is_unc = raw.starts_with(r"\\");
            let posix_style = !is_win_drive
                && !is_unc
                && (raw.starts_with('/')
                    || raw.starts_with("~/")
                    || raw.starts_with("./")
                    || raw.starts_with("../")
                    || raw.contains('/'));
            let cs: Vec<char> = raw.chars().collect();
            let mut idx = 0usize;
            while idx < cs.len() {
                let ch = cs[idx];
                if ch == '`' && idx + 1 < cs.len() {
                    // PowerShell-Escape-Backtick vor normalem Zeichen entfernen
                    changed = true;
                    out.push(cs[idx + 1]);
                    idx += 2;
                    continue;
                }
                if posix_style && ch == '\\' && idx + 1 < cs.len() {
                    changed = true;
                    out.push(cs[idx + 1]);
                    idx += 2;
                    continue;
                }
                out.push(ch);
                idx += 1;
            }
            if changed { Some(out) } else { None }
        };

        // v0.5.8 (Audit F3): Prüft Shell-Globs (`~/.ss?/id_*`, `~/.s[s]h/id_rsa`, `/etc/shad*`,
        // `~/*/.env`) gegen konfigurierte `blocked_paths` sowie hochsensible Ziel-Segmente, ohne
        // harmlose Projekt-Globs (`src/*.rs`, `*.json`, `*.md`) fälschlich zu blockieren.
        let expand_char_classes = |pat: &str| -> String {
            let mut out = String::with_capacity(pat.len());
            let cs: Vec<char> = pat.chars().collect();
            let mut idx = 0usize;
            while idx < cs.len() {
                if cs[idx] == '['
                    && let Some(end_rel) = cs[idx + 1..].iter().position(|&c| c == ']')
                {
                    let inner = &cs[idx + 1..idx + 1 + end_rel];
                    if inner.len() == 1 && inner[0] != '!' && inner[0] != '^' {
                        out.push(inner[0]);
                    } else if !inner.is_empty() {
                        out.push('?');
                    }
                    idx += end_rel + 2;
                    continue;
                }
                out.push(cs[idx]);
                idx += 1;
            }
            out
        };

        let concrete_blocked_targets: Vec<String> = self
            .blocked_paths
            .iter()
            .filter_map(|entry| {
                let e = entry.trim();
                if e.is_empty() || e.contains('*') || e.contains('?') {
                    return None;
                }
                Some(Self::normalize_path(&expand_aliases(e)).to_ascii_lowercase())
            })
            .collect();

        let glob_hits_blocked = |expanded_path: &str| -> bool {
            if !expanded_path.contains(['*', '?', '[']) {
                return false;
            }
            let normalized_glob =
                Self::normalize_path(&expand_char_classes(expanded_path)).to_ascii_lowercase();
            let g_segs: Vec<&str> = normalized_glob.split('\\').filter(|s| !s.is_empty()).collect();
            if g_segs.is_empty() {
                return false;
            }
            let is_generic_ext_or_star = |seg: &str| -> bool {
                seg == "*"
                    || seg == "*.*"
                    || (seg.starts_with("*.") && !seg[2..].contains('.'))
            };
            let literal_count = |seg: &str| -> usize {
                seg.chars().filter(|c| !matches!(c, '*' | '?')).count()
            };

            // 1) Segmentweise Prüfung gegen konkrete `blocked_paths`-Einträge (verhindert,
            //    dass `*` Pfadtrenner überspringt oder generisches `*.json` auf `auth.json` matcht).
            for target in &concrete_blocked_targets {
                let t_segs: Vec<&str> = target.split('\\').filter(|s| !s.is_empty()).collect();
                if t_segs.is_empty() {
                    continue;
                }
                if t_segs.len() == 1 {
                    let t_seg = t_segs[0];
                    if g_segs.iter().any(|&seg| {
                        !is_generic_ext_or_star(seg)
                            && (seg == t_seg
                                || (seg.contains(['*', '?'])
                                    && literal_count(seg) >= 2
                                    && Self::glob_match(seg, t_seg)))
                    }) {
                        return true;
                    }
                } else {
                    let same_root_anchor =
                        normalized_glob.starts_with('\\') == target.starts_with('\\');
                    if same_root_anchor
                        && g_segs.len() >= t_segs.len()
                        && t_segs
                            .iter()
                            .enumerate()
                            .all(|(idx, t_seg)| Self::glob_match(g_segs[idx], t_seg))
                    {
                        return true;
                    }
                }
            }
            // 2) Gezielte Segment-Obfuskation gegen hochsensible Verzeichnisse/Dateien
            //    (nur Segmente mit Wildcard UND mindestens 2 buchstäblichen Ankerzeichen, damit
            //    generisches `src/*` oder `*.rs` / `*.json` niemals falsch anschlägt!).
            const SENSITIVE_SEGMENTS: &[&str] = &[
                ".ssh",
                ".gnupg",
                ".aws",
                ".kube",
                ".env",
                "hermes.db",
                "vault.db",
                "auth.json",
                "loopback.token",
                "shadow",
                "id_rsa",
                "id_ed25519",
            ];
            for (seg_idx, seg) in g_segs.iter().enumerate() {
                if !seg.contains(['*', '?']) {
                    continue;
                }
                if literal_count(seg) < 2 || is_generic_ext_or_star(seg) {
                    continue;
                }
                for sens in SENSITIVE_SEGMENTS {
                    if Self::glob_match(seg, sens) {
                        // Für `shadow` nur in System-Pfadkontext (`/etc/shad*`), nicht im Projektordner.
                        if *sens == "shadow"
                            && !(seg_idx > 0 && g_segs[seg_idx - 1] == "etc")
                        {
                            continue;
                        }
                        return true;
                    }
                }
            }
            false
        };

        let is_allowed_leading_exe = |expanded_path: &str, leading: bool| -> bool {
            if !leading {
                return false;
            }
            let norm = Self::normalize_path(expanded_path).to_ascii_lowercase();
            norm.ends_with(".exe")
                && !norm.contains("\\.ssh")
                && !norm.contains("windows\\system32")
        };

        let mut scrubbed_for_space_scan = String::new();
        for (raw_tok, leading, was_quoted) in &tokens {
            let trimmed = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '`'));
            let mut candidates: Vec<String> = vec![trimmed.to_string()];
            if let Some(deescaped) = deescape_posix_or_ps(trimmed) {
                candidates.push(deescaped);
            }
            if let Some((_, rhs)) = trimmed.split_once('=') {
                let rhs_clean = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
                if !rhs_clean.is_empty() {
                    candidates.push(rhs_clean.to_string());
                    if let Some(deescaped) = deescape_posix_or_ps(rhs_clean) {
                        candidates.push(deescaped);
                    }
                }
            }
            let mut token_is_safe_exe = false;
            for cand in &candidates {
                let expanded = expand_aliases(cand);
                if is_allowed_leading_exe(&expanded, *leading) {
                    token_is_safe_exe = true;
                    continue;
                }
                if expanded.contains('\\')
                    || expanded.contains('/')
                    || expanded.contains(':')
                    || (!*leading && !expanded.starts_with('-'))
                {
                    if self.path_blocked(&expanded) || glob_hits_blocked(&expanded) {
                        return Some(format!(
                            "Befehl blockiert (permissions.blocked_paths): Zugriff auf gesperrten Pfad '{}' erkannt",
                            cand
                        ));
                    }
                } else if !*was_quoted {
                    // Preserve unquoted plain tokens for spaced blocked_path check below.
                }
            }
            if !token_is_safe_exe {
                let expanded_tok = expand_aliases(trimmed);
                scrubbed_for_space_scan.push(' ');
                scrubbed_for_space_scan.push_str(&expanded_tok.replace('/', "\\").to_ascii_lowercase());
            }
        }

        // Check literal non-wildcard blocked_paths containing spaces (e.g. unquoted `dir C:\Program Files`).
        for entry in &self.blocked_paths {
            let e = entry.trim();
            if e.contains(' ') && !e.contains('*') {
                let norm_entry = Self::normalize_path(e).to_ascii_lowercase();
                if scrubbed_for_space_scan.contains(&norm_entry) {
                    return Some(format!(
                        "Befehl blockiert (permissions.blocked_paths): Zugriff auf gesperrten Pfad '{}' erkannt",
                        e
                    ));
                }
            }
        }
        None
    }

    /// v0.5.13: Löst virtuelle Container-Workspace-Pfade (`/workspace`, `/workspace/<rel>`,
    /// `/workspaces/<N>`, `/workspaces/<N>/<rel>`) sicher auf das zugehörige Host-Verzeichnis
    /// (`project_dir` bzw. `extra_workspace_dirs[N-1]`) auf. Lehnt Traversal (`..`), Symlinks,
    /// `:` und `blocked_paths` ab.
    pub fn resolve_virtual_workspace_path(
        &self,
        raw: &str,
    ) -> Result<Option<std::path::PathBuf>, String> {
        let trimmed = raw.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() < 10 || (bytes[0] != b'/' && bytes[0] != b'\\') {
            return Ok(None);
        }
        let (base_opt, remainder) = if bytes[1..10].eq_ignore_ascii_case(b"workspace")
            && (bytes.len() == 10 || bytes[10] == b'/' || bytes[10] == b'\\')
        {
            (
                self.project_dir.clone(),
                trimmed.get(10..).unwrap_or("").trim_start_matches(['/', '\\']),
            )
        } else if bytes.len() >= 11
            && bytes[1..11].eq_ignore_ascii_case(b"workspaces")
            && (bytes.len() == 11 || bytes[11] == b'/' || bytes[11] == b'\\')
        {
            let rest = trimmed.get(11..).unwrap_or("").trim_start_matches(['/', '\\']);
            let mut parts = rest.splitn(2, ['/', '\\']);
            let idx_str = parts.next().unwrap_or("");
            let Ok(idx1) = idx_str.parse::<usize>() else {
                return Ok(None);
            };
            if idx1 == 0 {
                return Err(format!("Ungültiger /workspaces-Index in Pfad: {trimmed}"));
            }
            let proj_real = self
                .project_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Self::canonical_or_normalized);
            let mut filtered_extras: Vec<String> = Vec::new();
            for s in self.extra_workspace_dirs.iter().map(|d| d.trim()) {
                if s.is_empty()
                    || self.path_blocked(s)
                    || Self::is_broad_forbidden_workspace_root(s)
                    || Self::path_overlaps_any_attachments_root(s)
                    || Self::path_overlaps_any_sandboxes_root(s)
                    || self.is_path_in_skills_area(s)
                {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(s) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
                let ex_real = Self::canonical_or_normalized(s);
                if self.path_blocked(&ex_real)
                    || Self::is_broad_forbidden_workspace_root(&ex_real)
                    || proj_real
                        .as_deref()
                        .is_some_and(|pr| Self::path_within_root(&ex_real, pr))
                    || filtered_extras.iter().any(|existing| {
                        Self::canonical_or_normalized(existing).eq_ignore_ascii_case(&ex_real)
                    })
                {
                    continue;
                }
                filtered_extras.push(s.to_string());
            }
            let chosen = filtered_extras.get(idx1 - 1).cloned();
            (chosen, parts.next().unwrap_or(""))
        } else {
            return Ok(None);
        };
        let Some(raw_base) = base_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(format!("Kein zugeordnetes Arbeitsverzeichnis für Pfad: {trimmed}"));
        };
        if trimmed.contains(['\0', '\r', '\n']) {
            return Err("Ungültiger /workspace-Pfad (Steuerzeichen blockiert).".to_string());
        }
        if remainder.contains(':') {
            return Err(format!(
                "Ungültiger /workspace-Pfad (Laufwerks-/ADS-Zeichen ':' blockiert): {trimmed}"
            ));
        }
        let mut segments: Vec<&str> = Vec::new();
        for seg in remainder.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(format!("Pfad-Traversal ('..') in /workspace blockiert: {trimmed}"));
            }
            segments.push(seg);
        }
        let base = std::path::PathBuf::from(raw_base);
        let mut joined = base.clone();
        for seg in &segments {
            joined.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&joined)
                && meta.file_type().is_symlink()
            {
                return Err(format!("Symlink in /workspace blockiert: {trimmed}"));
            }
        }
        let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
        let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
        if self.path_blocked(&base_real)
            || self.path_blocked(&cand_real)
            || Self::is_broad_forbidden_workspace_root(&base_real)
            || !Self::path_within_root(&cand_real, &base_real)
        {
            return Err(format!("Pfad-Ausbruch aus /workspace blockiert: {trimmed}"));
        }
        Ok(Some(joined))
    }

    /// v0.5.13+: Einheitlicher Resolver für alle virtuellen Sandbox-Präfixe:
    /// `/attachments`, `/sandbox`, `/parent-sandbox`, `/skills`, `/shared`, `/workspace`, `/workspaces/<N>`.
    pub fn resolve_virtual_path(
        &self,
        raw: &str,
        is_write: bool,
    ) -> Result<Option<std::path::PathBuf>, String> {
        if Self::is_virtual_attachment_path(raw) {
            if is_write {
                return Err(
                    "Schreibzugriff auf Chat-Anhänge (/attachments) ist blockiert (Anhänge sind schreibgeschützt — schreibe nach /sandbox)."
                        .to_string(),
                );
            }
            return self.resolve_virtual_attachment_path(raw);
        }
        if Self::is_virtual_sandbox_path(raw) || Self::is_virtual_parent_sandbox_path(raw) {
            return self.resolve_virtual_sandbox_path(raw, is_write);
        }
        if Self::is_virtual_skills_path(raw) {
            if is_write {
                return Err(
                    "Schreibzugriff auf Skill-Verzeichnis (/skills) ist blockiert (schreibgeschützt — nutze skill_manage oder schreibe nach /sandbox)."
                        .to_string(),
                );
            }
            return self.resolve_virtual_skills_path(raw);
        }
        if Self::is_virtual_shared_path(raw) {
            let mode = parse_always_mount_mode(&self.always_mount_mode);
            if is_write && mode != "rw" && self.sandbox_mode != "unrestricted" {
                return Err(format!(
                    "Schreibzugriff auf Immer-Mount (/shared) blockiert (Modus '{mode}' — stelle auf 'rw' oder schreibe nach /sandbox)."
                ));
            }
            return self.resolve_virtual_shared_path(raw);
        }
        self.resolve_virtual_workspace_path(raw)
    }

    pub fn path_within_root(candidate: &str, root: &str) -> bool {
        #[cfg(any(windows, target_os = "macos"))]
        let (root_norm, cand_norm) = (
            Self::normalize_path(root).to_lowercase(),
            Self::normalize_path(candidate).to_lowercase(),
        );
        #[cfg(not(any(windows, target_os = "macos")))]
        let (root_norm, cand_norm) = (Self::normalize_path(root), Self::normalize_path(candidate));
        if cand_norm == root_norm {
            return true;
        }
        if root_norm == "\\" {
            return cand_norm.starts_with('\\');
        }
        cand_norm.starts_with(&(root_norm + "\\"))
    }

    pub fn canonical_or_normalized(path: &str) -> String {
        Self::canonicalize_best_effort(path).unwrap_or_else(|| Self::normalize_path(path))
    }

    /// Liefert Hermes' eigene Scratch-Verzeichnisse (passend zu `prompt.rs`), sodass der Agent
    /// auch im `sandbox_mode=project` temporäre Skripte/Zwischendateien ablegen darf, während
    /// `blocked_paths` (z. B. `hermes.db`, `vault`, `auth.json`, `.ssh`) stets gesperrt bleiben.
    pub fn hermes_scratch_dirs() -> Vec<std::path::PathBuf> {
        let mut dirs = Vec::new();
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
            let t = v.trim();
            if !t.is_empty() {
                dirs.push(std::path::PathBuf::from(t).join("scratch"));
            }
        } else if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
            let t = v.trim();
            if !t.is_empty()
                && let Some(parent) = std::path::Path::new(t).parent()
                && parent.parent().is_some()
            {
                dirs.push(parent.join("scratch"));
            }
        } else if let Ok(v) = std::env::var("LOCALAPPDATA") {
            let t = v.trim();
            if !t.is_empty() {
                dirs.push(std::path::PathBuf::from(t).join("rusty-hermes").join("scratch"));
            }
        } else if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let t = v.trim();
            if !t.is_empty() {
                dirs.push(std::path::PathBuf::from(t).join(".hermes").join("scratch"));
            }
        }
        #[cfg(windows)]
        {
            dirs.push(std::env::temp_dir().join("rusty-hermes-scratch"));
        }
        #[cfg(unix)]
        {
            // v0.5.8 (Audit N3): Unter Linux niemals pauschal das vorhersehbare gemeinsame
            // `/tmp/rusty-hermes-scratch` zulassen (Symlink-Precreate-Risiko durch andere lokale
            // Benutzer). Nutze `$XDG_RUNTIME_DIR/rusty-hermes-scratch` oder ein strikt
            // UID-gebundenes `0700`-Verzeichnis und lehne Symlinks / fremde Owner ab.
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            let candidate = std::env::var("XDG_RUNTIME_DIR")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|v| std::path::PathBuf::from(v).join("rusty-hermes-scratch"))
                .unwrap_or_else(|| {
                    std::env::temp_dir().join(format!("rusty-hermes-scratch-{uid}"))
                });
            let safe_dir = match std::fs::symlink_metadata(&candidate) {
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
            if safe_dir {
                dirs.push(candidate);
            }
        }
        dirs
    }

    /// v0.5.13: Primäres Basisverzeichnis für isolierte Session-Sandbox-Arbeitsräume als eigenes
    /// Geschwisterverzeichnis AUSSERHALB von `scratch/` (`<hermes_data>/sandboxes` bzw.
    /// `$XDG_RUNTIME_DIR/rusty-hermes-sandboxes` / `<temp>/rusty-hermes-sandboxes-<uid>`).
    /// Dadurch kann ein legitimes `terminal_exec(dir="<scratch>")` niemals Sandbox-Ordner anderer
    /// Sessions oder Profile freilegen.
    pub fn hermes_sandboxes_root_dir() -> std::path::PathBuf {
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t).join("sandboxes");
            }
        } else if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
            let t = v.trim();
            if !t.is_empty()
                && let Some(parent) = std::path::Path::new(t).parent()
                && parent.parent().is_some()
            {
                return parent.join("sandboxes");
            }
        } else if let Ok(v) = std::env::var("LOCALAPPDATA") {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t)
                    .join("rusty-hermes")
                    .join("sandboxes");
            }
        } else if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t)
                    .join(".hermes")
                    .join("sandboxes");
            }
        }
        #[cfg(unix)]
        {
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if let Ok(v) = std::env::var("XDG_RUNTIME_DIR")
                && !v.trim().is_empty()
            {
                return std::path::PathBuf::from(v.trim()).join("rusty-hermes-sandboxes");
            }
            std::env::temp_dir().join(format!("rusty-hermes-sandboxes-{uid}"))
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join("rusty-hermes-sandboxes")
        }
    }

    /// v0.5.13: Deterministisches, kollisionsfrei profil- & session-isoliertes Sandbox-Verzeichnis:
    /// `<sandboxes_root>/<profile_key>/<session_key>`.
    pub fn session_sandbox_dir(profile_name: &str, session_id: &str) -> std::path::PathBuf {
        let profile_key = attachment_scope_key(profile_name, "default");
        let session_key = attachment_scope_key(session_id, "default");
        Self::hermes_sandboxes_root_dir()
            .join(profile_key)
            .join(session_key)
    }

    /// v0.5.13: Erzeugt/verifiziert das isolierte RW-Sandbox-Verzeichnis einer Session (Symlink- &
    /// UID-geprüft, Eltern `0o700`, kein Escape).
    pub fn ensure_session_sandbox_dir(
        profile_name: &str,
        session_id: &str,
    ) -> Result<std::path::PathBuf, String> {
        let root = Self::hermes_sandboxes_root_dir();
        if let Some(root_parent) = root.parent() {
            let is_shared_tmp = root_parent == std::env::temp_dir().as_path();
            if !is_shared_tmp {
                match std::fs::symlink_metadata(root_parent) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(
                                "Fail-Closed: Überordner des Sandbox-Verzeichnisses ist ungültig oder ein Symlink."
                                    .to_string(),
                            );
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
                            if meta.uid() != unsafe { libc::geteuid() } {
                                return Err(
                                    "Fail-Closed: Überordner des Sandbox-Verzeichnisses gehört einer fremden UID."
                                        .to_string(),
                                );
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(grandparent) = root_parent.parent()
                            && !grandparent.exists()
                            && std::fs::create_dir_all(grandparent).is_err()
                        {
                            return Err(
                                "Fail-Closed: Konnte Basisverzeichnis für Session-Sandbox nicht anlegen."
                                    .to_string(),
                            );
                        }
                        if !ensure_attachment_dir_no_symlink(root_parent, 0o700, true) {
                            return Err(
                                "Fail-Closed: Privater Basisordner für Session-Sandbox konnte nicht sicher erstellt werden."
                                    .to_string(),
                            );
                        }
                    }
                    Err(_) => {
                        return Err(
                            "Fail-Closed: Konnte Metadaten des Sandbox-Basisordners nicht prüfen."
                                .to_string(),
                        );
                    }
                }
            }
        }
        let profile_key = attachment_scope_key(profile_name, "default");
        let session_key = attachment_scope_key(session_id, "default");
        let profile_dir = root.join(&profile_key);
        let dir = profile_dir.join(&session_key);
        // Audit H2: Elternordner (`<sandboxes_root>` & `<profile_key>`) bleiben unter Unix strikt
        // `0o700` (kein anderer lokaler Host-Nutzer kann hinein-traversieren), während das direkt
        // in Docker/Podman (`--user=65534:65534`) gebundene Session-Blatt `0o777` erhält, damit
        // Container-UID 65534 `/sandbox:rw` beschreiben und `/parent-sandbox:ro` lesen darf.
        if !ensure_attachment_dir_no_symlink(&root, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&profile_dir, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&dir, 0o777, false)
        {
            return Err(
                "Fail-Closed: Isoliertes Session-Sandbox-Verzeichnis konnte nicht sicher (Symlink-/UID-geprüft) vorbereitet werden."
                    .to_string(),
            );
        }
        Ok(dir)
    }

    /// v0.5.13: Entfernt das isolierte Sandbox-Verzeichnis einer gelöschten Session (Symlink-, UID- & Root-Escape-sicher).
    pub fn remove_session_sandbox_dir(profile_name: &str, session_id: &str) -> bool {
        let root = Self::hermes_sandboxes_root_dir();
        let dir = Self::session_sandbox_dir(profile_name, session_id);
        let Ok(root_meta) = std::fs::symlink_metadata(&root) else {
            return false;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return false;
        }
        let Some(parent) = dir.parent() else {
            return false;
        };
        let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
            return false;
        };
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            return false;
        };
        if Self::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if root_meta.uid() != uid || parent_meta.uid() != uid || meta.uid() != uid {
                return false;
            }
        }
        let root_real = Self::canonical_or_normalized(&root.to_string_lossy());
        let parent_real = Self::canonical_or_normalized(&parent.to_string_lossy());
        let dir_real = Self::canonical_or_normalized(&dir.to_string_lossy());
        if dir_real.eq_ignore_ascii_case(&root_real)
            || dir_real.eq_ignore_ascii_case(&parent_real)
            || !Self::path_within_root(&dir_real, &root_real)
            || !Self::path_within_root(&dir_real, &parent_real)
        {
            return false;
        }
        clear_readonly_recursive_no_symlink(&dir, 0);
        std::fs::remove_dir_all(&dir).is_ok()
    }

    /// v0.5.13: Entfernt alle isolierten Sandbox-Verzeichnisse eines Profils (z. B. `sessions/clear-all`).
    pub fn remove_profile_sandbox_dir(profile_name: &str) -> bool {
        let root = Self::hermes_sandboxes_root_dir();
        let profile_dir = root.join(attachment_scope_key(profile_name, "default"));
        let Ok(root_meta) = std::fs::symlink_metadata(&root) else {
            return false;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(&profile_dir) else {
            return false;
        };
        if Self::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if root_meta.uid() != uid || meta.uid() != uid {
                return false;
            }
        }
        let root_real = Self::canonical_or_normalized(&root.to_string_lossy());
        let prof_real = Self::canonical_or_normalized(&profile_dir.to_string_lossy());
        if prof_real.eq_ignore_ascii_case(&root_real)
            || !Self::path_within_root(&prof_real, &root_real)
        {
            return false;
        }
        clear_readonly_recursive_no_symlink(&profile_dir, 0);
        std::fs::remove_dir_all(&profile_dir).is_ok()
    }

    /// v0.5.13: Prüft UTF-8-sicher auf Byte-Ebene, ob `raw` `/sandbox` oder `/sandbox/...` adressiert.
    pub fn is_virtual_sandbox_path(raw: &str) -> bool {
        let bytes = raw.trim().as_bytes();
        if bytes.len() < 8 {
            return false;
        }
        if bytes[0] != b'/' && bytes[0] != b'\\' {
            return false;
        }
        if !bytes[1..8].eq_ignore_ascii_case(b"sandbox") {
            return false;
        }
        bytes.len() == 8 || bytes[8] == b'/' || bytes[8] == b'\\'
    }

    /// v0.5.13 (Audit M2): Prüft UTF-8-sicher auf Byte-Ebene, ob `raw` `/parent-sandbox` oder `/parent-sandbox/...` adressiert.
    pub fn is_virtual_parent_sandbox_path(raw: &str) -> bool {
        let bytes = raw.trim().as_bytes();
        if bytes.len() < 15 {
            return false;
        }
        if bytes[0] != b'/' && bytes[0] != b'\\' {
            return false;
        }
        if !bytes[1..15].eq_ignore_ascii_case(b"parent-sandbox") {
            return false;
        }
        bytes.len() == 15 || bytes[15] == b'/' || bytes[15] == b'\\'
    }

    /// v0.5.13: Prüft UTF-8-sicher auf Byte-Ebene, ob `raw` `/shared` oder `/shared/...` (optionaler Immer-Mount) adressiert.
    pub fn is_virtual_shared_path(raw: &str) -> bool {
        let bytes = raw.trim().as_bytes();
        if bytes.len() < 7 {
            return false;
        }
        if bytes[0] != b'/' && bytes[0] != b'\\' {
            return false;
        }
        if !bytes[1..7].eq_ignore_ascii_case(b"shared") {
            return false;
        }
        bytes.len() == 7 || bytes[7] == b'/' || bytes[7] == b'\\'
    }

    /// v0.5.16: Prüft UTF-8-sicher auf Byte-Ebene, ob `raw` `/skills` oder `/skills/...` (Read-Only-Skill-Ordner) adressiert.
    pub fn is_virtual_skills_path(raw: &str) -> bool {
        let bytes = raw.trim().as_bytes();
        if bytes.len() < 7 {
            return false;
        }
        if bytes[0] != b'/' && bytes[0] != b'\\' {
            return false;
        }
        if !bytes[1..7].eq_ignore_ascii_case(b"skills") {
            return false;
        }
        bytes.len() == 7 || bytes[7] == b'/' || bytes[7] == b'\\'
    }

    /// v0.5.13: Prüft bidirektional nach Best-Effort-Kanonisierung, ob `raw` innerhalb eines
    /// Sandbox-Roots liegt ODER ein Überordner davon ist.
    pub fn path_overlaps_any_sandboxes_root(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if Self::is_virtual_sandbox_path(trimmed) || Self::is_virtual_parent_sandbox_path(trimmed) {
            return true;
        }
        let cand_real = Self::canonical_or_normalized(trimmed);
        let primary_root = Self::hermes_sandboxes_root_dir();
        let primary_real = Self::canonical_or_normalized(&primary_root.to_string_lossy());
        if Self::path_within_root(&cand_real, &primary_real)
            || Self::path_within_root(&primary_real, &cand_real)
        {
            return true;
        }
        // Audit C1: Auch Standard-Hermes-State-Roots prüfen, falls `HERMES_SKILLS_DIR` überschrieben wurde.
        Self::standard_hermes_state_roots().into_iter().any(|st| {
            let sb = st.join("sandboxes");
            let sb_real = Self::canonical_or_normalized(&sb.to_string_lossy());
            Self::path_within_root(&cand_real, &sb_real)
                || Self::path_within_root(&sb_real, &cand_real)
        })
    }

    pub(crate) fn path_in_any_sandboxes_root(target_real: &str) -> bool {
        let primary_root = Self::hermes_sandboxes_root_dir();
        let primary_real = Self::canonical_or_normalized(&primary_root.to_string_lossy());
        if Self::path_within_root(target_real, &primary_real) {
            return true;
        }
        // Audit F1: Auch Standard-Hermes-State-Roots prüfen, falls `HERMES_SKILLS_DIR` überschrieben wurde.
        Self::standard_hermes_state_roots().into_iter().any(|st| {
            let sb = st.join("sandboxes");
            let sb_real = Self::canonical_or_normalized(&sb.to_string_lossy());
            Self::path_within_root(target_real, &sb_real)
        })
    }

    fn path_in_own_sandbox(&self, target_real: &str) -> bool {
        let Some(raw) = self.session_sandbox_dir.as_deref() else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let dir_real = Self::canonical_or_normalized(trimmed);
        Self::path_within_root(target_real, &dir_real)
    }

    fn path_in_parent_sandbox(&self, target_real: &str) -> bool {
        let Some(raw) = self.parent_sandbox_dir.as_deref() else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let dir_real = Self::canonical_or_normalized(trimmed);
        Self::path_within_root(target_real, &dir_real)
    }

    /// v0.5.13: Löst einen virtuellen Sandbox-Pfad (`/sandbox`, `/sandbox/<rel>`, `/parent-sandbox`,
    /// `/parent-sandbox/<rel>`) sicher auf das isolierte Session-Sandbox-Verzeichnis auf (bei `!is_write`
    /// optional Eltern-Sandbox für Subagenten; `/parent-sandbox` ist strikt schreibgeschützt).
    /// Lehnt `..`, `:`, Steuerzeichen und Symlink-Ausbrüche hart ab.
    pub fn resolve_virtual_sandbox_path(
        &self,
        raw: &str,
        is_write: bool,
    ) -> Result<Option<std::path::PathBuf>, String> {
        let is_parent_explicit = Self::is_virtual_parent_sandbox_path(raw);
        let is_own_prefix = Self::is_virtual_sandbox_path(raw);
        if !is_own_prefix && !is_parent_explicit {
            return Ok(None);
        }
        let trimmed = raw.trim();
        if is_parent_explicit && is_write {
            return Err(format!(
                "Schreibzugriff auf Eltern-Sandbox (/parent-sandbox) ist blockiert (schreibgeschützt — schreibe in deinen eigenen /sandbox-Ordner): {trimmed}"
            ));
        }
        if trimmed.contains(['\0', '\r', '\n']) {
            return Err("Ungültiger /sandbox-Pfad (Steuerzeichen blockiert).".to_string());
        }
        let prefix_len = if is_parent_explicit { 15 } else { 8 };
        let remainder = trimmed
            .get(prefix_len..)
            .unwrap_or("")
            .trim_start_matches(['/', '\\']);
        if remainder.contains(':') {
            return Err(format!(
                "Ungültiger /sandbox-Pfad (Laufwerks-/ADS-Zeichen ':' blockiert): {}",
                trimmed
            ));
        }
        let mut segments: Vec<&str> = Vec::new();
        for seg in remainder.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(format!(
                    "Pfad-Traversal ('..') in /sandbox blockiert: {}",
                    trimmed
                ));
            }
            if seg.ends_with('.') || seg.ends_with(' ') {
                return Err(format!(
                    "Ungültiges Pfadsegment (abschließender Punkt/Leerzeichen) in /sandbox blockiert: {}",
                    trimmed
                ));
            }
            if Self::is_windows_reserved_device_segment(seg) {
                return Err(format!(
                    "Reservierter Gerätename in /sandbox blockiert: {}",
                    trimmed
                ));
            }
            segments.push(seg);
        }
        let own_base = if is_parent_explicit {
            None
        } else {
            self.session_sandbox_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        };
        let parent_base = if is_write {
            None
        } else {
            self.parent_sandbox_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        };
        let mut bases: Vec<std::path::PathBuf> = Vec::new();
        for b in [own_base, parent_base].into_iter().flatten() {
            if let Ok(meta) = std::fs::symlink_metadata(&b)
                && !Self::is_symlink_or_reparse_at(&b, &meta)
                && meta.is_dir()
            {
                bases.push(b);
            }
        }
        if bases.is_empty() {
            return Err(
                "Session-Sandbox-Verzeichnis (/sandbox) ist für diese Session nicht initialisiert."
                    .to_string(),
            );
        }
        if segments.is_empty() {
            return Ok(Some(bases[0].clone()));
        }
        let mut first_candidate: Option<std::path::PathBuf> = None;
        for base in &bases {
            let mut joined = base.clone();
            for seg in &segments {
                joined.push(seg);
            }
            // Prüfe bestehende Zwischen- und Zielsegmente auf Symlinks/Junctions (keine Symlink-/Reparse-Escapes!)
            let mut cursor = base.clone();
            for seg in &segments {
                cursor.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cursor)
                    && Self::is_symlink_or_reparse_at(&cursor, &meta)
                {
                    return Err(format!("Symlink/Junction in /sandbox blockiert: {}", trimmed));
                }
            }
            let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
            let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
            if !Self::path_within_root(&cand_real, &base_real) {
                return Err(format!("Pfad-Ausbruch aus /sandbox blockiert: {}", trimmed));
            }
            if joined.exists() || is_write {
                return Ok(Some(joined));
            }
            if first_candidate.is_none() {
                first_candidate = Some(joined);
            }
        }
        Ok(first_candidate)
    }

    /// v0.5.13: Löst einen virtuellen Pfad `/shared` oder `/shared/<rel>` sicher auf den optionalen
    /// Sandbox-Immer-Mount auf (lehnt Modus `off`, Traversal, Symlinks und `blocked_paths` hart ab).
    pub fn resolve_virtual_shared_path(
        &self,
        raw: &str,
    ) -> Result<Option<std::path::PathBuf>, String> {
        if !Self::is_virtual_shared_path(raw) {
            return Ok(None);
        }
        let mode = parse_always_mount_mode(&self.always_mount_mode);
        if mode == "off" {
            return Err(
                "Immer-Mount (/shared) ist deaktiviert (terminal.sandbox_always_mount_mode=off)."
                    .to_string(),
            );
        }
        let Some(raw_base) = self
            .always_mount_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("Immer-Mount (/shared) hat kein konfiguriertes Verzeichnis.".to_string());
        };
        if self.path_blocked(raw_base)
            || Self::is_broad_forbidden_workspace_root(raw_base)
            || Self::path_overlaps_any_attachments_root(raw_base)
            || Self::path_overlaps_any_sandboxes_root(raw_base)
            || self.is_path_in_skills_area(raw_base)
        {
            return Err(format!(
                "Immer-Mount-Verzeichnis (/shared) ist gesperrt oder unzulässig: {}",
                raw_base
            ));
        }
        let trimmed = raw.trim();
        if trimmed.contains(['\0', '\r', '\n']) {
            return Err("Ungültiger /shared-Pfad (Steuerzeichen blockiert).".to_string());
        }
        let remainder = trimmed
            .get(7..)
            .unwrap_or("")
            .trim_start_matches(['/', '\\']);
        if remainder.contains(':') {
            return Err(format!(
                "Ungültiger /shared-Pfad (Laufwerks-/ADS-Zeichen ':' blockiert): {}",
                trimmed
            ));
        }
        let mut segments: Vec<&str> = Vec::new();
        for seg in remainder.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(format!(
                    "Pfad-Traversal ('..') in /shared blockiert: {}",
                    trimmed
                ));
            }
            segments.push(seg);
        }
        let base = std::path::PathBuf::from(raw_base);
        let Ok(base_meta) = std::fs::symlink_metadata(&base) else {
            return Err(format!(
                "Immer-Mount-Verzeichnis (/shared) existiert nicht: {}",
                raw_base
            ));
        };
        if Self::is_symlink_or_reparse_at(&base, &base_meta) || !base_meta.is_dir() {
            return Err(format!(
                "Immer-Mount-Verzeichnis (/shared) ist kein gültiger Ordner (Symlink/Junction blockiert): {}",
                raw_base
            ));
        }
        let mut joined = base.clone();
        for seg in &segments {
            joined.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&joined)
                && Self::is_symlink_or_reparse_at(&joined, &meta)
            {
                return Err(format!("Symlink/Junction in /shared blockiert: {}", trimmed));
            }
        }
        let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
        let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
        if self.path_blocked(&base_real)
            || self.path_blocked(&cand_real)
            || Self::is_broad_forbidden_workspace_root(&base_real)
            || !Self::path_within_root(&cand_real, &base_real)
        {
            return Err(format!("Pfad-Ausbruch aus /shared blockiert: {}", trimmed));
        }
        Ok(Some(joined))
    }

    /// v0.5.16: Löst `/skills` oder `/skills/<rel>` strikt schreibgeschützt auf den konfigurierten
    /// Skill-Ordner auf (lehnt Traversal, Symlinks, breite Wurzeln und `blocked_paths` hart ab).
    pub fn resolve_virtual_skills_path(
        &self,
        raw: &str,
    ) -> Result<Option<std::path::PathBuf>, String> {
        if !Self::is_virtual_skills_path(raw) {
            return Ok(None);
        }
        let Some(raw_base) = self
            .skills_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("Skill-Verzeichnis (/skills) ist nicht konfiguriert oder existiert nicht.".to_string());
        };
        if self.path_blocked(raw_base)
            || Self::is_unsafe_skills_mount_candidate(raw_base, raw_base)
        {
            return Err(format!(
                "Skill-Verzeichnis (/skills) ist gesperrt oder unzulässig: {}",
                raw_base
            ));
        }
        let trimmed = raw.trim();
        if trimmed.contains(['\0', '\r', '\n']) {
            return Err("Ungültiger /skills-Pfad (Steuerzeichen blockiert).".to_string());
        }
        let remainder = trimmed
            .get(7..)
            .unwrap_or("")
            .trim_start_matches(['/', '\\']);
        if remainder.contains(':') {
            return Err(format!(
                "Ungültiger /skills-Pfad (Laufwerks-/ADS-Zeichen ':' blockiert): {}",
                trimmed
            ));
        }
        let mut segments: Vec<&str> = Vec::new();
        for seg in remainder.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(format!(
                    "Pfad-Traversal ('..') in /skills blockiert: {}",
                    trimmed
                ));
            }
            segments.push(seg);
        }
        let base = std::path::PathBuf::from(raw_base);
        let Ok(base_meta) = std::fs::symlink_metadata(&base) else {
            return Err(format!(
                "Skill-Verzeichnis (/skills) existiert nicht: {}",
                raw_base
            ));
        };
        if Self::is_symlink_or_reparse_at(&base, &base_meta) || !base_meta.is_dir() {
            return Err(format!(
                "Skill-Verzeichnis (/skills) ist kein gültiger Ordner (Symlink/Junction blockiert): {}",
                raw_base
            ));
        }
        let mut joined = base.clone();
        for seg in &segments {
            joined.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&joined)
                && Self::is_symlink_or_reparse_at(&joined, &meta)
            {
                return Err(format!("Symlink/Junction in /skills blockiert: {}", trimmed));
            }
        }
        let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
        let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
        if self.path_blocked(&base_real)
            || self.path_blocked(&cand_real)
            || Self::is_unsafe_skills_mount_candidate(raw_base, &base_real)
            || !Self::path_within_root(&cand_real, &base_real)
        {
            return Err(format!("Pfad-Ausbruch aus /skills blockiert: {}", trimmed));
        }
        Ok(Some(joined))
    }

    fn path_in_skills_dir(&self, target_real: &str) -> bool {
        let Some(raw_base) = self
            .skills_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        if self.path_blocked(raw_base)
            || Self::is_unsafe_skills_mount_candidate(raw_base, raw_base)
        {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(raw_base) else {
            return false;
        };
        if Self::is_symlink_or_reparse_at(std::path::Path::new(raw_base), &meta) || !meta.is_dir() {
            return false;
        }
        let base_real = Self::canonical_or_normalized(raw_base);
        !self.path_blocked(&base_real)
            && !Self::is_unsafe_skills_mount_candidate(raw_base, &base_real)
            && Self::path_within_root(target_real, &base_real)
    }

    /// v0.5.11 (Audit Round 2 #1): Primäres Basisverzeichnis für Chat-Anhänge als eigenes
    /// Geschwisterverzeichnis AUSSERHALB von `scratch/` (`<hermes_data>/attachments` bzw.
    /// `$XDG_RUNTIME_DIR/rusty-hermes-attachments` / `<temp>/rusty-hermes-attachments-<uid>`).
    /// Dadurch kann ein legitimes `terminal_exec(dir="<scratch>")` niemals Chat-Anhänge
    /// anderer Sessions oder Profile freilegen.
    pub fn hermes_attachments_root_dir() -> std::path::PathBuf {
        if let Ok(v) = std::env::var("RUSTY_HERMES_HOME") {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t).join("attachments");
            }
        } else if let Ok(v) = std::env::var("HERMES_SKILLS_DIR") {
            let t = v.trim();
            if !t.is_empty()
                && let Some(parent) = std::path::Path::new(t).parent()
                && parent.parent().is_some()
            {
                return parent.join("attachments");
            }
        } else if let Ok(v) = std::env::var("LOCALAPPDATA") {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t)
                    .join("rusty-hermes")
                    .join("attachments");
            }
        } else if let Ok(v) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let t = v.trim();
            if !t.is_empty() {
                return std::path::PathBuf::from(t)
                    .join(".hermes")
                    .join("attachments");
            }
        }
        #[cfg(unix)]
        {
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if let Ok(v) = std::env::var("XDG_RUNTIME_DIR")
                && !v.trim().is_empty()
            {
                return std::path::PathBuf::from(v.trim()).join("rusty-hermes-attachments");
            }
            std::env::temp_dir().join(format!("rusty-hermes-attachments-{uid}"))
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join("rusty-hermes-attachments")
        }
    }

    /// v0.5.11 (Audit Round 2 #2): Erzeugt bzw. verifiziert ein isoliertes, UID-privates (`0o700`),
    /// profil- & session-kollisionsfreies Arbeitsverzeichnis für `execute_code` im `strict`-Modus.
    /// Verhindert Cross-Profile-Kollisionen sowie Symlink-/Python-Import-Hijacking in `/tmp`.
    pub fn prepare_strict_code_sandbox_dir(
        profile_name: &str,
        session_id: &str,
    ) -> Result<std::path::PathBuf, String> {
        let base = {
            #[cfg(unix)]
            {
                // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
                let uid = unsafe { libc::geteuid() };
                std::env::var("XDG_RUNTIME_DIR")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .map(|v| std::path::PathBuf::from(v).join("rusty-hermes-code-strict"))
                    .unwrap_or_else(|| {
                        std::env::temp_dir().join(format!("rusty-hermes-code-strict-{uid}"))
                    })
            }
            #[cfg(not(unix))]
            {
                std::env::temp_dir().join("rusty-hermes-code-strict")
            }
        };
        let profile_key = attachment_scope_key(profile_name, "default");
        let session_key = attachment_scope_key(session_id, "default");
        let profile_dir = base.join(profile_key);
        let session_dir = profile_dir.join(session_key);
        if !ensure_attachment_dir_no_symlink(&base, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&profile_dir, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&session_dir, 0o700, true)
        {
            return Err(
                "Fail-Closed: Privates Strict-Code-Sandbox-Verzeichnis konnte nicht sicher (Symlink-/UID-geprüft) vorbereitet werden."
                    .to_string(),
            );
        }
        Ok(session_dir)
    }

    /// v0.5.11 (Audit M4): Liefert das deterministische, kollisionsfrei profil- & session-isolierte
    /// Verzeichnis für Chat-Anhänge: `<attachments_root>/<profile_key>/<session_key>`.
    pub fn session_attachment_dir(profile_name: &str, session_id: &str) -> std::path::PathBuf {
        let profile_key = attachment_scope_key(profile_name, "default");
        let session_key = attachment_scope_key(session_id, "default");
        Self::hermes_attachments_root_dir()
            .join(profile_key)
            .join(session_key)
    }

    /// v0.5.11 (Audit M1/M4/M5/M6): Legt einen Chat-Anhang atomar (`create_new`), Symlink-sicher
    /// und schreibgeschützt (`0o444` via `fchmod` auf Unix, handle-basiertes `readonly=true` auf Windows)
    /// im kollisionsfrei isolierten Session-Anhangsverzeichnis ab.
    /// Elternordner (`<root>` und `<profile>`) bleiben auf Unix `0o700`, das direkt gemountete
    /// Session-Blatt erhält `0o755` (damit Docker `--user=65534:65534` `/attachments:ro` lesen kann).
    pub fn stage_session_attachment_bytes(
        profile_name: &str,
        session_id: &str,
        name: Option<&str>,
        bytes: &[u8],
    ) -> Option<std::path::PathBuf> {
        use std::io::Write as _;

        const MAX_ATTACHMENT_BYTES: usize = 36 * 1024 * 1024;
        const MAX_STAGED_FILES_PER_SESSION: usize = 128;

        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return None;
        }
        let root = Self::hermes_attachments_root_dir();
        if let Some(root_parent) = root.parent() {
            let is_shared_tmp = root_parent == std::env::temp_dir().as_path();
            if !is_shared_tmp {
                match std::fs::symlink_metadata(root_parent) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return None;
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
                            if meta.uid() != unsafe { libc::geteuid() } {
                                return None;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(grandparent) = root_parent.parent()
                            && !grandparent.exists()
                            && std::fs::create_dir_all(grandparent).is_err()
                        {
                            return None;
                        }
                        if !ensure_attachment_dir_no_symlink(root_parent, 0o700, true) {
                            return None;
                        }
                    }
                    Err(_) => return None,
                }
            }
        }

        let profile_key = attachment_scope_key(profile_name, "default");
        let session_key = attachment_scope_key(session_id, "default");
        let profile_dir = root.join(&profile_key);
        let dir = profile_dir.join(&session_key);

        if !ensure_attachment_dir_no_symlink(&root, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&profile_dir, 0o700, true)
            || !ensure_attachment_dir_no_symlink(&dir, 0o755, false)
        {
            return None;
        }

        let existing_count = std::fs::read_dir(&dir)
            .ok()
            .map(|it| it.count())
            .unwrap_or(0);
        if existing_count >= MAX_STAGED_FILES_PER_SESSION {
            return None;
        }

        let safe_name = sanitize_attachment_segment(
            name.unwrap_or("attachment.bin"),
            "attachment.bin",
        );

        for attempt in 0..8usize {
            let candidate_name = if attempt == 0 {
                safe_name.clone()
            } else {
                let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
                insert_attachment_collision_suffix(&safe_name, short_id)
            };
            let candidate_path = dir.join(&candidate_name);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // Initial mit 0o600 öffnen, schreiben, dann per FD-basiertem fchmod auf 0o444 (RO) sperren.
                opts.mode(0o600);
            }
            match opts.open(&candidate_path) {
                Ok(mut file) => {
                    if file.write_all(bytes).is_err() || file.flush().is_err() {
                        drop(file);
                        let _ = std::fs::remove_file(&candidate_path);
                        return None;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        // Audit M5/M6: FD-basiertes fchmod (kein Pfad-TOCTOU), 0o444 (lesbar für Container-UID 65534,
                        // nicht schreibbar, nicht ausführbar).
                        if file
                            .set_permissions(std::fs::Permissions::from_mode(0o444))
                            .is_err()
                        {
                            drop(file);
                            let _ = std::fs::remove_file(&candidate_path);
                            return None;
                        }
                    }
                    #[cfg(windows)]
                    {
                        // Audit Round 2 Minor #4: Handle-basiertes `file.set_permissions` vor dem Schließen
                        // statt unkontrolliertem Pfad-`set_permissions` (kein Pfad-TOCTOU, Fehlerprüfung).
                        let ro_ok = file
                            .metadata()
                            .and_then(|meta| {
                                let mut perms = meta.permissions();
                                perms.set_readonly(true);
                                file.set_permissions(perms)
                            })
                            .is_ok();
                        drop(file);
                        if !ro_ok {
                            let _ = std::fs::remove_file(&candidate_path);
                            return None;
                        }
                    }
                    return Some(candidate_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }

    /// v0.5.11: Entfernt das isolierte Anhangsverzeichnis einer gelöschten Session (Symlink-, UID-,
    /// ReadOnly-Flag- & Root-Escape-sicher).
    pub fn remove_session_attachment_dir(profile_name: &str, session_id: &str) -> bool {
        let root = Self::hermes_attachments_root_dir();
        let dir = Self::session_attachment_dir(profile_name, session_id);
        let Ok(root_meta) = std::fs::symlink_metadata(&root) else {
            return false;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return false;
        }
        let Some(parent) = dir.parent() else {
            return false;
        };
        let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
            return false;
        };
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            return false;
        };
        if Self::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if root_meta.uid() != uid || parent_meta.uid() != uid || meta.uid() != uid {
                return false;
            }
        }
        let root_real = Self::canonical_or_normalized(&root.to_string_lossy());
        let parent_real = Self::canonical_or_normalized(&parent.to_string_lossy());
        let dir_real = Self::canonical_or_normalized(&dir.to_string_lossy());
        if dir_real.eq_ignore_ascii_case(&root_real)
            || dir_real.eq_ignore_ascii_case(&parent_real)
            || !Self::path_within_root(&dir_real, &root_real)
            || !Self::path_within_root(&dir_real, &parent_real)
        {
            return false;
        }
        clear_readonly_recursive_no_symlink(&dir, 0);
        std::fs::remove_dir_all(&dir).is_ok()
    }

    /// v0.5.11 (Audit Minor #4): Entfernt alle isolierten Chat-Anhangsverzeichnisse eines Profils
    /// (z. B. beim vollständigen Leeren des Chat-Verlaufs via `sessions/clear-all`).
    pub fn remove_profile_attachment_dir(profile_name: &str) -> bool {
        let root = Self::hermes_attachments_root_dir();
        let profile_dir = root.join(attachment_scope_key(profile_name, "default"));
        let Ok(root_meta) = std::fs::symlink_metadata(&root) else {
            return false;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(&profile_dir) else {
            return false;
        };
        if Self::is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid()` ist ein nebenwirkungsfreier POSIX-Syscall ohne Pointer-Argumente.
            let uid = unsafe { libc::geteuid() };
            if root_meta.uid() != uid || meta.uid() != uid {
                return false;
            }
        }
        let root_real = Self::canonical_or_normalized(&root.to_string_lossy());
        let prof_real = Self::canonical_or_normalized(&profile_dir.to_string_lossy());
        if prof_real.eq_ignore_ascii_case(&root_real)
            || !Self::path_within_root(&prof_real, &root_real)
        {
            return false;
        }
        clear_readonly_recursive_no_symlink(&profile_dir, 0);
        std::fs::remove_dir_all(&profile_dir).is_ok()
    }

    /// v0.5.11 (Audit M2): Prüft panic-frei auf Byte-Ebene (UTF-8-sicher), ob ein Pfad den
    /// virtuellen Sandbox-Anhangspfad `/attachments` oder `/attachments/<...>` adressiert.
    pub fn is_virtual_attachment_path(raw: &str) -> bool {
        let bytes = raw.trim().as_bytes();
        // "/attachments" oder "\attachments" (12 ASCII-Bytes), gefolgt von Ende oder '/' / '\'
        if bytes.len() < 12 {
            return false;
        }
        if bytes[0] != b'/' && bytes[0] != b'\\' {
            return false;
        }
        if !bytes[1..12].eq_ignore_ascii_case(b"attachments") {
            return false;
        }
        bytes.len() == 12 || bytes[12] == b'/' || bytes[12] == b'\\'
    }

    /// v0.5.11 (Audit M3 + Round 2 #1): Prüft bidirektional, ob ein Pfad den virtuellen
    /// `/attachments`-Bereich oder ein Chat-Anhangsverzeichnis (inkl. Überordner wie `<hermes_data>`
    /// oder `$HOME`, die `attachments/` rekursiv exponieren würden!) überlappt.
    pub fn is_path_in_attachments_area(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if Self::is_virtual_attachment_path(trimmed) {
            return true;
        }
        let effective = if !std::path::Path::new(trimmed).is_absolute()
            && !trimmed.starts_with('/')
            && !trimmed.starts_with('\\')
            && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        {
            if let Some(base) = &self.project_dir {
                std::path::Path::new(base)
                    .join(trimmed)
                    .to_string_lossy()
                    .into_owned()
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        if Self::path_overlaps_any_attachments_root(&effective) {
            return true;
        }
        let target_real = Self::canonical_or_normalized(&effective);
        for candidate in [
            self.session_attachments_dir.as_deref(),
            self.parent_attachments_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let c_trim = candidate.trim();
            if c_trim.is_empty() {
                continue;
            }
            let dir_real = Self::canonical_or_normalized(c_trim);
            if Self::path_within_root(&target_real, &dir_real)
                || Self::path_within_root(&dir_real, &target_real)
            {
                return true;
            }
        }
        false
    }

    /// v0.5.11 (Audit Round 2 #1): Prüft bidirektional nach Best-Effort-Kanonisierung, ob `raw`
    /// innerhalb eines Chat-Anhangs-Roots liegt ODER ein Überordner eines Chat-Anhangs-Roots ist
    /// (verhindert, dass ein RW-Mount von `<hermes_data>` oder `<scratch>` fremde Anhänge freilegt).
    pub fn path_overlaps_any_attachments_root(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if Self::is_virtual_attachment_path(trimmed) {
            return true;
        }
        let cand_real = Self::canonical_or_normalized(trimmed);
        let primary_root = Self::hermes_attachments_root_dir();
        let primary_real = Self::canonical_or_normalized(&primary_root.to_string_lossy());
        if Self::path_within_root(&cand_real, &primary_real)
            || Self::path_within_root(&primary_real, &cand_real)
        {
            return true;
        }
        // Audit C1: Auch Standard-Hermes-State-Roots prüfen, falls `HERMES_SKILLS_DIR` überschrieben wurde.
        if Self::standard_hermes_state_roots().into_iter().any(|st| {
            let att = st.join("attachments");
            let att_real = Self::canonical_or_normalized(&att.to_string_lossy());
            Self::path_within_root(&cand_real, &att_real)
                || Self::path_within_root(&att_real, &cand_real)
        }) {
            return true;
        }
        // Legacy `<scratch>/attachments`: nur blockieren, falls auf Disk vorhanden (oder direkt darunter).
        Self::hermes_scratch_dirs().into_iter().any(|dir| {
            let legacy_root = dir.join("attachments");
            let legacy_real = Self::canonical_or_normalized(&legacy_root.to_string_lossy());
            Self::path_within_root(&cand_real, &legacy_real)
                || (legacy_root.exists() && Self::path_within_root(&legacy_real, &cand_real))
        })
    }

    /// v0.5.11 (Audit Minor #3 + Round 2 #3): Liefert für eine im isolierten Session-Anhangsverzeichnis
    /// abgelegte Datei (`<attachments_root>/<profile_key>/<session_key>/<dateiname>`) ihren
    /// virtuellen Sandbox-Pfad (`/attachments/<dateiname>`). Nutzt Unicode-sichere Segment-Zählung
    /// (kein Byte-Slicing über UTF-8-Grenzen nach Case-Folding).
    pub fn virtual_sandbox_path_for_staged_file(local_path: &str) -> Option<String> {
        let trimmed = local_path.trim();
        if trimmed.is_empty() || trimmed.contains(['\0', '\r', '\n']) {
            return None;
        }
        if let Ok(meta) = std::fs::symlink_metadata(trimmed)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return None;
        }
        let target_real = Self::canonical_or_normalized(trimmed);
        let mut matched_root_depth3 = false;
        let mut roots = vec![Self::hermes_attachments_root_dir()];
        for dir in Self::hermes_scratch_dirs() {
            roots.push(dir.join("attachments"));
        }
        for root in roots {
            let root_real = Self::canonical_or_normalized(&root.to_string_lossy());
            if !Self::path_within_root(&target_real, &root_real) {
                continue;
            }
            let r_norm = Self::normalize_path(&root_real);
            let t_norm = Self::normalize_path(&target_real);
            let r_parts = r_norm.split('\\').filter(|s| !s.is_empty()).count();
            let t_parts = t_norm.split('\\').filter(|s| !s.is_empty()).count();
            // Exakt <attachments_root>\<profile_key>\<session_key>\<file_name>
            if t_parts == r_parts + 3 {
                matched_root_depth3 = true;
                break;
            }
        }
        if !matched_root_depth3 {
            return None;
        }
        let fname = std::path::Path::new(trimmed)
            .file_name()?
            .to_str()?
            .trim();
        if fname.is_empty()
            || fname == "."
            || fname == ".."
            || fname.contains(['/', '\\', ':', '\0', '\r', '\n'])
        {
            return None;
        }
        Some(format!("/attachments/{fname}"))
    }

    /// v0.5.11: Löst einen virtuellen Sandbox-Anhangspfad (`/attachments` oder `/attachments/<rel>`)
    /// sicher auf das aktive (oder geerbte Eltern-) Session-Anhangsverzeichnis auf.
    /// Gibt `Ok(None)` zurück, wenn `raw` kein `/attachments`-Pfad ist.
    /// Lehnt `..`, Laufwerksbuchstaben/ADS (`:`), Steuerzeichen und Symlink-Ausbrüche hart ab.
    pub fn resolve_virtual_attachment_path(
        &self,
        raw: &str,
    ) -> Result<Option<std::path::PathBuf>, String> {
        if !Self::is_virtual_attachment_path(raw) {
            return Ok(None);
        }
        let trimmed = raw.trim();
        if trimmed.contains(['\0', '\r', '\n']) {
            return Err("Ungültiger /attachments-Pfad (Steuerzeichen blockiert).".to_string());
        }
        let remainder = trimmed
            .get(12..)
            .unwrap_or("")
            .trim_start_matches(['/', '\\']);
        if remainder.contains(':') {
            return Err(format!(
                "Ungültiger /attachments-Pfad (Laufwerks-/ADS-Zeichen ':' blockiert): {}",
                trimmed
            ));
        }
        let mut segments: Vec<&str> = Vec::new();
        for seg in remainder.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(format!(
                    "Pfad-Traversal ('..') in /attachments blockiert: {}",
                    trimmed
                ));
            }
            segments.push(seg);
        }

        let mut bases: Vec<std::path::PathBuf> = Vec::new();
        for candidate in [
            self.session_attachments_dir.as_deref(),
            self.parent_attachments_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let c_trim = candidate.trim();
            if c_trim.is_empty() {
                continue;
            }
            let p = std::path::PathBuf::from(c_trim);
            if let Ok(meta) = std::fs::symlink_metadata(&p)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                bases.push(p);
            }
        }
        if bases.is_empty() {
            return Err(
                "Keine Chat-Anhänge in dieser Session vorhanden (/attachments ist leer — ziehe zuerst eine Datei in den Chat)."
                    .to_string(),
            );
        }
        if segments.is_empty() {
            return Ok(Some(bases[0].clone()));
        }

        let mut first_candidate: Option<std::path::PathBuf> = None;
        for base in &bases {
            let mut joined = base.clone();
            for seg in &segments {
                joined.push(seg);
            }
            if let Ok(meta) = std::fs::symlink_metadata(&joined) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Symlink in /attachments blockiert: {}",
                        trimmed
                    ));
                }
                let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
                let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
                if !Self::path_within_root(&cand_real, &base_real) {
                    return Err(format!(
                        "Pfad-Ausbruch aus /attachments blockiert: {}",
                        trimmed
                    ));
                }
                return Ok(Some(joined));
            }
            let base_real = Self::canonical_or_normalized(&base.to_string_lossy());
            let cand_real = Self::canonical_or_normalized(&joined.to_string_lossy());
            if !Self::path_within_root(&cand_real, &base_real) {
                return Err(format!(
                    "Pfad-Ausbruch aus /attachments blockiert: {}",
                    trimmed
                ));
            }
            if first_candidate.is_none() {
                first_candidate = Some(joined);
            }
        }
        Ok(first_candidate)
    }

    pub(crate) fn path_in_any_attachments_root(target_real: &str) -> bool {
        let primary_root = Self::hermes_attachments_root_dir();
        let primary_real = Self::canonical_or_normalized(&primary_root.to_string_lossy());
        if Self::path_within_root(target_real, &primary_real) {
            return true;
        }
        // Audit F1: Auch Standard-Hermes-State-Roots prüfen, falls `HERMES_SKILLS_DIR` überschrieben wurde.
        if Self::standard_hermes_state_roots().into_iter().any(|st| {
            let att = st.join("attachments");
            let att_real = Self::canonical_or_normalized(&att.to_string_lossy());
            Self::path_within_root(target_real, &att_real)
        }) {
            return true;
        }
        Self::hermes_scratch_dirs().into_iter().any(|dir| {
            let att_root = dir.join("attachments");
            let att_real = Self::canonical_or_normalized(&att_root.to_string_lossy());
            Self::path_within_root(target_real, &att_real)
        })
    }

    fn path_in_allowed_attachments(&self, target_real: &str) -> bool {
        for candidate in [
            self.session_attachments_dir.as_deref(),
            self.parent_attachments_dir.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = candidate.trim();
            if trimmed.is_empty() {
                continue;
            }
            let dir_real = Self::canonical_or_normalized(trimmed);
            if Self::path_within_root(target_real, &dir_real) {
                return true;
            }
        }
        false
    }

    fn path_in_hermes_scratch(target_real: &str) -> bool {
        Self::hermes_scratch_dirs().into_iter().any(|dir| {
            let scratch_real = Self::canonical_or_normalized(&dir.to_string_lossy());
            Self::path_within_root(target_real, &scratch_real)
        })
    }

    fn check_sandbox_containment(&self, path: &str, verb: &str, is_write: bool) -> Result<(), String> {
        self.check_sandbox_containment_inner(path, verb, is_write, true)
    }

    /// Audit H1: `allow_virtual = false` nach einmaliger Auflösung verhindert unendliche Rekursion
    /// (z. B. wenn `skills_dir == "/skills"` auf Linux) sowie Confused-Deputy-Reinterpretation.
    fn check_sandbox_containment_inner(
        &self,
        path: &str,
        verb: &str,
        is_write: bool,
        allow_virtual: bool,
    ) -> Result<(), String> {
        let trimmed = path.trim();
        if allow_virtual {
            if Self::is_virtual_attachment_path(trimmed) {
                if is_write {
                    return Err(format!(
                        "{verb} auf Chat-Anhänge (/attachments) ist blockiert (Anhänge sind schreibgeschützt — schreibe geänderte Dateien stattdessen nach /sandbox)."
                    ));
                }
                let resolved = self
                    .resolve_virtual_attachment_path(trimmed)?
                    .ok_or_else(|| format!("Ungültiger /attachments-Pfad: {trimmed}"))?;
                let resolved_s = resolved.to_string_lossy().into_owned();
                return self.check_sandbox_containment_inner(&resolved_s, verb, false, false);
            }
            if Self::is_virtual_sandbox_path(trimmed) || Self::is_virtual_parent_sandbox_path(trimmed) {
                let resolved = self
                    .resolve_virtual_sandbox_path(trimmed, is_write)?
                    .ok_or_else(|| format!("Ungültiger /sandbox-Pfad: {trimmed}"))?;
                let resolved_s = resolved.to_string_lossy().into_owned();
                return self.check_sandbox_containment_inner(&resolved_s, verb, is_write, false);
            }
            if Self::is_virtual_skills_path(trimmed) {
                if is_write {
                    return Err(format!(
                        "{verb} auf Skill-Verzeichnis (/skills) ist blockiert (schreibgeschützt — nutze skill_manage oder schreibe nach /sandbox): {trimmed}"
                    ));
                }
                let resolved = self
                    .resolve_virtual_skills_path(trimmed)?
                    .ok_or_else(|| format!("Ungültiger /skills-Pfad: {trimmed}"))?;
                let resolved_s = resolved.to_string_lossy().into_owned();
                return self.check_sandbox_containment_inner(&resolved_s, verb, false, false);
            }
            if Self::is_virtual_shared_path(trimmed) {
                let mode = parse_always_mount_mode(&self.always_mount_mode);
                if is_write && mode != "rw" && self.sandbox_mode != "unrestricted" {
                    return Err(format!(
                        "{verb} auf Immer-Mount (/shared) blockiert (Modus '{mode}' — stelle den Immer-Mount auf 'rw' oder schreibe nach /sandbox): {trimmed}"
                    ));
                }
                let resolved = self
                    .resolve_virtual_shared_path(trimmed)?
                    .ok_or_else(|| format!("Ungültiger /shared-Pfad: {trimmed}"))?;
                let resolved_s = resolved.to_string_lossy().into_owned();
                return self.check_sandbox_containment_inner(&resolved_s, verb, is_write, false);
            }
            if let Some(resolved) = self.resolve_virtual_workspace_path(trimmed)? {
                let resolved_s = resolved.to_string_lossy().into_owned();
                return self.check_sandbox_containment_inner(&resolved_s, verb, is_write, false);
            }
        }
        let host_norm_owned = Self::normalize_host_path_input(trimmed);
        let trimmed = host_norm_owned.as_str();
        // Audit C-1: Nach Host-Normalisierung UNC-/NT-Device-Pfade sofort fail-closed ablehnen,
        // BEVOR irgendein `symlink_metadata`- oder `canonicalize`-Syscall (SMB/NTLM-Leak) läuft!
        if cfg!(windows) && Self::is_unc_or_nt_device_path(trimmed) {
            return Err(format!(
                "{verb} auf Windows UNC-/Device-Pfad blockiert: {}",
                trimmed
            ));
        }
        if trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
            && !trimmed[2..].starts_with(['/', '\\'])
        {
            return Err(format!(
                "{verb} auf laufwerksrelativen Pfad blockiert: {}",
                trimmed
            ));
        }
        if self.path_blocked(trimmed) {
            return Err(format!(
                "Pfad ist gesperrt (permissions.blocked_paths): {}",
                trimmed
            ));
        }
        let effective_path = if !trimmed.is_empty()
            && !std::path::Path::new(trimmed).is_absolute()
            && !trimmed.starts_with('/')
            && !trimmed.starts_with('\\')
            && !(trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        {
            if let Some(base) = &self.project_dir {
                let joined = std::path::Path::new(base).join(trimmed);
                let joined_str = joined.to_string_lossy().into_owned();
                if self.path_blocked(&joined_str) {
                    return Err(format!(
                        "Pfad ist gesperrt (permissions.blocked_paths): {}",
                        trimmed
                    ));
                }
                joined_str
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        let target_real = Self::canonical_or_normalized(&effective_path);
        // Audit C2: Schreibzugriffe auf Symlinks (inkl. dangling Symlinks / Junctions) immer ablehnen,
        // sowie Symlink-Komponenten innerhalb von /sandboxes, /attachments oder /shared ablehnen.
        if is_write
            && std::fs::symlink_metadata(&effective_path)
                .is_ok_and(|m| Self::is_symlink_or_reparse_at(std::path::Path::new(&effective_path), &m))
        {
            return Err(format!(
                "{verb} auf Symlink/Junction blockiert (Symlink-Schutz): {}",
                trimmed
            ));
        }
        // Defense-in-depth (v0.5.5): Kanonisiertes Ziel (z. B. Symlink-Ziel) in ALLEN Modi —
        // einschließlich `unrestricted`, Live-PC-Lease und Scratch — gegen `blocked_paths` prüfen.
        if self.path_blocked(&target_real) {
            return Err(format!(
                "Pfad ist gesperrt (permissions.blocked_paths): {}",
                trimmed
            ));
        }
        // v0.5.11: Chat-Anhänge (`<hermes_data>/attachments/<profile>/<session_id>`) sind in ALLEN
        // Sandbox-Modi (inkl. `project`, `home` und `unrestricted`) strikt schreibgeschützt sowie
        // pro Profil & Session (plus optional authentischer Eltern-Session) isoliert.
        let in_allowed_att_dir = self.path_in_allowed_attachments(&target_real);
        let in_any_att_root = Self::path_in_any_attachments_root(&target_real);
        if in_any_att_root || in_allowed_att_dir {
            if is_write {
                return Err(format!(
                    "{verb} auf Chat-Anhänge (/attachments) ist blockiert (Anhänge sind schreibgeschützt — schreibe geänderte Dateien stattdessen nach /sandbox)."
                ));
            }
            if in_allowed_att_dir {
                for root in [
                    self.session_attachments_dir.as_deref(),
                    self.parent_attachments_dir.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if Self::path_within_root(&Self::normalize_path(&effective_path), &Self::normalize_path(root))
                        && Self::has_symlink_component_at_or_below(&effective_path, root)
                    {
                        return Err(format!(
                            "{verb} über Symlink im Anhangsverzeichnis (/attachments) blockiert: {}",
                            trimmed
                        ));
                    }
                }
                return Ok(());
            }
            return Err(format!(
                "{verb} auf Chat-Anhänge einer anderen Session oder eines anderen Profils blockiert: {}",
                trimmed
            ));
        }
        // v0.5.13: Session-Sandbox-Ordner (`<hermes_data>/sandboxes/<profile>/<session_id>`) sind
        // in ALLEN Modi strikt pro Profil & Session isoliert (eigene Session = RW, authentische
        // Eltern-Session = RO für Subagenten, fremde Sessions = blockiert).
        let in_own_sb = self.path_in_own_sandbox(&target_real);
        let in_parent_sb = self.path_in_parent_sandbox(&target_real);
        let in_any_sb_root = Self::path_in_any_sandboxes_root(&target_real);
        if in_any_sb_root || in_own_sb || in_parent_sb {
            if in_own_sb {
                if let Some(own_root) = self.session_sandbox_dir.as_deref()
                    && Self::has_symlink_component_at_or_below(&effective_path, own_root)
                {
                    return Err(format!(
                        "{verb} über Symlink im Sandbox-Ordner (/sandbox) blockiert: {}",
                        trimmed
                    ));
                }
                return Ok(());
            }
            if in_parent_sb {
                if is_write {
                    return Err(format!(
                        "{verb} auf Eltern-Sandbox-Ordner blockiert (nutze deinen eigenen /sandbox-Ordner): {}",
                        trimmed
                    ));
                }
                if let Some(parent_root) = self.parent_sandbox_dir.as_deref()
                    && Self::has_symlink_component_at_or_below(&effective_path, parent_root)
                {
                    return Err(format!(
                        "{verb} über Symlink im Eltern-Sandbox-Ordner (/parent-sandbox) blockiert: {}",
                        trimmed
                    ));
                }
                return Ok(());
            }
            return Err(format!(
                "{verb} auf Sandbox-Ordner einer anderen Session oder eines anderen Profils blockiert: {}",
                trimmed
            ));
        }
        // v0.5.16: Read-Only-Skill-Verzeichnis (`/skills:ro`) — Lesen erlaubt (mit Symlink-Schutz),
        // Schreiben im Sandbox-Modus blockiert (nutze `skill_manage` oder `/sandbox`).
        if self.path_in_skills_dir(&target_real) {
            if let Some(sk_root) = self.skills_dir.as_deref()
                && Self::has_symlink_component_at_or_below(&effective_path, sk_root)
            {
                return Err(format!(
                    "{verb} über Symlink im Skill-Verzeichnis (/skills) blockiert: {}",
                    trimmed
                ));
            }
            if !is_write {
                return Ok(());
            }
            if self.sandbox_mode != "unrestricted" {
                return Err(format!(
                    "{verb} auf Skill-Verzeichnis (/skills) blockiert (schreibgeschützt — nutze skill_manage oder schreibe nach /sandbox): {}",
                    trimmed
                ));
            }
        }
        // v0.5.13: Optionaler Immer-Mount (`/shared`, `ro` oder `rw`)
        let always_mount_hit = self.path_in_always_mount(&target_real);
        if let Some(am_mode) = always_mount_hit {
            if let Some(am_root) = self.always_mount_dir.as_deref()
                && Self::has_symlink_component_at_or_below(&effective_path, am_root)
            {
                return Err(format!(
                    "{verb} über Symlink im Immer-Mount (/shared) blockiert: {}",
                    trimmed
                ));
            }
            if !is_write || am_mode == "rw" {
                return Ok(());
            }
            // Modus `ro`: Schreiben nur erlaubt, falls gleichzeitig `unrestricted` (Stufe-2-Lease)
            // oder in einem explizit schreibbaren Workspace-Ordner!
            if self.sandbox_mode != "unrestricted"
                && !(!self.sandbox_workspace_readonly || self.is_path_in_sandbox_writable_dir(&target_real))
            {
                return Err(format!(
                    "{verb} auf Immer-Mount-Ordner (/shared) blockiert (steht auf Nur Lesen — Modus auf 'rw' stellen oder nach /sandbox schreiben): {}",
                    trimmed
                ));
            }
        }
        let tmp_real = Self::canonical_or_normalized(&std::env::temp_dir().to_string_lossy());
        let in_scratch_real = Self::path_in_hermes_scratch(&target_real);
        let in_extra_workspace_real = self.extra_workspace_dirs.iter().any(|extra| {
            let ex_trimmed = extra.trim();
            if ex_trimmed.is_empty() || self.path_blocked(ex_trimmed) {
                return false;
            }
            let extra_real = Self::canonical_or_normalized(ex_trimmed);
            !self.path_blocked(&extra_real) && Self::path_within_root(&target_real, &extra_real)
        });
        let in_writable_override = self.is_path_in_sandbox_writable_dir(&target_real);
        match self.sandbox_mode.as_str() {
            "project" => {
                let Some(base) = &self.project_dir else {
                    return Ok(());
                };
                let base_real = Self::canonical_or_normalized(base);
                let target_real_in_base = Self::path_within_root(&target_real, &base_real);
                let in_tmp_real = Self::path_within_root(&target_real, &tmp_real);
                // Explizit konfigurierte Projekt-/Arbeitsverzeichnisse prüfen wir VOR `tmp_real`,
                // damit auch Projekte unter `/tmp` oder `%TEMP%` strikt dem RO-Default unterliegen.
                if target_real_in_base || in_extra_workspace_real {
                    if !is_write || !self.sandbox_workspace_readonly || in_writable_override {
                        return Ok(());
                    }
                    return Err(format!(
                        "{verb} auf Projekt-/Arbeitsverzeichnis im Sandbox-Modus blockiert (Normalfall: Nur Lesen — schreibe nach /sandbox, aktiviere 'In Sandbox schreibbar' für diesen Ordner oder starte einen Arbeitsverzeichnis-Lease): {}",
                        trimmed
                    ));
                }
                // Symlink-Escape: Kanonisches Ziel muss im Projektordner, einem freigegebenen
                // Zusatz-Arbeitsverzeichnis, Hermes-Scratch oder Temp-Dir liegen.
                if in_tmp_real || in_scratch_real {
                    return Ok(());
                }
                let extra_note = if self.extra_workspace_dirs.is_empty() {
                    String::new()
                } else {
                    format!(" + {} weitere(s) Arbeitsverzeichnis(se)", self.extra_workspace_dirs.len())
                };
                Err(format!(
                    "{verb} außerhalb des Projektordners blockiert (permissions.sandbox_mode=project, Basis: {}{extra_note})",
                    base
                ))
            }
            "home" => {
                let home = std::env::var("USERPROFILE")
                    .or_else(|_| std::env::var("HOME"))
                    .unwrap_or_default();
                if home.is_empty() {
                    return Ok(());
                }
                let home_real = Self::canonical_or_normalized(&home);
                let in_base_real = self
                    .project_dir
                    .as_deref()
                    .is_some_and(|b| Self::path_within_root(&target_real, &Self::canonical_or_normalized(b)));
                if in_base_real || in_extra_workspace_real {
                    if !is_write || !self.sandbox_workspace_readonly || in_writable_override {
                        return Ok(());
                    }
                    return Err(format!(
                        "{verb} auf Projekt-/Arbeitsverzeichnis im Sandbox-Modus blockiert (Normalfall: Nur Lesen — schreibe nach /sandbox, aktiviere 'In Sandbox schreibbar' für diesen Ordner oder starte einen Arbeitsverzeichnis-Lease): {}",
                        trimmed
                    ));
                }
                if Self::path_within_root(&target_real, &tmp_real) || in_scratch_real {
                    return Ok(());
                }
                if Self::path_within_root(&target_real, &home_real) {
                    if !is_write
                        || (!self.sandbox_workspace_readonly && !self.workspace_lease_only)
                        || in_writable_override
                    {
                        return Ok(());
                    }
                    return Err(format!(
                        "{verb} auf Projekt-/Arbeitsverzeichnis im Sandbox-Modus blockiert (Normalfall: Nur Lesen — schreibe nach /sandbox, aktiviere 'In Sandbox schreibbar' für diesen Ordner oder starte einen Arbeitsverzeichnis-Lease): {}",
                        trimmed
                    ));
                }
                Err(format!(
                    "{verb} außerhalb des Benutzerprofils blockiert (permissions.sandbox_mode=home)"
                ))
            }
            "unrestricted" => Ok(()),
            other => {
                let display = other.strip_prefix("invalid:").unwrap_or(other);
                Err(format!(
                    "{verb} blockiert (Fail-Closed): unbekannter permissions.sandbox_mode '{}' — erlaubt sind: project, home, unrestricted",
                    display
                ))
            }
        }
    }

    /// F-02: Prüft fail-closed, ob `permissions.sandbox_mode` gültig konfiguriert ist.
    pub fn validate_sandbox_mode(&self) -> Result<(), String> {
        if let Some(raw) = self.sandbox_mode.strip_prefix("invalid:") {
            return Err(format!(
                "Ungültiger permissions.sandbox_mode '{}' — erlaubt sind: project, home, unrestricted (Fail-Closed)",
                raw
            ));
        }
        crate::sandbox::parse_sandbox_mode(&self.sandbox_mode).map(|_| ())
    }

    /// Sandbox-Check für Lese-/Kontextoperationen (z. B. `@file:` & Terminal-CWD): verhindert
    /// Symlink-Escapes aus `project`/`home` sowie Zugriffe auf `blocked_paths`.
    pub fn read_allowed(&self, path: &str) -> Result<(), String> {
        self.check_sandbox_containment(path, "Lesezugriff", false)
    }

    /// Audit F4: Sandbox-Leseprüfung für bereits aufgelöste Host-Pfade (ohne erneute virtuelle
    /// Präfix-Interpretation, verhindert Confused-Deputy-Bypasses wie `project_dir == "/shared"`).
    pub fn read_allowed_host(&self, path: &str) -> Result<(), String> {
        self.check_sandbox_containment_inner(path, "Lesezugriff", false, false)
    }

    /// Sandbox-Check für Schreiboperationen: "project" → unter project_dir (oder Temp-Dir); "home" → unter $HOME.
    pub fn write_allowed(&self, path: &str) -> Result<(), String> {
        self.check_sandbox_containment(path, "Schreibzugriff", true)
    }

    /// Audit F4: Sandbox-Schreibprüfung für bereits aufgelöste Host-Pfade (ohne erneute virtuelle
    /// Präfix-Interpretation).
    pub fn write_allowed_host(&self, path: &str) -> Result<(), String> {
        self.check_sandbox_containment_inner(path, "Schreibzugriff", true, false)
    }

    /// Maskiert Secrets in Tool-Outputs (API-Keys, Tokens, Bearer, Passwort-Parameter).
    pub fn redact_output(&self, text: &str) -> String {
        if !self.redact_secrets && !self.redact_passwords {
            return text.to_string();
        }
        static SECRET_PATTERNS: std::sync::LazyLock<Vec<(regex::Regex, &'static str)>> =
            std::sync::LazyLock::new(|| {
                [
                    (
                        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                        "-----BEGIN PRIVATE KEY-----\n****REDACTED****\n-----END PRIVATE KEY-----",
                    ),
                    (r"sk-[A-Za-z0-9_\-]{16,}", "sk-****REDACTED****"),
                    (r"sk_(?:live|test)_[A-Za-z0-9]{16,}", "sk_****REDACTED****"),
                    (
                        r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
                        "$1_****REDACTED****",
                    ),
                    (r"github_pat_[A-Za-z0-9_]{20,}", "github_pat_****REDACTED****"),
                    (r"glpat-[A-Za-z0-9_\-]{20,}", "glpat-****REDACTED****"),
                    (r"AIza[0-9A-Za-z\-_]{35}", "AIza****REDACTED****"),
                    (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "xox?-****REDACTED****"),
                    (r"AKIA[0-9A-Z]{16}", "AKIA****REDACTED****"),
                    (
                        r"(?i)Bearer\s+[A-Za-z0-9._\-]{16,}",
                        "Bearer ****REDACTED****",
                    ),
                ]
                .into_iter()
                .filter_map(|(pat, mask)| regex::Regex::new(pat).ok().map(|r| (r, mask)))
                .collect()
            });
        // Audit M-7: Nur horizontales Whitespace `[ \t]*` um `[=:]` (kein Zeilenumbruch-Match!)
        // sowie vollständige gequotete Werte inkl. Leerzeichen (`"my secret pass"`) komplett maskieren.
        static KEY_ASSIGN_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z0-9_]*(?:api[_-]?key|token|secret))(["']?[ \t]*[=:][ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|\S+)"#)
                .unwrap()
        });
        static PASS_FLAG_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r#"(?i)(--pass(?:word)?(?:=[ \t]*|[ \t]+))("[^"\r\n]*"|'[^'\r\n]*'|\S+)"#).unwrap()
        });
        static PASS_ASSIGN_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])([A-Za-z0-9_]*(?:password|passwd|pwd))(["']?[ \t]*[=:][ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|\S+)"#)
                .unwrap()
        });
        fn split_quoted_or_delim(val: &str) -> (&str, &str, &str) {
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                return ("\"", &val[1..val.len() - 1], "\"");
            }
            if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
                return ("'", &val[1..val.len() - 1], "'");
            }
            let trimmed = val.trim_end_matches(|c: char| {
                matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>')
            });
            let suffix = &val[trimmed.len()..];
            ("", trimmed, suffix)
        }

        let mut out = text.to_string();
        if self.redact_secrets {
            for (r, mask) in SECRET_PATTERNS.iter() {
                out = r.replace_all(&out, *mask).to_string();
            }
            out = KEY_ASSIGN_RE
                .replace_all(&out, |caps: &regex::Captures| {
                    let (Some(m0), Some(m1)) = (caps.get(0), caps.get(1)) else {
                        return String::new();
                    };
                    let full = m0.as_str();
                    let k = m1.as_str();
                    let val_raw = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let (q_open, val_core, q_close) = split_quoted_or_delim(val_raw);
                    // v0.6.0 (Paket A): .NET-Assembly-PublicKeyToken (16-Hex oder `null`) ist ein
                    // öffentlicher Signatur-Hash, kein Secret — unverändert erhalten (inkl. Quotes!).
                    if k.eq_ignore_ascii_case("PublicKeyToken")
                        && (val_core.eq_ignore_ascii_case("null")
                            || (val_core.len() == 16
                                && val_core.bytes().all(|b| b.is_ascii_hexdigit())))
                    {
                        return full.to_string();
                    }
                    let sep = caps.get(2).map(|m| m.as_str()).unwrap_or("=");
                    let prefix = &full[..(m1.start() - m0.start())];
                    format!("{prefix}{k}{sep}{q_open}****REDACTED****{q_close}")
                })
                .to_string();
        }
        if self.redact_passwords {
            out = PASS_FLAG_RE
                .replace_all(&out, |caps: &regex::Captures| {
                    let lead = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let val_raw = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let (q_open, _, q_close) = split_quoted_or_delim(val_raw);
                    format!("{lead}{q_open}****REDACTED****{q_close}")
                })
                .to_string();
            out = PASS_ASSIGN_RE
                .replace_all(&out, |caps: &regex::Captures| {
                    let (Some(m0), Some(m1)) = (caps.get(0), caps.get(1)) else {
                        return String::new();
                    };
                    let full = m0.as_str();
                    let k = m1.as_str();
                    let sep = caps.get(2).map(|m| m.as_str()).unwrap_or("=");
                    let val_raw = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let (q_open, _, q_close) = split_quoted_or_delim(val_raw);
                    let prefix = &full[..(m1.start() - m0.start())];
                    format!("{prefix}{k}{sep}{q_open}****REDACTED****{q_close}")
                })
                .to_string();
        }
        out
    }

    /// Wendet das Zeichen-Limit an (zusätzlich zum Byte-Limit des Callers).
    pub fn clip_chars(&self, text: &str) -> String {
        match self.output_clip_chars {
            Some(n) if text.chars().count() > n => {
                let head: String = text.chars().take(n).collect();
                format!(
                    "{}…[+{} Zeichen abgeschnitten (permissions.output_clip_chars)]",
                    head,
                    text.chars().count() - n
                )
            }
            _ => text.to_string(),
        }
    }

    /// Klassifiziert eine IP-Adresse für SSRF-Schutz (Loopback, Unspecified `0.0.0.0`,
    /// Link-Local/Metadata `169.254.0.0/16`, RFC1918, CGNAT `100.64.0.0/10`, IPv6 ULA/Link-Local/Mapped).
    pub fn is_ssrf_blocked_ip(ip: std::net::IpAddr) -> bool {
        if Self::is_cloud_metadata_ip(ip) {
            return true;
        }
        match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || o[0] == 0
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                    || (o[0] == 198 && (18..=19).contains(&o[1]))
                    || o[0] >= 240
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                    return Self::is_ssrf_blocked_ip(std::net::IpAddr::V4(mapped));
                }
                let seg = v6.segments();
                // NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
                if seg[0] == 0x0064 && seg[1] == 0xff9b {
                    return true;
                }
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                    || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
            }
        }
    }

    pub(crate) fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0,
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .or_else(|| v6.to_ipv4())
                        .is_some_and(|m| m.is_loopback() || m.is_unspecified() || m.octets()[0] == 0)
            }
        }
    }

    pub fn is_cloud_metadata_ip(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => v4.octets() == [169, 254, 169, 254],
            std::net::IpAddr::V6(v6) => {
                if v6
                    .to_ipv4_mapped()
                    .or_else(|| v6.to_ipv4())
                    .is_some_and(|m| m.octets() == [169, 254, 169, 254])
                {
                    return true;
                }
                let seg = v6.segments();
                // AWS IPv6 IMDS: fd00:ec2::254
                if seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                    return true;
                }
                // NAT64: 64:ff9b::/96 und 64:ff9b:1::/48 mit eingebetteter 169.254.169.254
                let is_nat64_prefix = (seg[0] == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2..6] == [0, 0, 0, 0])
                    || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
                if is_nat64_prefix {
                    let embedded_v4 = [
                        (seg[6] >> 8) as u8,
                        (seg[6] & 0xff) as u8,
                        (seg[7] >> 8) as u8,
                        (seg[7] & 0xff) as u8,
                    ];
                    if embedded_v4 == [169, 254, 169, 254] {
                        return true;
                    }
                }
                false
            }
        }
    }

    pub fn normalize_url_host(raw_host: &str) -> String {
        raw_host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    pub fn is_metadata_hostname(host: &str) -> bool {
        matches!(
            host,
            "metadata" | "metadata.goog" | "metadata.google.internal" | "instance-data"
        )
    }

    pub(crate) fn is_localhost_hostname(host: &str) -> bool {
        host == "localhost" || host.ends_with(".localhost")
    }

    pub(crate) fn is_local_mdns_hostname(host: &str) -> bool {
        host == "local" || host.ends_with(".local")
    }

    /// Parst alternative IPv4-Darstellungen (Dezimal-Integer wie `2130706433`, Hex `0x7f000001`,
    /// Oktal `0177.0.0.1`, Kurzformen wie `127.1` / `169.254.43518`) gemäß BSD-`inet_aton`-Regeln
    /// als Defense-in-Depth neben der URL-Normalisierung.
    pub(crate) fn parse_nonstandard_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
        let clean = Self::normalize_url_host(host);
        if clean.is_empty() || clean.contains(':') {
            return None;
        }
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
            return None;
        }
        let mut nums: Vec<u32> = Vec::with_capacity(parts.len());
        for part in parts {
            let val = if let Some(hex) = part.strip_prefix("0x") {
                if hex.is_empty() {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else if let Some(oct) = part.strip_prefix('0')
                && !oct.is_empty()
            {
                u32::from_str_radix(oct, 8).ok()?
            } else {
                part.parse::<u32>().ok()?
            };
            nums.push(val);
        }
        let addr_u32 = match nums.as_slice() {
            [a] => *a,
            [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
            [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
            [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                (*a << 24) | (*b << 16) | (*c << 8) | *d
            }
            _ => return None,
        };
        Some(std::net::Ipv4Addr::from(addr_u32))
    }

    /// Strenger Redirect-Hop-Guard für `WEB_HTTP_CLIENT` (`web_extract`): blockiert JEDEN
    /// HTTP-Redirect auf Nicht-HTTP(S), Userinfo-URLs, Localhost oder private/Link-Local/Metadata-IPs
    /// (inkl. Kurz-/Oktal-/Dezimal-IPv4-Formen und IPv4-mapped IPv6).
    pub fn check_redirect_url(url: &reqwest::Url) -> Result<(), String> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(format!("Redirect-Scheme blockiert: {scheme}"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("Redirect mit URL-Userinfo (@) aus SSRF-Gründen blockiert".to_string());
        }
        if let Some(host_str) = url.host_str() {
            let h = Self::normalize_url_host(host_str);
            if h.is_empty()
                || Self::is_metadata_hostname(&h)
                || Self::is_localhost_hostname(&h)
                || Self::is_local_mdns_hostname(&h)
            {
                return Err(format!("SSRF-Redirect auf internen Host blockiert: {h}"));
            }
            let parsed_ip = h
                .parse::<std::net::IpAddr>()
                .ok()
                .or_else(|| Self::parse_nonstandard_ipv4(&h).map(std::net::IpAddr::V4));
            if let Some(ip) = parsed_ip
                && (Self::is_cloud_metadata_ip(ip) || Self::is_ssrf_blocked_ip(ip))
            {
                return Err(format!("SSRF-Redirect auf private/lokale IP blockiert: {ip}"));
            }
        } else {
            return Err("Redirect ohne gültigen Host blockiert".to_string());
        }
        Ok(())
    }

    /// URL-Guard für Web-Tools: parst strikt via `reqwest::Url` (verhindert `@`-Userinfo- & IPv6-`[::1]`-Bypässe),
    /// blockiert Cloud-Metadata `169.254.169.254`, Localhost/LAN/Private-Netze (standardmäßig Fail-Closed) und prüft Domain-Whitelist.
    pub fn check_url(&self, raw_url: &str) -> Result<(), String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed = if trimmed.contains("://") {
            reqwest::Url::parse(trimmed).map_err(|e| format!("Ungültige URL '{}': {}", raw_url, e))?
        } else {
            // Suchbegriffe ohne Scheme nicht fälschlich parsen; nur domainartige Strings prüfen
            if trimmed.contains(char::is_whitespace) {
                return Ok(());
            }
            match reqwest::Url::parse(&format!("https://{trimmed}")) {
                Ok(u) => u,
                Err(e) => {
                    if trimmed.contains(':')
                        || trimmed.contains('/')
                        || trimmed.contains('@')
                        || trimmed.contains('[')
                    {
                        return Err(format!("Ungültige URL '{}': {}", raw_url, e));
                    }
                    return Ok(());
                }
            }
        };

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "URL-Scheme '{}' ist nicht erlaubt (nur http/https): {}",
                parsed.scheme(),
                raw_url
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "URL mit eingebetteten Zugangsdaten (@-Authority) aus SSRF-Gründen blockiert: {}",
                raw_url
            ));
        }
        let Some(host_raw) = parsed.host_str() else {
            return Err(format!("URL ohne Host abgelehnt: {}", raw_url));
        };
        let host = Self::normalize_url_host(host_raw);
        if host.is_empty() {
            return Err(format!("URL ohne Host abgelehnt: {}", raw_url));
        }

        // Cloud-Metadata-Endpunkte sind immer blockiert (auch bei allow_private_urls=true)
        if Self::is_metadata_hostname(&host) {
            return Err(format!("Cloud-Metadata-Zugriff blockiert: {}", raw_url));
        }

        // Hostname `localhost` / `*.localhost`
        if Self::is_localhost_hostname(&host) {
            if !(self.allow_private_urls && self.allow_localhost) {
                return Err(format!(
                    "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): {}",
                    raw_url
                ));
            }
            return Ok(());
        }

        // mDNS/Bonjour `*.local`
        if Self::is_local_mdns_hostname(&host) {
            if !(self.allow_private_urls && self.allow_lan) {
                return Err(format!(
                    "Lokaler mDNS-Host (.local) blockiert (permissions.allow_lan / security.allow_private_urls): {}",
                    raw_url
                ));
            }
            return Ok(());
        }

        // IPv4 / IPv6 (inkl. Integer-/Oktal-/Hex-/Kurz-IPv4 wie 2130706433 / 127.1 → 127.0.0.1)
        if let Some(ip) = host
            .parse::<std::net::IpAddr>()
            .ok()
            .or_else(|| Self::parse_nonstandard_ipv4(&host).map(std::net::IpAddr::V4))
        {
            if Self::is_cloud_metadata_ip(ip) {
                return Err(format!("Cloud-Metadata-IP blockiert: {}", raw_url));
            }
            if Self::is_loopback_ip(ip) {
                if !(self.allow_private_urls && self.allow_localhost) {
                    return Err(format!(
                        "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): {}",
                        raw_url
                    ));
                }
                return Ok(());
            }
            if Self::is_ssrf_blocked_ip(ip) {
                if !(self.allow_private_urls && self.allow_lan) {
                    return Err(format!(
                        "LAN-/Private-IP-Zugriff blockiert (permissions.allow_lan / security.allow_private_urls): {}",
                        raw_url
                    ));
                }
                return Ok(());
            }
            return Ok(());
        }

        // Domain: Whitelist (leer = alle öffentlichen Domains erlaubt)
        if !self.url_domain_whitelist.is_empty() {
            let allowed = self.url_domain_whitelist.iter().any(|d| {
                let d = d
                    .trim()
                    .trim_end_matches('/')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
            });
            if !allowed {
                return Err(format!(
                    "Domain nicht in der Whitelist (permissions.url_domain_whitelist): {}",
                    host
                ));
            }
        }
        Ok(())
    }

    /// Lexikalische URL-Prüfung + asynchrone DNS-Auflösung (Fail-Closed bei DNS-Fehlern).
    /// Prüft JEDE aufgelöste IP gegen `is_cloud_metadata_ip` (immer blockiert, selbst bei
    /// `allow_private_urls=true`) sowie `is_loopback_ip` / `is_ssrf_blocked_ip`.
    pub async fn check_url_with_dns(&self, url: &str) -> Result<Vec<std::net::SocketAddr>, String> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err("Leere URL abgelehnt".to_string());
        }
        self.check_url(trimmed)?;
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("Ungültige URL '{url}': {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "URL-Scheme '{}' ist nicht erlaubt (nur http/https): {}",
                parsed.scheme(),
                url
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "URL mit eingebetteten Zugangsdaten (@-Authority) aus SSRF-Gründen blockiert: {}",
                url
            ));
        }
        let Some(host_raw) = parsed.host_str() else {
            return Err(format!("URL ohne Host abgelehnt: {url}"));
        };
        let host = Self::normalize_url_host(host_raw);
        if host.is_empty() {
            return Err(format!("URL ohne Host abgelehnt: {url}"));
        }
        if Self::is_metadata_hostname(&host) {
            return Err(format!("Cloud-Metadata-Zugriff blockiert: {url}"));
        }
        let port = parsed.port_or_known_default().unwrap_or(80);

        if let Some(ip) = host
            .parse::<std::net::IpAddr>()
            .ok()
            .or_else(|| Self::parse_nonstandard_ipv4(&host).map(std::net::IpAddr::V4))
        {
            if Self::is_cloud_metadata_ip(ip) {
                return Err(format!("Cloud-Metadata-IP blockiert: {url}"));
            }
            if Self::is_loopback_ip(ip) && !(self.allow_private_urls && self.allow_localhost) {
                return Err(format!(
                    "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): {url}"
                ));
            }
            if !Self::is_loopback_ip(ip)
                && Self::is_ssrf_blocked_ip(ip)
                && !(self.allow_private_urls && self.allow_lan)
            {
                return Err(format!(
                    "LAN-/Private-IP-Zugriff blockiert (permissions.allow_lan / security.allow_private_urls): {url}"
                ));
            }
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }

        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS-Auflösung für '{host}' fehlgeschlagen (Fail-Closed): {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!(
                "DNS-Auflösung für '{host}' lieferte keine Adressen (Fail-Closed)"
            ));
        }
        for addr in &addrs {
            let ip = addr.ip();
            if Self::is_cloud_metadata_ip(ip) {
                return Err(format!(
                    "Cloud-Metadata-IP via DNS für '{host}' blockiert: {ip}"
                ));
            }
            if Self::is_loopback_ip(ip) && !(self.allow_private_urls && self.allow_localhost) {
                return Err(format!(
                    "DNS-Rebinding/Loopback-IP für '{host}' blockiert: {ip}"
                ));
            }
            if !Self::is_loopback_ip(ip)
                && Self::is_ssrf_blocked_ip(ip)
                && !(self.allow_private_urls && self.allow_lan)
            {
                return Err(format!(
                    "DNS-Rebinding/Private-IP für '{host}' blockiert: {ip}"
                ));
            }
        }
        Ok(addrs)
    }

    /// Einheitliche Outbound-URL-Fassade mit DNS-Pinning: parst und validiert Scheme (`http`/`https`),
    /// verbietet Userinfo (`@`), prüft Domain-Whitelist, blockiert Cloud-Metadata (immer) sowie
    /// private/Localhost-IPs NACH der DNS-Auflösung gemäß `self`, und liefert die normalisierte URL
    /// zusammen mit den gepinnten `SocketAddr`-Zieladressen für `reqwest::Client::builder().resolve_to_addrs(...)`.
    pub async fn resolve_and_validate_outbound_url(
        &self,
        raw_url: &str,
    ) -> Result<(reqwest::Url, Vec<std::net::SocketAddr>), String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("Leere URL abgelehnt".to_string());
        }
        let mut parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("Ungültige URL '{raw_url}': {e}"))?;
        let addrs = self.check_url_with_dns(trimmed).await?;
        if let Some(host_raw) = parsed.host_str().map(str::to_string) {
            let clean = Self::normalize_url_host(&host_raw);
            if host_raw.ends_with('.')
                && clean.parse::<std::net::IpAddr>().is_err()
                && !clean.is_empty()
            {
                let _ = parsed.set_host(Some(&clean));
            }
        }
        Ok((parsed, addrs))
    }

    /// Statischer Outbound-URL-Guard mit DNS-Auflösung: blockiert immer Cloud-Metadata-Hosts/-IPs
    /// (auch bei `allow_private == true`), schlägt bei DNS-Fehlern geschlossen fehl und blockiert
    /// Loopback/LAN/ULA/CGNAT, wenn `!allow_private`.
    pub async fn validate_outbound_url_dns(
        url: &str,
        allow_private: bool,
    ) -> Result<Vec<std::net::SocketAddr>, String> {
        let cfg = GuardrailConfig {
            allow_private_urls: allow_private,
            allow_localhost: allow_private,
            allow_lan: allow_private,
            url_domain_whitelist: Vec::new(),
            ..Self::default()
        };
        cfg.check_url_with_dns(url).await
    }

    /// Post-Processing für jeden Tool-Output: Secret-Maskierung + Zeichen-Limit.
    pub fn post_process(&self, output: &str) -> String {
        self.clip_chars(&self.redact_output(output))
    }

    /// Erstellt eine effektive Guardrail-Kopie, die live in `live` gesetzte Keys übernimmt
    /// und nicht gesetzte Keys aus `&self` beibehält (ermöglicht Live-Updates mitten im Turn).
    pub fn merge_live(&self, live: &HashMap<String, String>) -> Self {
        if live.is_empty() {
            return self.clone();
        }
        let parsed = Self::from_configs(live);
        let has_any = |keys: &[&str]| keys.iter().any(|k| live.contains_key(*k));
        GuardrailConfig {
            command_allowlist: if live.contains_key("permissions.command_allowlist") {
                parsed.command_allowlist
            } else {
                self.command_allowlist.clone()
            },
            blocked_paths: if live.contains_key("permissions.blocked_paths") {
                parsed.blocked_paths
            } else if live.contains_key("permissions.disable_default_blocked_paths") {
                let mut merged = parsed.blocked_paths;
                for entry in &self.blocked_paths {
                    let is_default = DEFAULT_BLOCKED_PATHS
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(entry));
                    if !is_default && !merged.iter().any(|e| e.eq_ignore_ascii_case(entry)) {
                        merged.push(entry.clone());
                    }
                }
                merged
            } else {
                self.blocked_paths.clone()
            },
            sandbox_mode: if live.contains_key("permissions.sandbox_mode") {
                parsed.sandbox_mode
            } else {
                self.sandbox_mode.clone()
            },
            project_dir: if live.contains_key("terminal.cwd") {
                parsed.project_dir
            } else {
                self.project_dir.clone()
            },
            extra_workspace_dirs: if live.contains_key("terminal.workspace_dirs") {
                parsed.extra_workspace_dirs
            } else {
                self.extra_workspace_dirs.clone()
            },
            sandbox_workspace_readonly: if live.contains_key("permissions.sandbox_workspace_readonly") {
                parsed.sandbox_workspace_readonly
            } else {
                self.sandbox_workspace_readonly
            },
            workspace_lease_only: self.workspace_lease_only,
            sandbox_writable_dirs: if live.contains_key("terminal.sandbox_writable_dirs") {
                parsed.sandbox_writable_dirs
            } else {
                self.sandbox_writable_dirs.clone()
            },
            always_mount_dir: if live.contains_key("terminal.sandbox_always_mount_dir") {
                parsed.always_mount_dir
            } else {
                self.always_mount_dir.clone()
            },
            always_mount_mode: if live.contains_key("terminal.sandbox_always_mount_mode") {
                parsed.always_mount_mode
            } else {
                self.always_mount_mode.clone()
            },
            session_sandbox_dir: self.session_sandbox_dir.clone(),
            parent_sandbox_dir: self.parent_sandbox_dir.clone(),
            session_attachments_dir: self.session_attachments_dir.clone(),
            parent_attachments_dir: self.parent_attachments_dir.clone(),
            skills_dir: self.skills_dir.clone(),
            prevent_destructive: if live.contains_key("permissions.prevent_destructive") {
                parsed.prevent_destructive
            } else {
                self.prevent_destructive
            },
            auto_approve_readonly: if live.contains_key("permissions.auto_approve_readonly") {
                parsed.auto_approve_readonly
            } else {
                self.auto_approve_readonly
            },
            redact_secrets: if has_any(&["security.redact_secrets", "permissions.redact_api_keys"]) {
                parsed.redact_secrets
            } else {
                self.redact_secrets
            },
            redact_passwords: if live.contains_key("permissions.redact_passwords") {
                parsed.redact_passwords
            } else {
                self.redact_passwords
            },
            output_clip_chars: if live.contains_key("permissions.output_clip_chars") {
                parsed.output_clip_chars
            } else {
                self.output_clip_chars
            },
            allow_private_urls: if has_any(&[
                "security.allow_private_urls",
                "browser.allow_private_urls",
            ]) {
                parsed.allow_private_urls
            } else {
                self.allow_private_urls
            },
            browser_auto_local_for_private_urls: if live.contains_key("browser.auto_local_for_private_urls") {
                parsed.browser_auto_local_for_private_urls
            } else {
                self.browser_auto_local_for_private_urls
            },
            allow_lan: if live.contains_key("permissions.allow_lan") {
                parsed.allow_lan
            } else {
                self.allow_lan
            },
            allow_localhost: if live.contains_key("permissions.allow_localhost") {
                parsed.allow_localhost
            } else {
                self.allow_localhost
            },
            url_domain_whitelist: if live.contains_key("permissions.url_domain_whitelist") {
                parsed.url_domain_whitelist
            } else {
                self.url_domain_whitelist.clone()
            },
            allow_workspace_builds: if live.contains_key("permissions.allow_workspace_builds") {
                parsed.allow_workspace_builds
            } else {
                self.allow_workspace_builds
            },
            allow_workspace_scripts: if live.contains_key("permissions.allow_workspace_scripts") {
                parsed.allow_workspace_scripts
            } else {
                self.allow_workspace_scripts
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> GuardrailConfig {
        GuardrailConfig::from_configs(&HashMap::new())
    }

    #[test]
    fn defaults_are_safe_and_legacy_compatible() {
        let g = cfg();
        assert!(g.prevent_destructive, "UI-Default: destruktiv blockieren");
        assert!(g.auto_approve_readonly);
        assert!(g.redact_secrets && g.redact_passwords);
        assert_eq!(g.sandbox_mode, "project", "fehlend = UI-Default project");
        assert!(g.sandbox_workspace_readonly, "v0.5.13 Default: Projektordner im Sandbox-Modus Nur Lesen");
        assert!(g.project_dir.is_some(), "project_dir fällt auf current_dir zurück");
        let in_cwd = std::env::current_dir().unwrap().join("foo.txt");
        assert!(g.read_allowed(&in_cwd.to_string_lossy()).is_ok());
        assert!(
            g.write_allowed(&in_cwd.to_string_lossy()).is_err(),
            "ohne Lease oder Per-Ordner-RW muss Schreiben im Projektordner standardmäßig blockiert sein"
        );
        assert!(
            g.clone()
                .with_workspace_writable(true)
                .write_allowed(&in_cwd.to_string_lossy())
                .is_ok()
        );
        let in_tmp = std::env::temp_dir().join("hermes_guardrail_tmp_ok.txt");
        assert!(g.write_allowed(&in_tmp.to_string_lossy()).is_ok());
        assert!(g.write_allowed(r"C:\Windows\evil.txt").is_err());
        assert!(!g.allow_private_urls && !g.allow_lan && !g.allow_localhost);
    }

    #[test]
    fn sandbox_labels_map() {
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert(
            "permissions.sandbox_mode".into(),
            "Projektordner & Unterverzeichnisse (Sicher)".into(),
        );
        assert_eq!(GuardrailConfig::from_configs(&c).sandbox_mode, "project");
        c.insert(
            "permissions.sandbox_mode".into(),
            "Benutzerprofil (~)".into(),
        );
        assert_eq!(GuardrailConfig::from_configs(&c).sandbox_mode, "home");
        c.insert(
            "permissions.sandbox_mode".into(),
            "Uneingeschränkt (Lokaler Admin)".into(),
        );
        assert_eq!(
            GuardrailConfig::from_configs(&c).sandbox_mode,
            "unrestricted"
        );
    }

    #[test]
    fn allowlist_prefix_match() {
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert(
            "permissions.command_allowlist".into(),
            "git status, cargo test, dir".into(),
        );
        let g = GuardrailConfig::from_configs(&c);
        assert!(g.is_allowlisted("git status"));
        assert!(g.is_allowlisted("cargo test --workspace"));
        assert!(g.is_allowlisted("  dir C:\\AI "));
        assert!(!g.is_allowlisted("git push origin main"));
        assert!(!g.is_allowlisted("dir; rm -rf /*"));
        assert!(!g.is_allowlisted("dir\nwhoami"));
        // Edge-Case #1: Wortgrenze, Input-Redirection `<` & Flag-RCE-Schutz
        assert!(!g.is_allowlisted("dirname /tmp"));
        assert!(!g.is_allowlisted("dirac --help"));
        assert!(!g.is_allowlisted("git status < /etc/passwd"));
        assert!(!g.is_allowlisted("cargo test --config build.rustc-wrapper=evil"));
        assert!(!g.is_allowlisted("git status -c core.pager=evil"));
        let mut c_rg = HashMap::new();
        c_rg.insert("permissions.command_allowlist".into(), "rg".into());
        let g_rg = GuardrailConfig::from_configs(&c_rg);
        assert!(g_rg.is_allowlisted("rg foo src/"));
        assert!(!g_rg.is_allowlisted("rgedit foo"));
        assert!(!g_rg.is_allowlisted("rg --pre=./evil.sh foo"));
    }

    #[test]
    fn destructive_block() {
        let g = cfg();
        assert!(g.destructive_block_reason("rm -rf /").is_some());
        assert!(g.destructive_block_reason("rm -rf /*").is_some());
        assert!(g.destructive_block_reason("rm -rf ~/*").is_some());
        assert!(g.destructive_block_reason("rm -fr /").is_some());
        assert!(g.destructive_block_reason("rm -rf --no-preserve-root /").is_some());
        assert!(g.destructive_block_reason("find / -delete").is_some());
        assert!(g.destructive_block_reason("Remove-Item -Force -Recurse C:\\foo").is_some());
        assert!(g.destructive_block_reason("rd /s /q C:\\foo").is_some());
        assert!(g.destructive_block_reason("git clean -fdx").is_some());
        assert!(g.destructive_block_reason("rm -rf .").is_some());
        assert!(g.destructive_block_reason("rm -rf *").is_some());
        assert!(g.destructive_block_reason("rm -rf /home").is_some());
        assert!(g.destructive_block_reason("rm -rf $HOME/projects").is_some());
        assert!(g.destructive_block_reason("Remove-Item -Recurse C:\\foo").is_some());
        assert!(g.destructive_block_reason(r#"python -c "import shutil; shutil.rmtree('/')""#).is_some());
        assert!(g.destructive_block_reason("rm file.txt").is_none());
        assert!(
            g.destructive_block_reason("del /f /s /q C:\\temp\\*")
                .is_some()
        );
        assert!(g.destructive_block_reason("format C:").is_some());
        assert!(g.destructive_block_reason("diskpart").is_some());
        assert!(g.destructive_block_reason("cargo build").is_none());
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert("permissions.prevent_destructive".into(), "false".into());
        assert!(
            GuardrailConfig::from_configs(&c)
                .destructive_block_reason("rm -rf /")
                .is_none()
        );
    }

    #[test]
    fn blocked_paths_wildcard() {
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert(
            "permissions.blocked_paths".into(),
            r"C:\Windows, C:\Users\*\*.ssh".into(),
        );
        let g = GuardrailConfig::from_configs(&c);
        assert!(g.path_blocked(r"C:\Windows\System32"));
        assert!(g.path_blocked(r"C:\Users\alice\.ssh\id_rsa"));
        assert!(!g.path_blocked(r"C:\workspace\project\Cargo.toml"));
    }

    #[test]
    fn default_blocked_paths_protect_secrets() {
        let g = cfg();
        assert!(g.command_blocked_path_reason("cat ~/.ssh/id_rsa").is_some());
        assert!(g.command_blocked_path_reason(r"cat C:\Users\me\.env").is_some());
        assert!(g.command_blocked_path_reason("type .env").is_some());
        assert!(g.command_blocked_path_reason("cat ~/.aws/credentials").is_some());
        assert!(g.command_blocked_path_reason("cat ~/.gnupg/secring.gpg").is_some());
        assert!(g.command_blocked_path_reason("cat .env.example").is_none());
        assert!(g.command_blocked_path_reason(r"cat C:\workspace\project\Cargo.toml").is_none());
    }

    #[test]
    fn sandbox_project_writes() {
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert("permissions.sandbox_mode".into(), "project".into());
        c.insert("terminal.cwd".into(), r"C:\workspace\project".into());
        let g = GuardrailConfig::from_configs(&c);
        assert!(g.read_allowed(r"C:\workspace\project\src\x.rs").is_ok());
        assert!(g.write_allowed(r"C:\workspace\project\src\x.rs").is_err());
        let g_rw = g.with_workspace_writable(true);
        assert!(g_rw.write_allowed(r"C:\workspace\project\src\x.rs").is_ok());
        assert!(g_rw.write_allowed(r"C:\Windows\temp.txt").is_err());
    }

    #[test]
    fn redaction() {
        let g = cfg();
        let out = g.redact_output("key=sk-abcDEF1234567890xyz token: ghp_ABCDEFGHIJKLMNOPQRSTUVWX --password hunter2 Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig");
        assert!(!out.contains("sk-abcDEF"), "OpenAI-Key unmaskiert: {}", out);
        assert!(!out.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWX"));
        assert!(!out.contains("hunter2"));
        assert!(out.contains("REDACTED"));
        // Normaler Text bleibt erhalten
        let clean = g.redact_output("cargo test: 109 passed");
        assert_eq!(clean, "cargo test: 109 passed");
    }

    #[test]
    fn char_clip() {
        let mut c: HashMap<String, String> = HashMap::new();
        c.insert("permissions.output_clip_chars".into(), "5000".into());
        let g = GuardrailConfig::from_configs(&c);
        let long = "x".repeat(6000);
        let clipped = g.clip_chars(&long);
        assert!(clipped.chars().count() < 6000);
        assert!(clipped.contains("abgeschnitten"));
    }

    #[test]
    fn url_guards() {
        let g = cfg(); // v0.2.5 Fail-Closed Default: lokale/private IPs blockiert, öffentliche erlaubt
        assert!(g.check_url("http://127.0.0.1:1234/v1").is_err());
        assert!(g.check_url("http://[::1]:8808/api").is_err());
        assert!(g.check_url("http://[::ffff:127.0.0.1]:8808/api").is_err());
        assert!(g.check_url("http://0.0.0.0:8808/api").is_err());
        assert!(g.check_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(g.check_url("http://example.com:80@127.0.0.1:8808/").is_err());
        assert!(g.check_url("https://example.com/x?q=1").is_ok());

        let mut c_allow: HashMap<String, String> = HashMap::new();
        c_allow.insert("security.allow_private_urls".into(), "true".into());
        c_allow.insert("permissions.allow_localhost".into(), "true".into());
        let g_local = GuardrailConfig::from_configs(&c_allow);
        assert!(g_local.check_url("http://127.0.0.1:1234/v1").is_ok());
        assert!(g_local.check_url("http://[::1]:1234/v1").is_ok());
        // Cloud-Metadata bleibt selbst mit allow_localhost/allow_private_urls gesperrt
        assert!(g_local.check_url("http://169.254.169.254/latest/meta-data/").is_err());

        let mut c: HashMap<String, String> = HashMap::new();
        c.insert("permissions.allow_lan".into(), "false".into());
        c.insert("security.allow_private_urls".into(), "true".into());
        let g2 = GuardrailConfig::from_configs(&c);
        assert!(g2.check_url("http://192.168.1.50:3000/").is_err());
        assert!(g2.check_url("https://example.com").is_ok());

        let mut c: HashMap<String, String> = HashMap::new();
        c.insert("permissions.allow_localhost".into(), "false".into());
        let g3 = GuardrailConfig::from_configs(&c);
        assert!(g3.check_url("http://127.0.0.1:8808/api").is_err());

        let mut c: HashMap<String, String> = HashMap::new();
        c.insert(
            "permissions.url_domain_whitelist".into(),
            "example.com, docs.nousresearch.com".into(),
        );
        let g4 = GuardrailConfig::from_configs(&c);
        assert!(g4.check_url("https://sub.example.com/page").is_ok());
        assert!(g4.check_url("https://evil.com").is_err());
        assert!(g4.check_url("http://example.com@evil.com/").is_err());
    }

    #[test]
    fn glob_match_basics() {
        assert!(GuardrailConfig::glob_match(
            r"C:\Users\*\*.ssh",
            r"C:\Users\bob\.ssh"
        ));
        assert!(!GuardrailConfig::glob_match(
            r"C:\Users\*\*.ssh",
            r"C:\Users\bob\.gitconfig"
        ));
        assert!(GuardrailConfig::glob_match(
            "C:\\Windows*",
            "c:\\windows\\system32"
        ));
    }

    // ── F-02: Kanonisierung — Traversal-Sequenzen umgehen Sandbox/Blocklisten nicht mehr ────

    fn cfg_f02(sandbox: &str, project_dir: Option<&str>, blocked: &[&str]) -> GuardrailConfig {
        GuardrailConfig {
            command_allowlist: vec![],
            blocked_paths: blocked.iter().map(|s| s.to_string()).collect(),
            sandbox_mode: sandbox.to_string(),
            project_dir: project_dir.map(|s| s.to_string()),
            extra_workspace_dirs: vec![],
            sandbox_workspace_readonly: false,
            workspace_lease_only: false,
            sandbox_writable_dirs: vec![],
            always_mount_dir: None,
            always_mount_mode: "off".to_string(),
            session_sandbox_dir: None,
            parent_sandbox_dir: None,
            session_attachments_dir: None,
            parent_attachments_dir: None,
            skills_dir: None,
            prevent_destructive: true,
            auto_approve_readonly: true,
            redact_secrets: false,
            redact_passwords: false,
            output_clip_chars: None,
            allow_private_urls: true,
            browser_auto_local_for_private_urls: true,
            allow_lan: true,
            allow_localhost: true,
            url_domain_whitelist: vec![],
            allow_workspace_builds: false,
            allow_workspace_scripts: false,
        }
    }

    #[test]
    fn f02_normalize_path_resolves_traversal() {
        assert_eq!(GuardrailConfig::normalize_path(r"C:\proj\..\evil.txt"), "C:\\evil.txt");
        assert_eq!(GuardrailConfig::normalize_path("a/./b/../c"), "a\\c");
        assert_eq!(GuardrailConfig::normalize_path("../../x"), "..\\..\\x");
    }

    #[test]
    fn f02_dotdot_cannot_escape_project_sandbox() {
        let g = cfg_f02("project", Some(r"C:\proj"), &[]);
        assert!(g.write_allowed(r"C:\proj\..\evil.txt").is_err(), "F-02: ..-Escape muss blockiert sein");
        assert!(g.write_allowed(r"C:\proj\src\main.rs").is_ok(), "legitimer Pfad bleibt erlaubt");
        assert!(g.write_allowed(r"C:\projectX\y.txt").is_err(), "Geschwisterordner (Trenner-Grenze) muss blockiert sein");
    }

    #[test]
    fn f02_dotdot_cannot_bypass_blocked_paths() {
        let g = cfg_f02("unrestricted", None, &[r"C:\secret"]);
        assert!(g.path_blocked(r"C:\other\..\secret\x.txt"), "F-02: ..-Escape in gesperrtes Verzeichnis");
        assert!(!g.path_blocked(r"C:\other\ok.txt"));
    }

    #[test]
    fn command_blocked_path_reason_enforces_paths_and_allows_safe_bins() {
        let g = cfg_f02(
            "unrestricted",
            None,
            &[r"C:\Windows", r"C:\Program Files", r"C:\Users\*\*.ssh"],
        );
        assert!(
            g.command_blocked_path_reason(r"cat C:\Users\alice\.ssh\id_rsa").is_some(),
            ".ssh key read via shell must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"dir C:\Windows\System32").is_some(),
            "System32 inspection must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r#"echo x > "C:\Program Files\evil.txt""#).is_some(),
            "write to quoted Program Files path must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r#"dir "C:\Program Files""#).is_some(),
            "dir on quoted Program Files must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r#""C:\Program Files\Wireshark\tshark.exe" -v"#).is_none(),
            "leading .exe invocation outside System32/.ssh must remain allowed"
        );
        assert!(
            g.command_blocked_path_reason("cargo test --workspace").is_none(),
            "normal project command must remain allowed"
        );
    }

    #[test]
    fn canonicalize_best_effort_resolves_nonexistent_child_inside_blocked_dir() {
        let base = std::env::temp_dir().join(format!(
            "hermes_guardrails_canon_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let blocked_dir = base.join("vault_secret");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        let blocked_str = GuardrailConfig::strip_windows_verbatim(
            &std::fs::canonicalize(&blocked_dir).unwrap(),
        );
        let g = cfg_f02("unrestricted", None, &[&blocked_str]);
        let nested_new = base
            .join("sub")
            .join("..")
            .join("vault_secret")
            .join("new_token.json");
        let blocked = g.path_blocked(&nested_new.to_string_lossy());
        let _ = std::fs::remove_dir_all(&base);
        assert!(blocked);
    }

    #[test]
    fn default_blocked_paths_block_prefixed_env_and_appdata_vars() {
        let g = GuardrailConfig::from_configs(&HashMap::new());
        assert!(g.path_blocked("prod.env"));
        assert!(g.path_blocked("secrets.env"));
        assert!(g.path_blocked(r"C:\proj\prod.env"));
        assert!(g.path_blocked(r"C:\proj\staging.env.local"));
        assert!(!g.path_blocked("prod.env.example"));
        assert!(!g.path_blocked("src/dotenv.rs"));

        assert!(g.command_blocked_path_reason("cat prod.env").is_some());
        assert!(g.command_blocked_path_reason("type secrets.env").is_some());
        assert!(g.command_blocked_path_reason(r"cat %APPDATA%\Microsoft\Credentials\cred").is_some());
        assert!(g.command_blocked_path_reason(r"type $env:APPDATA\Microsoft\Protect\masterkey").is_some());
        assert!(g.command_blocked_path_reason(r"cat %LOCALAPPDATA%\rusty-hermes\vault\k").is_some());
        assert!(g.command_blocked_path_reason(r#"cat "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data""#).is_some());
    }

    #[test]
    fn default_blocked_paths_cover_linux_and_macos_profiles_and_cli_creds() {
        let g = GuardrailConfig::from_configs(&HashMap::new());
        assert!(g.path_blocked("/home/alice/.config/google-chrome/Default/Login Data"));
        assert!(g.path_blocked("/home/alice/.mozilla/firefox/abc.default/logins.json"));
        assert!(g.path_blocked("/home/alice/.kube/config"));
        assert!(g.path_blocked("/home/alice/.docker/config.json"));
        assert!(g.path_blocked("/home/alice/.git-credentials"));
        assert!(g.path_blocked("/home/alice/.netrc"));
        assert!(g.path_blocked("/home/alice/.npmrc"));
        assert!(g.path_blocked("/home/alice/.pypirc"));
        assert!(g.path_blocked("/Users/alice/Library/Keychains/login.keychain-db"));
    }

    #[test]
    fn default_blocked_paths_block_hermes_db_master_key_bare_creds_and_key_files() {
        let g = GuardrailConfig::from_configs(&HashMap::new());
        // Hermes DB, WAL/SHM, master keys & external keystore
        for p in [
            ".master.key",
            "/home/alice/.hermes/.master.key",
            "/home/alice/.config/rusty-hermes-keystore/master-1234.key",
            "hermes.db",
            "hermes.db-wal",
            "hermes.db-shm",
            r"C:\Users\alice\AppData\Local\rusty-hermes\hermes.db",
            "/home/alice/.hermes/hermes.db",
            // Bare relative credential paths when cwd == $HOME
            ".npmrc",
            ".netrc",
            ".git-credentials",
            ".pypirc",
            ".kube/config",
            ".docker/config.json",
            ".ssh/id_rsa",
            // Private key / vault extensions
            "server.pem",
            "/etc/ssl/private/cert.pfx",
            "wallet.p12",
            "passwords.kdbx",
            "id_ed25519",
            "my_id_rsa_backup",
        ] {
            assert!(g.path_blocked(p), "must block sensitive path: {p}");
        }

        // Shell command bypasses flagged in external audit ("cat .master.key" + "grep -a ... hermes.db")
        for cmd in [
            "cat .master.key",
            "cat ~/.hermes/.master.key",
            "grep -a sk- hermes.db",
            "grep -a enc:aead ~/.hermes/hermes.db",
            "cat .npmrc",
            "cat .netrc",
            "cat .git-credentials",
            "cat .kube/config",
            "cat .docker/config.json",
            "cat server.pem",
            "cat secrets.kdbx",
            "cat id_ed25519",
        ] {
            assert!(
                g.command_blocked_path_reason(cmd).is_some(),
                "shell command must be blocked: {cmd}"
            );
        }

        // Normal code files remain allowed
        assert!(!g.path_blocked("src/main.rs"));
        assert!(!g.path_blocked("Cargo.toml"));
        assert!(g.command_blocked_path_reason("cargo test --lib").is_none());
    }

    #[test]
    fn ssrf_and_redirect_guards_block_bypass_variants() {
        let g = GuardrailConfig::default();

        // Blocked URLs: loopback, IPv4-mapped IPv6, metadata, CGNAT, octal/hex/decimal loopback,
        // non-HTTP(S) schemes, and @-userinfo authority spoofing.
        for bad in [
            "http://127.0.0.1:8080/secret",
            "http://[::1]:8808/api/config",
            "http://[::ffff:127.0.0.1]/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://100.64.0.1/internal",
            "http://0177.0.0.1/octal",
            "http://0x7f000001/hex",
            "http://2130706433/decimal",
            "http://10.0.0.1/lan",
            "http://192.168.1.1/router",
            "http://example.com@127.0.0.1/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "http://sub.localhost/api",
        ] {
            assert!(
                g.check_url(bad).is_err(),
                "SSRF guard must reject URL: {bad}"
            );
        }

        // Public HTTPS URLs remain allowed by default
        assert!(g.check_url("https://example.com/docs").is_ok());

        // Redirect hop guard blocks internal targets and non-http(s) even when invoked standalone
        for bad_redir in [
            "http://127.0.0.1/internal",
            "http://[::ffff:127.0.0.1]/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.1.2/cgnat",
            "http://metadata.google.internal/",
            "https://user:pass@example.com/",
            "file:///etc/shadow",
        ] {
            let u = reqwest::Url::parse(bad_redir).expect("parse bad redirect URL");
            assert!(
                GuardrailConfig::check_redirect_url(&u).is_err(),
                "redirect guard must reject: {bad_redir}"
            );
        }
        let ok_redir = reqwest::Url::parse("https://docs.rs/reqwest").unwrap();
        assert!(GuardrailConfig::check_redirect_url(&ok_redir).is_ok());
    }

    #[test]
    fn canonical_path_guard_blocks_outside_project_and_symlinks() {
        let base = std::env::temp_dir().join(format!("hermes-gr-sym-{}", uuid::Uuid::new_v4()));
        let proj = base.join("project");
        let outside = base.join("outside");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join(".master.key");
        std::fs::write(&secret, "top-secret").unwrap();
        let inside = proj.join("ok.txt");
        std::fs::write(&inside, "hello").unwrap();

        let mut cfg = HashMap::new();
        cfg.insert("permissions.sandbox_mode".into(), "project".into());
        cfg.insert("terminal.cwd".into(), proj.to_string_lossy().into_owned());
        let g = GuardrailConfig::from_configs(&cfg);

        assert!(g.read_allowed(&inside.to_string_lossy()).is_ok());
        assert!(g.read_allowed(&secret.to_string_lossy()).is_err());

        // Path outside project_dir & temp_dir must be rejected in project sandbox
        let sys_outside = if cfg!(windows) {
            r"C:\Windows\System32\drivers\etc\hosts"
        } else {
            "/etc/hosts"
        };
        assert!(
            g.write_allowed(sys_outside).is_err(),
            "write outside project_dir must be rejected"
        );

        // Symlink inside project pointing to a blocked secret file must be rejected via canonicalization
        let link_path = proj.join("innocent_readme.txt");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&secret, &link_path).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&secret, &link_path).is_ok();
        if sym_ok {
            assert!(
                g.path_blocked(&link_path.to_string_lossy()),
                "symlink pointing to blocked .master.key must be blocked"
            );
            assert!(
                g.read_allowed(&link_path.to_string_lossy()).is_err(),
                "read_allowed must reject symlink to blocked .master.key"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn guardrails_cannot_be_disabled_via_config_without_env_opt_in() {
        let mut cfg = HashMap::new();
        cfg.insert("permissions.disable_default_blocked_paths".into(), "true".into());
        // Without HERMES_ALLOW_DISABLE_DEFAULT_BLOCKED_PATHS=1, default blocked paths stay active.
        if !matches!(
            std::env::var("HERMES_ALLOW_DISABLE_DEFAULT_BLOCKED_PATHS")
                .ok()
                .as_deref(),
            Some("1" | "true")
        ) {
            let g = GuardrailConfig::from_configs(&cfg);
            assert!(
                g.path_blocked(".master.key"),
                "DB config alone must not disable DEFAULT_BLOCKED_PATHS"
            );
            assert!(g.path_blocked("hermes.db"));
        }
    }

    #[test]
    fn c1_redact_output_preserves_prefix_and_never_leaks_base64_or_utf8_secrets() {
        let g = GuardrailConfig::default();
        // Base64 / URL / multi-separator values containing '=' and ':' must NEVER leak any prefix
        for (input, expected) in [
            ("api_key=c2VjcmV0X2tleQ==", "api_key=****REDACTED****"),
            ("pwd=SuperSecretPass==", "pwd=****REDACTED****"),
            ("export my_token: a=b=c:d==\n", "export my_token: ****REDACTED****\n"),
            ("secret=https://user:pass@x.test/cb?a=1&b=2==", "secret=****REDACTED****"),
            // Multi-byte UTF-8 before and inside secret must never panic or corrupt UTF-8 boundaries
            ("Passworthinweis_äöü pwd=abä===", "Passworthinweis_äöü pwd=****REDACTED****"),
            ("🔐api_key: geheim_ß_ä===", "🔐api_key: ****REDACTED****"),
            ("password: ::::====", "password: ****REDACTED****"),
        ] {
            let redacted = g.redact_output(input);
            assert_eq!(redacted, expected, "input={input:?}");
            assert!(!redacted.contains("c2VjcmV0"), "leaked base64 secret: {redacted}");
            assert!(!redacted.contains("SuperSecret"), "leaked password: {redacted}");
            assert!(!redacted.contains("abä"), "leaked utf8 password: {redacted}");
            assert!(!redacted.contains("geheim"), "leaked utf8 api_key: {redacted}");
        }
    }

    #[test]
    fn h2_env_template_exemption_only_applies_to_dotenv_patterns() {
        let mut cfg_map = HashMap::new();
        cfg_map.insert("permissions.blocked_paths".into(), r"*\.hermes\*, /home/*/.hermes*".into());
        let g = GuardrailConfig::from_configs(&cfg_map);

        // Legitimate .env templates remain allowed
        assert!(!g.path_blocked(".env.example"));
        assert!(!g.path_blocked(".env.sample"));
        assert!(!g.path_blocked(".env.template"));
        assert!(!g.path_blocked("/workspace/app/.env.example"));
        assert!(!g.path_blocked(r"C:\proj\staging.env.template"));

        // Sensitive non-.env patterns must NEVER be bypassed by appending .env.example/.sample/.template
        for blocked in [
            "/home/u/.ssh/id_rsa.env.example",
            r"C:\Users\u\.ssh\authorized_keys.env.sample",
            "/home/u/.aws/credentials.env.template",
            "/home/u/.gnupg/secring.env.example",
            "/home/u/.hermes/vault/secret.env.example",
            "/home/u/.hermes/foo.env.example",
            r"C:\Users\u\.hermes\foo.env.example",
            "hermes.db.env.example",
            "id_ed25519.env.template",
        ] {
            assert!(
                g.path_blocked(blocked),
                ".env.example exemption must not unblock non-.env rule: {blocked}"
            );
        }
    }

    #[tokio::test]
    async fn h3_metadata_ipv6_ula_trailing_dot_and_dns_guards() {
        // Cloud metadata variants: IPv4, IPv4-mapped, IPv4-compatible, NAT64, AWS IPv6 IMDS
        for meta_ip in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::169.254.169.254",
            "fd00:ec2::254",
        ] {
            let ip: std::net::IpAddr = meta_ip.parse().expect(meta_ip);
            assert!(
                GuardrailConfig::is_cloud_metadata_ip(ip),
                "expected metadata IP: {meta_ip}"
            );
            assert!(
                GuardrailConfig::is_ssrf_blocked_ip(ip),
                "metadata IP must also be SSRF-blocked: {meta_ip}"
            );
            // Even with allow_private = true, metadata IPs must ALWAYS be rejected
            let url = if ip.is_ipv6() {
                format!("http://[{meta_ip}]/latest/meta-data/")
            } else {
                format!("http://{meta_ip}/latest/meta-data/")
            };
            assert!(
                GuardrailConfig::validate_outbound_url_dns(&url, true)
                    .await
                    .is_err(),
                "metadata IP must fail even with allow_private=true: {url}"
            );
        }

        // ULA fc00::/7 blocked when !allow_private, allowed when allow_private && allow_lan
        let ula: std::net::IpAddr = "fd12:3456:789a::1".parse().unwrap();
        assert!(!GuardrailConfig::is_cloud_metadata_ip(ula));
        assert!(GuardrailConfig::is_ssrf_blocked_ip(ula));
        assert!(
            GuardrailConfig::validate_outbound_url_dns("http://[fd12:3456:789a::1]:8080/", false)
                .await
                .is_err()
        );
        assert!(
            GuardrailConfig::validate_outbound_url_dns("http://[fd12:3456:789a::1]:8080/", true)
                .await
                .is_ok()
        );

        // Trailing dots, case-insensitive hostnames, @ userinfo, .local, *.localhost, metadata.goog, instance-data
        let g = GuardrailConfig::default();
        for bad in [
            "http://metadata.goog/computeMetadata/v1/",
            "http://METADATA.GOOG./computeMetadata/v1/",
            "http://Metadata.Google.Internal./computeMetadata/v1/",
            "http://INSTANCE-DATA./latest/meta-data/",
            "http://localhost./admin",
            "http://API.LOCALHOST./v1",
            "http://printer.local/ipp",
            "http://NAS.LOCAL./api",
            "https://trusted.example.com@127.0.0.1/",
        ] {
            assert!(g.check_url(bad).is_err(), "check_url must block: {bad}");
            let parsed = reqwest::Url::parse(bad).unwrap();
            assert!(
                GuardrailConfig::check_redirect_url(&parsed).is_err(),
                "check_redirect_url must block: {bad}"
            );
        }

        // Metadata hostnames remain blocked even when allow_private=true
        assert!(
            GuardrailConfig::validate_outbound_url_dns("http://metadata.goog./v1", true)
                .await
                .is_err()
        );
        assert!(
            GuardrailConfig::validate_outbound_url_dns("http://instance-data/latest", true)
                .await
                .is_err()
        );

        // Unresolvable hostname fails closed in check_url_with_dns
        assert!(
            g.check_url_with_dns("https://definitely-unresolvable-host-9f8e7d6c.invalid/img.png")
                .await
                .is_err()
        );
    }

    #[test]
    fn relative_paths_resolve_against_project_dir_in_sandbox_containment() {
        let base = std::env::temp_dir().join(format!("hermes-rel-sbx-{}", uuid::Uuid::new_v4()));
        let proj = base.join("proj");
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::write(proj.join("sub").join("ok.txt"), "ok").unwrap();

        let mut cfg_map = HashMap::new();
        cfg_map.insert("permissions.sandbox_mode".into(), "project".into());
        cfg_map.insert("terminal.cwd".into(), proj.to_string_lossy().into_owned());
        let g = GuardrailConfig::from_configs(&cfg_map);

        assert!(g.read_allowed("sub/ok.txt").is_ok());
        assert!(g.read_allowed(".").is_ok());
        assert!(g.write_allowed("new_file.txt").is_err());
        let g_rw = g.clone().with_workspace_writable(true);
        assert!(g_rw.write_allowed("new_file.txt").is_ok());
        assert!(g.read_allowed("../../../../../../../../etc/passwd").is_err());
        assert!(g_rw.write_allowed("C:escape.txt").is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_live_recomputes_blocked_paths_on_disable_default_toggle() {
        let base = GuardrailConfig {
            blocked_paths: vec!["custom-secret.txt".to_string()],
            ..GuardrailConfig::default()
        };

        let mut live = HashMap::new();
        live.insert(
            "permissions.disable_default_blocked_paths".to_string(),
            "false".to_string(),
        );
        let merged = base.merge_live(&live);
        assert!(
            merged.blocked_paths.iter().any(|p| p == ".ssh"),
            "merge_live must recompute DEFAULT_BLOCKED_PATHS when permissions.disable_default_blocked_paths is set"
        );
        assert!(
            merged
                .blocked_paths
                .iter()
                .any(|p| p == "custom-secret.txt"),
            "merge_live must preserve existing custom blocked_paths when permissions.blocked_paths is not overwritten"
        );
    }

    #[test]
    fn f02_unknown_sandbox_mode_fails_closed_validation_and_containment() {
        let cwd = std::env::current_dir().unwrap();
        let in_project = cwd.join("README.md").to_string_lossy().into_owned();
        let in_tmp = std::env::temp_dir()
            .join("hermes_f02_probe.txt")
            .to_string_lossy()
            .into_owned();

        for valid in ["project", "home", "unrestricted"] {
            let mut c = HashMap::new();
            c.insert("permissions.sandbox_mode".into(), valid.into());
            let g = GuardrailConfig::from_configs(&c);
            assert!(
                g.validate_sandbox_mode().is_ok(),
                "valid mode '{valid}' must pass validate_sandbox_mode()"
            );
        }

        for bad in ["projct", "strict_typo", "none", "admin"] {
            let mut c = HashMap::new();
            c.insert("permissions.sandbox_mode".into(), bad.into());
            c.insert("terminal.cwd".into(), cwd.to_string_lossy().into_owned());
            let g = GuardrailConfig::from_configs(&c);

            assert_ne!(
                g.sandbox_mode, "unrestricted",
                "unknown sandbox_mode '{bad}' must NEVER fall back to unrestricted"
            );
            let Err(val_err) = g.validate_sandbox_mode() else {
                panic!("validate_sandbox_mode must fail for '{bad}'");
            };
            assert!(val_err.contains(bad), "unexpected error: {val_err}");

            let Err(w_proj) = g.write_allowed(&in_project) else {
                panic!("write_allowed must fail closed for unknown mode '{bad}'");
            };
            assert!(w_proj.contains("Fail-Closed") && w_proj.contains(bad), "{w_proj}");

            let Err(r_proj) = g.read_allowed(&in_project) else {
                panic!("read_allowed must fail closed for unknown mode '{bad}'");
            };
            assert!(r_proj.contains("Fail-Closed") && r_proj.contains(bad), "{r_proj}");

            assert!(
                g.write_allowed(&in_tmp).is_err(),
                "even temp dir writes must fail closed for unknown mode '{bad}'"
            );
            assert!(
                g.read_allowed(&in_tmp).is_err(),
                "even temp dir reads must fail closed for unknown mode '{bad}'"
            );
        }

        // Direct struct construction with an unprefixed unknown mode also fails closed.
        let manual_bad = cfg_f02("bogus_mode", Some(&cwd.to_string_lossy()), &[]);
        assert!(manual_bad.validate_sandbox_mode().is_err());
        assert!(manual_bad.read_allowed(&in_project).is_err());
        assert!(manual_bad.write_allowed(&in_project).is_err());
    }

    #[test]
    fn rh004_redact_output_covers_extended_tokens_and_pem_private_keys() {
        let g = GuardrailConfig::default();
        let sample = concat!(
            "openai=sk-", "proj-", "1234567890abcdef12345678\n",
            "stripe=sk_", "live_", "1234567890abcdef12345678\n",
            "gh=github_", "pat_", "11AAAAAA0123456789abcdef\n",
            "gl=gl", "pat-", "AbCdEf0123456789_-XyZ\n",
            "gcp=AI", "zaSyA", "1234567890abcdef1234567890abcdef1\n",
            "-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeymaterial\n-----END ", "RSA PRIVATE KEY-----\n",
            "safe_line=keep_me_intact\n"
        );
        let redacted = g.redact_output(sample);
        assert!(!redacted.contains("1234567890abcdef"), "{redacted}");
        assert!(!redacted.contains("AbCdEf0123456789"), "{redacted}");
        assert!(!redacted.contains("MIIEowIBAAKCAQEAsecretkeymaterial"), "{redacted}");
        assert!(redacted.contains("safe_line=keep_me_intact"), "{redacted}");
        assert!(redacted.contains("****REDACTED****"), "{redacted}");
    }

    #[test]
    fn phase1b_workspace_build_and_script_presets_enforce_scope_and_reject_chaining() {
        let base_tmp = std::env::temp_dir().join(format!(
            "hermes-phase1b-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let proj = base_tmp.join("repo");
        let scripts = proj.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        let ok_script = scripts.join("verify.ps1");
        std::fs::write(&ok_script, "Write-Host ok\n").unwrap();
        let outside_script = base_tmp.join("evil.ps1");
        std::fs::write(&outside_script, "Write-Host evil\n").unwrap();

        let proj_str = proj.to_string_lossy().to_string();
        let mut cfgs = HashMap::new();
        cfgs.insert("terminal.cwd".to_string(), proj_str.clone());

        // Disabled by default (fail-closed)
        let g_off = GuardrailConfig::from_configs(&cfgs);
        assert!(g_off.is_scoped_build_or_script_allowed("cargo test -p hermes-state", Some(&proj_str)).is_none());
        assert!(g_off.is_scoped_build_or_script_allowed(r".\scripts\verify.ps1", Some(&proj_str)).is_none());

        // Opt-in enabled
        cfgs.insert("permissions.allow_workspace_builds".to_string(), "true".to_string());
        cfgs.insert("permissions.allow_workspace_scripts".to_string(), "true".to_string());
        let g = GuardrailConfig::from_configs(&cfgs);

        assert_eq!(
            g.is_scoped_build_or_script_allowed("cargo test -p hermes-agent --lib", Some(&proj_str)),
            Some("workspace_build")
        );
        assert_eq!(
            g.is_scoped_build_or_script_allowed("npm run build", Some(&proj_str)),
            Some("workspace_build")
        );
        assert_eq!(
            g.is_scoped_build_or_script_allowed(r"powershell -NoProfile -File .\scripts\verify.ps1", Some(&proj_str)),
            Some("workspace_script")
        );
        assert_eq!(
            g.is_scoped_build_or_script_allowed(r".\build.ps1 -Release", Some(&proj_str)),
            Some("workspace_script")
        );

        // Chaining, command injection, inline -Command, config injection & outside-project MUST fail closed
        for evil in [
            "cargo test && rm -rf /",
            "cargo build; whoami",
            "cargo test | cat",
            "cargo test $(id)",
            "cargo test --config target.x86_64.runner=sh",
            "cargo run --bin evil",
            r"powershell -Command .\scripts\verify.ps1",
            r"powershell -File ..\evil.ps1",
            r#"node -e 'require("child_process").execSync("calc")'"#,
        ] {
            assert!(
                g.is_scoped_build_or_script_allowed(evil, Some(&proj_str)).is_none(),
                "evil command must NEVER pass workspace preset: {evil}"
            );
        }
        assert!(
            g.is_scoped_build_or_script_allowed("cargo test", Some(&base_tmp.to_string_lossy())).is_none(),
            "build outside project_dir must be rejected"
        );
        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn audit03_workspace_presets_and_allowlist_block_flag_rce_and_unset_project_dir() {
        let base_tmp = std::env::temp_dir().join(format!(
            "hermes-audit03-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let proj = base_tmp.join("repo");
        let scripts = proj.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        let ok_ps1 = scripts.join("verify.ps1");
        let ok_js = scripts.join("verify.mjs");
        std::fs::write(&ok_ps1, "Write-Host ok\n").unwrap();
        std::fs::write(&ok_js, "console.log('ok');\n").unwrap();
        let proj_str = proj.to_string_lossy().to_string();

        // Fail-closed when project_dir is unset
        let mut cfgs_no_proj = HashMap::new();
        cfgs_no_proj.insert("permissions.allow_workspace_builds".into(), "true".into());
        cfgs_no_proj.insert("permissions.allow_workspace_scripts".into(), "true".into());
        let g_no_proj = GuardrailConfig::from_configs(&cfgs_no_proj);
        assert!(!g_no_proj.is_workspace_build_command("cargo test", Some(&proj_str)));

        let mut cfgs = cfgs_no_proj;
        cfgs.insert("terminal.cwd".into(), proj_str.clone());
        cfgs.insert(
            "permissions.command_allowlist".into(),
            "cargo test, go test, dotnet build, find, node".into(),
        );
        let g = GuardrailConfig::from_configs(&cfgs);

        // Legitimate invocations still succeed
        assert_eq!(
            g.is_scoped_build_or_script_allowed(
                r"powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify.ps1",
                Some(&proj_str)
            ),
            Some("workspace_script")
        );
        assert_eq!(
            g.is_scoped_build_or_script_allowed(r"node .\scripts\verify.mjs", Some(&proj_str)),
            Some("workspace_script")
        );

        // Audit-03: MSBuild property RCE, Go -exec RCE, external manifests/prefixes/init-scripts,
        // PowerShell abbreviated flags, and Node preload flags MUST fail closed
        for evil in [
            "dotnet build /p:PreBuildEvent=calc.exe",
            "dotnet build -p:PreBuildEvent=calc.exe",
            "dotnet build --property:PreBuildEvent=calc.exe",
            "go test -exec /bin/sh ./...",
            "cargo test --manifest-path /tmp/evil/Cargo.toml",
            "gradle build --init-script /tmp/evil.gradle",
            "gradle build -I /tmp/evil.gradle",
            "mvn -f /tmp/evil/pom.xml test",
            "npm run build --prefix /tmp/evil",
            "pytest /tmp/evil_test.py",
            r"powershell -co .\scripts\verify.ps1",
            r"powershell -enco SQBFAFgA",
            r"node -r /tmp/evil.js .\scripts\verify.mjs",
            r"node --import /tmp/evil.mjs .\scripts\verify.mjs",
            r"python3 -m http.server",
        ] {
            assert!(
                g.is_scoped_build_or_script_allowed(evil, Some(&proj_str)).is_none(),
                "Audit-03: evil command must fail closed in workspace preset: {evil}"
            );
        }

        for evil_allow in [
            "dotnet build /p:PreBuildEvent=calc.exe",
            "go test -exec /bin/sh",
            "find . -exec id {}",
            "cargo test --manifest-path /tmp/Cargo.toml",
            "node --require /tmp/evil.js app.js",
        ] {
            assert!(
                !g.is_allowlisted(evil_allow),
                "Audit-03: flag-RCE command must NEVER match allowlist: {evil_allow}"
            );
        }

        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn v055_scratch_dir_allowed_in_project_sandbox_and_blocked_paths_stay_blocked() {
        let _env_guard = crate::tts::VOICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut cfg = HashMap::new();
        cfg.insert("permissions.sandbox_mode".into(), "project".into());
        cfg.insert("terminal.cwd".into(), r"D:\mycode".into());
        let g = GuardrailConfig::from_configs(&cfg);

        // Hermes-Scratch muss im project-Modus erlaubt sein (passend zum System-Prompt)
        let scratch_dirs = GuardrailConfig::hermes_scratch_dirs();
        assert!(!scratch_dirs.is_empty());
        let scratch_script = scratch_dirs[0].join("fix_repdialog.py");
        let scratch_str = scratch_script.to_string_lossy().to_string();
        assert!(
            g.write_allowed(&scratch_str).is_ok(),
            "Hermes-Scratch '{scratch_str}' muss im sandbox_mode=project schreibbar sein"
        );
        assert!(
            g.read_allowed(&scratch_str).is_ok(),
            "Hermes-Scratch '{scratch_str}' muss im sandbox_mode=project lesbar sein"
        );

        // Sensible Nachbarpfade neben scratch (hermes.db, vault, auth.json) & andere Pfade bleiben blockiert!
        if let Some(parent) = scratch_dirs[0].parent() {
            let db_path = parent.join("hermes.db").to_string_lossy().to_string();
            assert!(
                g.read_allowed(&db_path).is_err(),
                "hermes.db neben scratch muss weiter gesperrt bleiben: {db_path}"
            );
            let vault_path = parent.join("vault").join("secret.bin").to_string_lossy().to_string();
            assert!(
                g.read_allowed(&vault_path).is_err(),
                "vault neben scratch muss weiter gesperrt bleiben: {vault_path}"
            );
            let sibling_file = parent.join("random_outside.txt").to_string_lossy().to_string();
            assert!(
                g.write_allowed(&sibling_file).is_err(),
                "Dateien direkt im rusty-hermes-Elternordner außerhalb von scratch müssen im project-Modus blockiert bleiben"
            );
        }

        // Auch im unrestricted-/Live-Lease-Modus bleiben blocked_paths (.ssh, .env, hermes.db) blockiert!
        let mut live_g = g.clone();
        live_g.sandbox_mode = "unrestricted".to_string();
        assert!(live_g.read_allowed(r"C:\Users\alice\.ssh\id_rsa").is_err());
        assert!(live_g.write_allowed(r"D:\other\.env").is_err());
        assert!(live_g.read_allowed(r"C:\data\hermes.db").is_err());
        assert!(live_g.write_allowed(r"D:\other\notes.txt").is_ok());
    }

    #[test]
    fn v057_multi_workspace_and_option_a_session_workspace_isolation() {
        let mut cfg = HashMap::new();
        cfg.insert("permissions.sandbox_mode".into(), "project".into());
        cfg.insert("terminal.cwd".into(), r"D:\ProjectA".into());
        cfg.insert(
            "terminal.workspace_dirs".into(),
            r#"["D:\\SharedDocs", "E:\\CommonLibs"]"#.into(),
        );
        assert_eq!(
            parse_workspace_dirs(r"D:\SharedDocs;E:\CommonLibs;D:\SharedDocs"),
            vec![r"D:\SharedDocs".to_string(), r"E:\CommonLibs".to_string()]
        );
        let global_g = GuardrailConfig::from_configs(&cfg);
        assert_eq!(global_g.extra_workspace_dirs.len(), 2);
        assert!(global_g.read_allowed(r"D:\ProjectA\src\lib.rs").is_ok());
        assert!(
            global_g.write_allowed(r"D:\SharedDocs\spec.md").is_err(),
            "v0.5.13: ohne Per-Ordner-RW oder Lease bleibt SharedDocs standardmäßig RO"
        );
        assert!(global_g.read_allowed(r"D:\SharedDocs\spec.md").is_ok());
        assert!(global_g.read_allowed(r"E:\CommonLibs\util.cs").is_ok());
        assert!(global_g.read_allowed(r"D:\ProjectC\secret.txt").is_err());

        // Option A + Per-Ordner-RW / Stage-1 Lease:
        let mut cfg_rw = cfg.clone();
        cfg_rw.insert(
            "terminal.sandbox_writable_dirs".into(),
            r#"["D:\\SharedDocs", "D:\\ProjectB"]"#.into(),
        );
        let chat_g = GuardrailConfig::from_configs(&cfg_rw).with_session_workspace(Some(r"D:\ProjectB"));
        assert!(chat_g.write_allowed(r"D:\ProjectB\app.rs").is_ok());
        assert!(chat_g.write_allowed(r"D:\ProjectB\sub1\sub2\deep\new_file.rs").is_ok());
        assert!(chat_g.write_allowed(r"D:\SharedDocs\spec.md").is_ok());
        assert!(chat_g.read_allowed(r"D:\SharedDocs\nested\a\b\spec.md").is_ok());
        assert!(chat_g.read_allowed(r"E:\CommonLibs\v2\core\util.cs").is_ok());
        assert!(
            chat_g.write_allowed(r"E:\CommonLibs\v2\core\util.cs").is_err(),
            "nicht explizit auf RW gesetzter Ordner E:\\CommonLibs bleibt RO"
        );
        assert!(
            chat_g.read_allowed(r"D:\ProjectA\src\lib.rs").is_err(),
            "Option A: Chat with own workspace must not implicitly inherit foreign global terminal.cwd"
        );

        // Blocked paths (.env, .ssh) stay strictly blocked even inside an allowed extra workspace dir!
        assert!(chat_g.read_allowed(r"D:\SharedDocs\.env").is_err());
        assert!(chat_g.write_allowed(r"D:\ProjectB\.ssh\id_rsa").is_err());
    }

    #[test]
    fn v058_f3_blocks_backslash_quote_and_glob_evasions_without_false_positives() {
        let g = GuardrailConfig::default();
        // Audit 1 F3: POSIX-Backslash-Escapes, Quote-Splitting und Glob-Wildcards gegen blocked_paths
        assert!(
            g.command_blocked_path_reason(r"cat ~/.s\sh/id_rsa").is_some(),
            "POSIX backslash escape in ~/.s\\sh/id_rsa must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r#"cat ~/.s""sh/id_rsa"#).is_some(),
            "adjacent empty-quote split in ~/.s\"\"sh/id_rsa must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r#"cat "/etc/"shadow"#).is_some(),
            "leading-quote word split in \"/etc/\"shadow must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"cat ~/.ss?/id_rsa").is_some(),
            "glob ~/.ss?/id_rsa must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"cat ~/.s[s]h/id_rsa").is_some(),
            "char-class glob ~/.s[s]h/id_rsa must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"cat /etc/shad*").is_some(),
            "glob /etc/shad* must be blocked"
        );
        assert!(
            g.command_blocked_path_reason("type ~\\.s`sh\\id_rsa").is_some(),
            "PowerShell backtick escape in .ssh must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"cat ~/.ss?/config").is_some(),
            "glob ~/.ss?/config (without id_rsa filename) must be blocked"
        );
        assert!(
            g.command_blocked_path_reason(r"cat ~/.s[s]h/known_hosts").is_some(),
            "char-class glob ~/.s[s]h/known_hosts must be blocked"
        );
        assert!(
            g.command_blocked_path_reason("cat auth.js?n").is_some(),
            "targeted glob auth.js?n must be blocked"
        );
        assert!(
            g.command_blocked_path_reason("cat /etc/sha[d]ow").is_some(),
            "char-class /etc/sha[d]ow must be blocked"
        );
        // Keine False Positives auf normalen Projekt-Globs!
        assert!(
            g.command_blocked_path_reason("ls src/*.rs").is_none(),
            "normal Rust glob must not be falsely blocked"
        );
        assert!(
            g.command_blocked_path_reason("dir *.json").is_none(),
            "normal *.json glob must not be falsely blocked"
        );
        assert!(
            g.command_blocked_path_reason("ls src/*.json").is_none(),
            "normal src/*.json glob must not be falsely blocked"
        );
        assert!(
            g.command_blocked_path_reason("ls *").is_none(),
            "generic wildcard ls * must not be falsely blocked"
        );
        assert!(
            g.command_blocked_path_reason("cargo test --workspace").is_none(),
            "normal cargo test must not be falsely blocked"
        );
    }

    #[tokio::test]
    async fn v059_resolve_and_validate_outbound_url_and_shorthand_ipv4_hardening() {
        // Non-standard / shorthand IPv4 forms
        assert_eq!(
            GuardrailConfig::parse_nonstandard_ipv4("2130706433"),
            Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            GuardrailConfig::parse_nonstandard_ipv4("127.1"),
            Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            GuardrailConfig::parse_nonstandard_ipv4("0177.0.0.1"),
            Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            GuardrailConfig::parse_nonstandard_ipv4("0x7f000001"),
            Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            GuardrailConfig::parse_nonstandard_ipv4("169.254.43518"),
            Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(GuardrailConfig::parse_nonstandard_ipv4("example.com"), None);

        // Redirect hardening covers decimal/short/octal IPv4 and IPv4-mapped IPv6
        for bad in [
            "http://2130706433/",
            "http://127.1/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fd00:ec2::254]/",
            "http://user:pass@example.com/",
        ] {
            let u = reqwest::Url::parse(bad).unwrap();
            assert!(
                GuardrailConfig::check_redirect_url(&u).is_err(),
                "check_redirect_url must block {bad}"
            );
        }

        // Strict default guard blocks loopback & metadata
        let strict = GuardrailConfig::default();
        assert!(
            strict
                .resolve_and_validate_outbound_url("http://127.0.0.1:8080/health")
                .await
                .is_err()
        );
        assert!(
            strict
                .resolve_and_validate_outbound_url("http://169.254.169.254/latest/meta-data/")
                .await
                .is_err()
        );

        // Private/localhost opt-in returns pinned SocketAddr for loopback, STILL blocks metadata!
        let local_ok = GuardrailConfig {
            allow_private_urls: true,
            allow_localhost: true,
            ..GuardrailConfig::default()
        };
        let (parsed, addrs) = local_ok
            .resolve_and_validate_outbound_url("http://127.0.0.1:8080/ok")
            .await
            .unwrap();
        assert_eq!(parsed.host_str(), Some("127.0.0.1"));
        assert_eq!(
            addrs,
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 8080))]
        );
        for meta in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
        ] {
            assert!(
                local_ok.resolve_and_validate_outbound_url(meta).await.is_err(),
                "metadata must ALWAYS be blocked even with allow_private_urls=true: {meta}"
            );
        }
    }

    #[test]
    fn v0511_sanitize_attachment_segment_blocks_traversal_and_reserved_names() {
        assert_eq!(
            sanitize_attachment_segment("tllicense.lic", "attachment.bin"),
            "tllicense.lic"
        );
        assert_eq!(
            sanitize_attachment_segment("../../etc/passwd", "attachment.bin"),
            "etc_passwd"
        );
        assert_eq!(
            sanitize_attachment_segment("..\\\\..\\\\secret.txt", "attachment.bin"),
            "secret.txt"
        );
        assert_eq!(
            sanitize_attachment_segment("CON.txt", "attachment.bin"),
            "att_CON.txt"
        );
        assert_eq!(
            sanitize_attachment_segment("nul", "attachment.bin"),
            "att_nul"
        );
        assert_eq!(
            sanitize_attachment_segment("...", "fallback.bin"),
            "fallback.bin"
        );
        let long_name = format!("{}.py", "a".repeat(120));
        let clean_long = sanitize_attachment_segment(&long_name, "fallback.bin");
        assert!(clean_long.len() <= 80);
        assert!(clean_long.ends_with(".py"), "extension preserved: {clean_long}");
    }

    #[test]
    fn v0511_attachments_guardrail_enforces_readonly_and_session_profile_isolation() {
        let _env_guard = crate::tts::VOICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let uniq = format!(
            "v0511_guard_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let proj_path = std::env::temp_dir().join(format!("hermes_{uniq}_proj"));
        std::fs::create_dir_all(&proj_path).unwrap();
        let dir_a = GuardrailConfig::session_attachment_dir("default", &format!("{uniq}_sess_a"));
        let dir_b = GuardrailConfig::session_attachment_dir("default", &format!("{uniq}_sess_b"));
        let dir_other_prof =
            GuardrailConfig::session_attachment_dir("work_prof", &format!("{uniq}_sess_a"));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_other_prof).unwrap();

        let file_a = dir_a.join("tllicense.lic");
        let file_b = dir_b.join("other_secret.txt");
        let file_p = dir_other_prof.join("work_secret.txt");
        std::fs::write(&file_a, "LIC-OK").unwrap();
        std::fs::write(&file_b, "OTHER-SESS").unwrap();
        std::fs::write(&file_p, "OTHER-PROF").unwrap();

        let g = GuardrailConfig {
            sandbox_mode: "project".to_string(),
            project_dir: Some(proj_path.to_string_lossy().into_owned()),
            ..GuardrailConfig::default()
        }
        .with_session_attachments_dir(Some(&dir_a.to_string_lossy()));

        // Own session read via real path AND via virtual /attachments path succeeds
        assert!(g.read_allowed(&file_a.to_string_lossy()).is_ok());
        assert!(g.read_allowed("/attachments").is_ok());
        assert!(g.read_allowed("/attachments/tllicense.lic").is_ok());
        assert_eq!(
            g.resolve_virtual_attachment_path("/attachments/tllicense.lic")
                .unwrap()
                .unwrap(),
            file_a
        );

        // Writes into own attachments (both real & virtual) are ALWAYS blocked
        assert!(g.write_allowed(&file_a.to_string_lossy()).is_err());
        assert!(g.write_allowed("/attachments/tllicense.lic").is_err());
        assert!(g.write_allowed("/attachments/new.txt").is_err());

        // Cross-session, cross-profile & attachments-root reads are ALWAYS blocked (even unrestricted!)
        assert!(g.read_allowed(&file_b.to_string_lossy()).is_err());
        assert!(g.read_allowed(&file_p.to_string_lossy()).is_err());
        assert!(
            g.read_allowed(&GuardrailConfig::hermes_attachments_root_dir().to_string_lossy())
                .is_err()
        );
        let mut g_unrestricted = g.clone();
        g_unrestricted.sandbox_mode = "unrestricted".to_string();
        assert!(g_unrestricted.read_allowed(&file_b.to_string_lossy()).is_err());
        assert!(g_unrestricted.read_allowed(&file_p.to_string_lossy()).is_err());
        assert!(g_unrestricted.write_allowed(&file_a.to_string_lossy()).is_err());

        // Virtual path traversal & drive/ADS injection blocked
        assert!(g.resolve_virtual_attachment_path("/attachments/../other").is_err());
        assert!(g.resolve_virtual_attachment_path("/attachments/C:/Windows").is_err());
        assert!(g.resolve_virtual_attachment_path("/attachments/foo:bar").is_err());

        // Subagent with parent_attachments_dir can read parent's attachments, still read-only
        let g_sub = GuardrailConfig {
            sandbox_mode: "project".to_string(),
            project_dir: Some(proj_path.to_string_lossy().into_owned()),
            ..GuardrailConfig::default()
        }
        .with_parent_attachments_dir(Some(&dir_a.to_string_lossy()));
        assert!(g_sub.read_allowed("/attachments/tllicense.lic").is_ok());
        assert!(g_sub.write_allowed("/attachments/tllicense.lic").is_err());
        assert!(g_sub.read_allowed(&file_b.to_string_lossy()).is_err());

        // Cleanup helper removes only the target session directory
        assert!(GuardrailConfig::remove_session_attachment_dir(
            "default",
            &format!("{uniq}_sess_a")
        ));
        assert!(!dir_a.exists());
        assert!(dir_b.exists());
        let _ = GuardrailConfig::remove_session_attachment_dir("default", &format!("{uniq}_sess_b"));
        let _ = GuardrailConfig::remove_session_attachment_dir(
            "work_prof",
            &format!("{uniq}_sess_a"),
        );
        let _ = std::fs::remove_dir_all(&proj_path);
    }

    #[test]
    fn v0511_audit_fixes_non_ascii_utf8_no_panic_and_collision_free_scopes_and_readonly_stage() {
        let _env_guard = crate::tts::VOICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // M2: Non-ASCII UTF-8 paths spanning byte 12 MUST NEVER panic
        for path in [
            "/äöüäöü",
            "/home/büro/ä",
            "/🚀/test/datei.txt",
            "\\äöüäöü\\foo",
            "/attachments",
            "/attachments/äöü.txt",
        ] {
            let expected = path.starts_with("/attachments");
            assert_eq!(
                GuardrailConfig::is_virtual_attachment_path(path),
                expected,
                "path={path}"
            );
        }

        // M4: Raw profile/session IDs that sanitize identically MUST NOT collide
        assert_ne!(
            GuardrailConfig::session_attachment_dir("default", "telegram:12345"),
            GuardrailConfig::session_attachment_dir("default", "telegram_12345")
        );
        assert_ne!(
            GuardrailConfig::session_attachment_dir("default", "default"),
            GuardrailConfig::session_attachment_dir("default", "___")
        );
        assert_ne!(
            GuardrailConfig::session_attachment_dir("default", "SessA"),
            GuardrailConfig::session_attachment_dir("default", "sessa")
        );
        assert_ne!(
            GuardrailConfig::session_attachment_dir("prof:a", "s1"),
            GuardrailConfig::session_attachment_dir("prof_a", "s1")
        );

        // M5/M6 + Minor #3: Staged files are read-only, depth-checked, and cleanly removable
        let prof = format!("v0511_stage_prof_{}", uuid::Uuid::new_v4().simple());
        let sid = format!("v0511_stage_sid_{}", uuid::Uuid::new_v4().simple());
        let staged = GuardrailConfig::stage_session_attachment_bytes(
            &prof,
            &sid,
            Some("check.py"),
            b"print('ok')\n",
        )
        .expect("stage file");
        assert!(staged.is_file());
        assert_eq!(
            GuardrailConfig::virtual_sandbox_path_for_staged_file(&staged.to_string_lossy())
                .as_deref(),
            Some("/attachments/check.py")
        );
        // Parent profile/session dirs must NOT produce /attachments/<dir>
        assert_eq!(
            GuardrailConfig::virtual_sandbox_path_for_staged_file(
                &staged.parent().unwrap().to_string_lossy()
            ),
            None
        );
        // File must be read-only on disk
        let perms = std::fs::metadata(&staged).unwrap().permissions();
        assert!(perms.readonly(), "staged attachment must be marked read-only");
        // remove_profile_attachment_dir removes even read-only files cleanly
        assert!(GuardrailConfig::remove_profile_attachment_dir(&prof));
        assert!(!staged.exists());

        // Round-2 Audit #1: attachments root lives OUTSIDE scratch/, and ancestor dirs overlap
        let att_root = GuardrailConfig::hermes_attachments_root_dir();
        if let Some(primary_scratch) = GuardrailConfig::hermes_scratch_dirs().into_iter().next() {
            assert!(
                !att_root.starts_with(&primary_scratch),
                "attachments root must be sibling of scratch, not inside scratch: att={att_root:?}, scratch={primary_scratch:?}"
            );
        }
        if let Some(att_parent) = att_root.parent() {
            assert!(
                GuardrailConfig::path_overlaps_any_attachments_root(&att_parent.to_string_lossy()),
                "ancestor of attachments root must be rejected by overlap guard"
            );
        }

        // Round-2 Audit #2: strict code sandbox dir is profile+session isolated
        let sd1 = GuardrailConfig::prepare_strict_code_sandbox_dir("prof_a", "default").unwrap();
        let sd2 = GuardrailConfig::prepare_strict_code_sandbox_dir("prof_b", "default").unwrap();
        assert_ne!(sd1, sd2, "strict code dirs must isolate profiles");
        let _ = std::fs::remove_dir_all(&sd1);
        let _ = std::fs::remove_dir_all(&sd2);

        // Round-2 Audit #3: Unicode case-folding length shrinkage ('ſ' -> 's', 'K' -> 'k') MUST NOT panic
        let unicode_probe = att_root
            .to_string_lossy()
            .replace('s', "ſ")
            .replace('k', "K");
        let _ = GuardrailConfig::virtual_sandbox_path_for_staged_file(&format!(
            "{unicode_probe}/p/s/f.txt"
        ));
    }

    #[test]
    fn v0513_sandbox_dir_per_folder_ro_rw_and_always_mount_isolation() {
        let _env_guard = crate::tts::VOICE_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!(
            "hermes-v0513-gr-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        let extra_ro = base.join("extra_ro");
        let extra_rw = base.join("extra_rw");
        let shared = base.join("shared");
        for d in [&proj, &extra_ro, &extra_rw, &shared] {
            std::fs::create_dir_all(d).unwrap();
        }
        let sid_a = format!("v0513-a-{}", uuid::Uuid::new_v4().simple());
        let sid_b = format!("v0513-b-{}", uuid::Uuid::new_v4().simple());
        let sb_a = GuardrailConfig::ensure_session_sandbox_dir("default", &sid_a).unwrap();
        let sb_b = GuardrailConfig::ensure_session_sandbox_dir("default", &sid_b).unwrap();

        let mut cfg = HashMap::new();
        cfg.insert("permissions.sandbox_mode".into(), "project".into());
        cfg.insert("terminal.cwd".into(), proj.to_string_lossy().into_owned());
        cfg.insert(
            "terminal.workspace_dirs".into(),
            serde_json::to_string(&[
                extra_ro.to_string_lossy().to_string(),
                extra_rw.to_string_lossy().to_string(),
            ])
            .unwrap(),
        );
        cfg.insert(
            "terminal.sandbox_writable_dirs".into(),
            serde_json::to_string(&[extra_rw.to_string_lossy().to_string()]).unwrap(),
        );
        cfg.insert(
            "terminal.sandbox_always_mount_dir".into(),
            shared.to_string_lossy().into_owned(),
        );
        cfg.insert("terminal.sandbox_always_mount_mode".into(), "ro".into());

        let g = GuardrailConfig::from_configs(&cfg)
            .with_session_sandbox_dir(sb_a.to_str())
            .with_parent_sandbox_dir(sb_b.to_str());

        // 1. /sandbox is RW for own session; cross-session sandbox is blocked; parent sandbox is RO only
        assert!(g.write_allowed("/sandbox/demo.html").is_ok());
        assert!(g.read_allowed("/sandbox/demo.html").is_ok());
        assert!(g.write_allowed("/sandbox/../escape.txt").is_err());
        assert!(g.read_allowed(&sb_b.join("from_parent.html").to_string_lossy()).is_ok());
        assert!(g.write_allowed(&sb_b.join("mutate_parent.html").to_string_lossy()).is_err());
        let foreign_sb = GuardrailConfig::session_sandbox_dir("other_prof", "foreign_sess");
        assert!(g.read_allowed(&foreign_sb.join("secret.txt").to_string_lossy()).is_err());
        assert!(g.write_allowed(&foreign_sb.join("secret.txt").to_string_lossy()).is_err());

        // 2. /workspace & /workspaces/1 are RO by default; /workspaces/2 (extra_rw) is RW
        assert!(g.read_allowed("/workspace/Cargo.toml").is_ok());
        assert!(g.write_allowed("/workspace/Cargo.toml").is_err());
        assert!(g.read_allowed("/workspaces/1/doc.md").is_ok());
        assert!(g.write_allowed("/workspaces/1/doc.md").is_err());
        assert!(g.write_allowed("/workspaces/2/out.txt").is_ok());
        assert!(g.read_allowed("/workspace/../escape.txt").is_err());

        // 3. Always-mount /shared in `ro` mode allows read, blocks write; `rw` allows both; `off` blocks both
        assert!(g.read_allowed("/shared/note.txt").is_ok());
        assert!(g.write_allowed("/shared/note.txt").is_err());
        let mut g_rw_shared = g.clone();
        g_rw_shared.always_mount_mode = "rw".to_string();
        assert!(g_rw_shared.write_allowed("/shared/note.txt").is_ok());
        let mut g_off_shared = g.clone();
        g_off_shared.always_mount_mode = "off".to_string();
        assert!(g_off_shared.read_allowed("/shared/note.txt").is_err());

        // 4. Stage 1 Workspace-Lease (`with_workspace_writable(true)`) opens project + extra_ro to RW
        let g_stage1 = g.clone().with_workspace_writable(true);
        assert!(g_stage1.write_allowed("/workspace/Cargo.toml").is_ok());
        assert!(g_stage1.write_allowed("/workspaces/1/doc.md").is_ok());
        // Outside configured workspaces STILL blocked under Stage 1!
        assert!(g_stage1.write_allowed(r"Z:\not_configured_v0513\x.txt").is_err());

        // 5. Audit M2: /parent-sandbox is readable for subagents and strictly read-only
        std::fs::write(sb_b.join("parent_note.txt"), "hi").unwrap();
        assert!(g.read_allowed("/parent-sandbox/parent_note.txt").is_ok());
        assert!(g.write_allowed("/parent-sandbox/parent_note.txt").is_err());

        // 6. Audit H6: broad root rejected for always_mount_dir
        let mut g_broad = g.clone();
        g_broad.always_mount_dir = Some(if cfg!(windows) { r"C:\" } else { "/" }.to_string());
        g_broad.always_mount_mode = "rw".to_string();
        assert!(g_broad.resolve_virtual_shared_path("/shared/x.txt").is_err());
        assert!(g_broad.path_in_always_mount(if cfg!(windows) { r"C:\foo" } else { "/foo" }).is_none());

        // 7. Audit C2: dangling symlink inside /sandbox pointing into RO project_dir MUST be blocked
        let dangling_link = sb_a.join("dangling_escape.txt");
        let ro_target = proj.join("never_create_via_symlink.txt");
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&ro_target, &dangling_link).is_ok();
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&ro_target, &dangling_link).is_ok();
        if symlink_created {
            assert!(
                g.write_allowed("/sandbox/dangling_escape.txt").is_err(),
                "virtual /sandbox dangling symlink must be blocked"
            );
            assert!(
                g.write_allowed(&dangling_link.to_string_lossy()).is_err(),
                "raw host dangling symlink inside /sandbox must be blocked (Audit C2)"
            );
        }

        let _ = GuardrailConfig::remove_session_sandbox_dir("default", &sid_a);
        let _ = GuardrailConfig::remove_session_sandbox_dir("default", &sid_b);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v0516_virtual_skills_dir_is_readonly_and_blocks_traversal_and_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "hermes_skills_guard_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        let skills = base.join("skills");
        let wx = skills.join("weather-visualizer");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&wx).unwrap();
        std::fs::write(wx.join("template.html"), "<html>ok</html>").unwrap();

        let g = GuardrailConfig::from_configs(&HashMap::new())
            .with_session_workspace(proj.to_str())
            .with_skills_dir(skills.to_str());

        assert!(GuardrailConfig::is_virtual_skills_path("/skills"));
        assert!(GuardrailConfig::is_virtual_skills_path("/skills/weather-visualizer/template.html"));
        assert!(!GuardrailConfig::is_virtual_skills_path("/skills-extra/a"));

        // Read allowed via /skills virtual path and resolved host path
        let resolved = g
            .resolve_virtual_path("/skills/weather-visualizer/template.html", false)
            .expect("resolve /skills read")
            .expect("Some path");
        assert!(resolved.ends_with("template.html"));
        assert!(g.read_allowed("/skills/weather-visualizer/template.html").is_ok());
        assert!(g.read_allowed("/skills").is_ok());

        // Write strictly blocked via /skills (even in unrestricted mode) and on host skills path in project mode
        assert!(g.resolve_virtual_path("/skills/weather-visualizer/template.html", true).is_err());
        assert!(g.write_allowed("/skills/weather-visualizer/template.html").is_err());
        assert!(g.write_allowed(&wx.join("template.html").to_string_lossy()).is_err());

        let mut g_unrestricted = g.clone();
        g_unrestricted.sandbox_mode = "unrestricted".to_string();
        assert!(
            g_unrestricted
                .write_allowed("/skills/weather-visualizer/template.html")
                .is_err(),
            "virtual /skills path must stay strictly read-only even in unrestricted mode"
        );

        // Traversal, ADS, blocked_paths, and broad roots blocked
        assert!(g.resolve_virtual_skills_path("/skills/../proj/secret.txt").is_err());
        assert!(g.read_allowed("/skills/../proj/secret.txt").is_err());
        assert!(g.resolve_virtual_skills_path("/skills/weather:ads").is_err());
        std::fs::write(wx.join(".env"), "SECRET=1").unwrap();
        assert!(g.resolve_virtual_skills_path("/skills/weather-visualizer/.env").is_err());
        let g_broad = g.clone().with_skills_dir(Some(if cfg!(windows) { r"C:\" } else { "/" }));
        assert!(g_broad.resolve_virtual_skills_path("/skills/foo").is_err());

        // Audit C1: Directory with Hermes state markers, UNC, and sensitive system paths rejected
        let fake_state = base.join("fake_hermes_home");
        std::fs::create_dir_all(&fake_state).unwrap();
        std::fs::write(fake_state.join("hermes.db"), "sqlite").unwrap();
        assert!(GuardrailConfig::is_unsafe_skills_mount_candidate(
            &fake_state.to_string_lossy(),
            &fake_state.to_string_lossy()
        ));
        assert!(GuardrailConfig::is_unsafe_skills_mount_candidate(
            r"\\server\share\skills",
            r"\\server\share\skills"
        ));
        // Audit F2 (Round-3): mixed-slash UNC, \\?\GLOBALROOT, /??/, and .. traversal past /var/folders & /tmp
        for bad_f2 in [
            r"\\?\unc\server\share\skills",
            r"\\?\UNC/server/share/skills",
            r"\??\UNC\server\share\skills",
            r"/??/UNC/server/share/skills",
            r"\\?\GLOBALROOT\Device\Mup\server\share",
            r"\/?\C:\Windows",
            r"\\?/C:/Windows",
            r"\/server\share",
            r"/\server/share",
            "/etc/ssh",
            "/private/etc/ssh",
            "/tmp/../etc",
            "/var/folders/../../etc",
        ] {
            assert!(
                GuardrailConfig::is_unsafe_skills_mount_candidate(bad_f2, bad_f2),
                "Audit F2 must reject unsafe skills mount candidate: {bad_f2}"
            );
        }
        // Audit F1: non-skills subdirs of standard Hermes state roots (e.g. profiles, vault) rejected
        for st_root in GuardrailConfig::standard_hermes_state_roots() {
            let prof_sub = st_root.join("profiles");
            let vault_sub = st_root.join("vault");
            assert!(
                GuardrailConfig::is_unsafe_skills_mount_candidate(
                    &prof_sub.to_string_lossy(),
                    &prof_sub.to_string_lossy()
                ),
                "profiles dir inside Hermes state root must be rejected: {}",
                prof_sub.display()
            );
            assert!(
                GuardrailConfig::is_unsafe_skills_mount_candidate(
                    &vault_sub.to_string_lossy(),
                    &vault_sub.to_string_lossy()
                ),
                "vault dir inside Hermes state root must be rejected: {}",
                vault_sub.display()
            );
        }
        // Audit F6: unsafe skills_dir (C:\ or /) must NOT block legitimate projects on that drive
        assert!(
            !g_broad.is_path_in_skills_area(&proj.to_string_lossy()),
            "unsafe broad skills_dir must not falsely treat legitimate project as skills area"
        );
        // Audit F4: write_allowed_host never re-interprets host path '/shared/pwn.txt' as virtual RW /shared
        let rw_share = base.join("rw_share");
        std::fs::create_dir_all(&rw_share).unwrap();
        let mut g_f4 = GuardrailConfig::from_configs(&HashMap::new())
            .with_session_workspace(Some("/shared"));
        g_f4.sandbox_workspace_readonly = true;
        g_f4.always_mount_dir = Some(rw_share.to_string_lossy().into_owned());
        g_f4.always_mount_mode = "rw".to_string();
        assert!(
            g_f4.write_allowed_host("/shared/pwn.txt").is_err(),
            "Audit F4: write_allowed_host must not re-interpret RO host '/shared/pwn.txt' as RW virtual /shared"
        );
        let g_state = g.clone().with_skills_dir(fake_state.to_str());
        assert!(g_state.resolve_virtual_skills_path("/skills/hermes.db").is_err());

        // Audit C2: skills_dir rejected as sandbox_writable_dir or always_mount_dir
        let mut g_overlap = g.clone();
        g_overlap.sandbox_writable_dirs = vec![skills.to_string_lossy().into_owned()];
        assert!(!g_overlap.is_path_in_sandbox_writable_dir(&GuardrailConfig::canonical_or_normalized(
            &wx.join("template.html").to_string_lossy()
        )));
        g_overlap.always_mount_dir = Some(skills.to_string_lossy().into_owned());
        g_overlap.always_mount_mode = "rw".to_string();
        assert!(g_overlap.resolve_virtual_shared_path("/shared/weather-visualizer/template.html").is_err());
        assert!(g.is_path_in_skills_area(&skills.to_string_lossy()));
        assert!(g.is_path_in_skills_area(&wx.to_string_lossy()));
        assert!(g.is_path_in_skills_area(&base.to_string_lossy()));

        // Audit H1: skills_dir == "/skills" must never cause infinite recursion
        let g_self_ref = g.clone().with_skills_dir(Some("/skills"));
        let _ = g_self_ref.read_allowed("/skills/nonexistent.txt");

        // Audit L4: real symlink inside skills pointing outside MUST be blocked
        let outside_secret = proj.join("outside_secret.txt");
        std::fs::write(&outside_secret, "top-secret").unwrap();
        let sym_in_skills = wx.join("escape_link.txt");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&outside_secret, &sym_in_skills).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&outside_secret, &sym_in_skills).is_ok();
        if sym_ok {
            assert!(
                g.resolve_virtual_skills_path("/skills/weather-visualizer/escape_link.txt").is_err(),
                "symlink inside /skills must be rejected"
            );
            assert!(
                g.read_allowed("/skills/weather-visualizer/escape_link.txt").is_err(),
                "read_allowed on /skills symlink must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn v060_reparse_tags_env_code_redaction_and_host_paths() {
        // 1. OneDrive / Cloud Filter tags allowed; Symlink / Junction / AppExecLink / unknown fail-closed
        assert!(GuardrailConfig::is_benign_windows_cloud_reparse_tag(0x9000_001A));
        assert!(GuardrailConfig::is_benign_windows_cloud_reparse_tag(0x9000_301A));
        assert!(GuardrailConfig::is_benign_windows_cloud_reparse_tag(0x8000_0021));
        assert!(!GuardrailConfig::is_benign_windows_cloud_reparse_tag(0xA000_000C)); // SYMLINK
        assert!(!GuardrailConfig::is_benign_windows_cloud_reparse_tag(0xA000_0003)); // MOUNT_POINT / Junction
        assert!(!GuardrailConfig::is_benign_windows_cloud_reparse_tag(0x8000_001B)); // APPEXECLINK
        assert!(!GuardrailConfig::is_benign_windows_cloud_reparse_tag(0x0000_0000));

        // 2. Named code files with `.env.` allowed while real dotenv secrets remain blocked
        let g = GuardrailConfig::default();
        assert!(!g.path_blocked(r"C:\proj\src\app.env.ts"));
        assert!(!g.path_blocked(r"C:\proj\src\config.env.cs"));
        assert!(!g.path_blocked("/workspace/client.env.js"));
        assert!(g.path_blocked(r"C:\proj\.env"));
        assert!(g.path_blocked(r"C:\proj\.env.local"));
        assert!(g.path_blocked(r"C:\proj\.env.ts"));
        assert!(g.path_blocked(r"C:\proj\staging.env.local"));
        assert!(g.path_blocked(r"C:\proj\prod.env"));

        // 3. Redaction preserves .NET PublicKeyToken & quotes, redacts multi-word quoted passwords, no cross-newline leak
        let xml = r#"<Reference Include="FactoorSharp, PublicKeyToken=31bf3856ad364e35" />"#;
        let red_xml = g.redact_output(xml);
        assert_eq!(red_xml, xml, "PublicKeyToken must not be redacted or lose closing quote");
        let ini = "DeveloperPassword = SuperSecret99\npassword: \"my secret with spaces\"\ntoken:\nusername: alice\napi_key: \"sk_test_value123456789\"";
        let red_ini = g.redact_output(ini);
        assert!(!red_ini.contains("SuperSecret99"), "DeveloperPassword with spaces must be redacted: {red_ini}");
        assert!(!red_ini.contains("secret") && !red_ini.contains("spaces"), "quoted multi-word password must be completely redacted: {red_ini}");
        assert!(red_ini.contains("username: alice"), "token: newline must NOT redact next line: {red_ini}");
        assert!(red_ini.contains("DeveloperPassword = ****REDACTED****"), "{red_ini}");
        assert!(red_ini.ends_with('"'), "closing quote must be preserved: {red_ini}");

        // 4. WSL /mnt/<drive> normalization & Audit C-1: `~/\\attacker\share` MUST NOT drop home into UNC!
        #[cfg(windows)]
        {
            assert_eq!(
                GuardrailConfig::normalize_host_path_input("/mnt/d/KundenDaten/test.cs"),
                r"D:\KundenDaten\test.cs"
            );
            assert_eq!(GuardrailConfig::normalize_host_path_input("/mnt/c"), r"C:\");
            let unc_smuggle = r"~/\\attacker.example\share\x";
            let norm_unc = GuardrailConfig::normalize_host_path_input(unc_smuggle);
            assert!(
                !norm_unc.starts_with(r"\\"),
                "Audit C-1: ~/ + UNC must NEVER expand into raw UNC path, got: {norm_unc}"
            );
            assert!(
                GuardrailConfig::default().write_allowed(r"\\attacker.example\share\x").is_err(),
                "Audit C-1: UNC path must fail closed in write_allowed"
            );
        }

        // 5. /shared writable under Stage-2 unrestricted even when always_mount_mode='ro'
        let tmp = std::env::temp_dir().join(format!("hermes_v060_shared_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let mut g_unr = GuardrailConfig {
            always_mount_dir: Some(tmp.to_string_lossy().into_owned()),
            always_mount_mode: "ro".to_string(),
            ..Default::default()
        };
        assert!(g_unr.resolve_virtual_path("/shared/out.txt", true).is_err());
        g_unr.sandbox_mode = "unrestricted".to_string();
        assert!(g_unr.resolve_virtual_path("/shared/out.txt", true).is_ok());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn v062_prevent_destructive_hint_and_scoped_scratch_cleanup_blocks_chaining() {
        let g = GuardrailConfig::default();
        // 1. Chained Remove-Item -Recurse must remain blocked and include actionable recovery hint
        let chained = r#"Build-All.ps1; Remove-Item "$env:TEMP\demo" -Recurse -Force"#;
        let reason = g.destructive_block_reason(chained).expect("chained destructive command must be blocked");
        assert!(reason.contains("permissions.prevent_destructive"), "{reason}");
        assert!(reason.contains("separat ohne den rekursiven Löschbefehl"), "{reason}");

        // 2. Scoped scratch cleanup allows ONLY single non-chained descendant inside rusty-hermes/scratch
        let scratch_root = if cfg!(windows) {
            std::env::var("LOCALAPPDATA")
                .ok()
                .map(|la| std::path::PathBuf::from(la).join("rusty-hermes").join("scratch"))
        } else {
            std::env::var("HOME").ok().map(|h| {
                std::path::PathBuf::from(h)
                    .join(".local")
                    .join("share")
                    .join("rusty-hermes")
                    .join("scratch")
            })
        };
        if let Some(sr) = scratch_root {
            let child = sr.join(format!("v062_test_cleanup_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&child);
            let single_cmd = format!("Remove-Item -Recurse -Force \"{}\"", child.display());
            assert!(
                GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&single_cmd),
                "single descendant scratch cleanup must be allowed: {single_cmd}"
            );
            assert!(
                g.destructive_block_reason(&single_cmd).is_none(),
                "single descendant scratch cleanup must pass prevent_destructive"
            );
            // Scratch root itself MUST be rejected
            let root_cmd = format!("Remove-Item -Recurse -Force \"{}\"", sr.display());
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&root_cmd));
            // Chaining MUST be rejected
            let smuggle = format!("Remove-Item -Recurse -Force \"{}\"; Remove-Item -Recurse C:\\important", child.display());
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&smuggle));
            // Traversal MUST be rejected
            let trav = format!("Remove-Item -Recurse -Force \"{}\\..\\..\\important\"", child.display());
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&trav));
            // Audit CRITICAL-1: PowerShell expression in -ErrorAction MUST be rejected
            let ea_rce = format!(
                "Remove-Item -Recurse -Force -ErrorAction ([IO.Directory]::Delete('C:\\important',1)) \"{}\"",
                child.display()
            );
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&ea_rce));
            // Valid -ErrorAction SilentlyContinue MUST still work
            let ea_ok = format!(
                "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue \"{}\"",
                child.display()
            );
            assert!(GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&ea_ok));
            // Audit CRITICAL-2: Comma-array path smuggling & bracket wildcards MUST be rejected
            let comma_smuggle = format!("Remove-Item -Recurse -Force \"{}\",.", child.display());
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&comma_smuggle));
            let bracket_glob = format!("Remove-Item -Recurse -Force \"{}\\foo[a-z]\"", sr.display());
            assert!(!GuardrailConfig::is_safe_hermes_scratch_cleanup_only(&bracket_glob));
            let _ = std::fs::remove_dir_all(&child);
        }
    }
}