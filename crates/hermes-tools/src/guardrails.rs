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
/// zusammengeführt (abschaltbar via `permissions.disable_default_blocked_paths=true`).
pub const DEFAULT_BLOCKED_PATHS: &[&str] = &[
    r"*\.ssh",
    r"*\.ssh\*",
    r"*\.aws",
    r"*\.aws\*",
    r"*\.gnupg",
    r"*\.gnupg\*",
    ".env",
    r"*\.env",
    "*.env",
    ".env.*",
    r"*\.env.*",
    "*.env.*",
    r"*\AppData\Local\Google\Chrome\User Data*",
    r"*\AppData\Local\Microsoft\Edge\User Data*",
    r"*\AppData\Roaming\Mozilla\Firefox\Profiles*",
    r"*\AppData\Local\BraveSoftware\Brave-Browser\User Data*",
    r"*\AppData\Roaming\Microsoft\Credentials*",
    r"*\AppData\Local\Microsoft\Credentials*",
    r"*\AppData\Roaming\Microsoft\Protect*",
    r"*\AppData\Local\Microsoft\Vault*",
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
    r"*\.kube",
    r"*\.kube\*",
    r"*\.docker\config.json",
    r"*\.git-credentials",
    r"*\.netrc",
    r"*\.npmrc",
    r"*\.pypirc",
];

/// Destruktive Terminal-Patterns (case-insensitive, Defense-in-Depth / Best-Effort).
/// Die eigentliche Sicherheitsgrenze bilden `sandbox_mode`, `blocked_paths` und `manual` Approval.
fn destructive_patterns() -> &'static [regex::Regex] {
    static PATTERNS: std::sync::OnceLock<Vec<regex::Regex>> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            // Jedes rekursive `rm` (z. B. `rm -rf .`, `rm -rf *`, `rm -rf /home`, `rm -r foo`),
            // während einfaches nicht-rekursives `rm file.txt` erlaubt bleibt.
            r"(?i)\brm\s+(?:.*\s)?(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)\b",
            r"(?i)\brm\s+.*--no-preserve-root\b",
            r"(?i)\bfind\s+.*\s-delete(?:\s|$)",
            r"(?i)\bfind\s+.*-exec\s+rm\b",
            r"(?i)\bdrop\s+(table|database|schema)\b",
            r"(?i)\btruncate\s+table\b",
            r"(?i)git\s+push\s+.*(--force|-f)(\s|$)",
            r"(?i)git\s+reset\s+--hard\b",
            r"(?i)\bgit\s+clean\s+.*(?:-[a-zA-Z]*f|--force)",
            r"(?i)\bmkfs(\.[a-zA-Z0-9]+)?\b",
            r"(?i)\bdd\s+if=",
            r"(?i)\bformat\s+[a-z]:",
            r"(?i)>\s*/dev/(sd|nvme|hd)",
            r"(?i)\bdel(?:ete)?\b.*?\s/[sfq]\b",
            r"(?i)\b(?:rmdir|rd)\s+.*?/s\b",
            r"(?i)\b(?:remove-item|ri)\b.*(?:-recurse\b|\s-r\b)",
            r"(?i)\bshutil\.rmtree\s*\(",
            r"(?i)\b(?:rimraf|rmSync\s*\(.*recursive\s*:\s*true)\b",
            r":\(\)\{",
            r"(?i)\bchmod\s+(-[a-zA-Z]+\s+)*777\s+/",
            r"(?i)\bdiskpart\b",
            r"(?i)\bshutdown\b",
        ]
        .iter()
        .map(|p| regex::Regex::new(p).expect("gültiges Destructive-Pattern"))
        .collect()
    })
}

/// true, wenn der Terminal-Befehl ein destruktives Pattern enthält.
pub fn is_destructive_command(cmd: &str) -> bool {
    destructive_patterns().iter().any(|re| re.is_match(cmd))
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
    /// Basisverzeichnis für sandbox_mode="project" — `terminal.cwd`.
    pub project_dir: Option<String>,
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

        // sandbox_mode: UI-Labels (Deutsch) oder Kurzform mappen; fehlend = UI-Default ("project")
        let raw_sandbox = configs
            .get("permissions.sandbox_mode")
            .cloned()
            .unwrap_or_default();
        let trimmed_sandbox = raw_sandbox.trim();
        let sandbox_mode = if trimmed_sandbox.is_empty()
            || trimmed_sandbox.contains("Projektordner")
            || trimmed_sandbox == "project"
        {
            "project".to_string()
        } else if trimmed_sandbox.contains("Benutzerprofil") || trimmed_sandbox == "home" {
            "home".to_string()
        } else {
            "unrestricted".to_string()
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
        if !bool_cfg("permissions.disable_default_blocked_paths", false) {
            blocked_paths.extend(DEFAULT_BLOCKED_PATHS.iter().map(|s| (*s).to_string()));
        }
        for entry in list("permissions.blocked_paths") {
            if !blocked_paths.iter().any(|e| e.eq_ignore_ascii_case(&entry)) {
                blocked_paths.push(entry);
            }
        }

        GuardrailConfig {
            command_allowlist: list("permissions.command_allowlist"),
            blocked_paths,
            sandbox_mode,
            project_dir: configs.get("terminal.cwd").cloned(),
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
            allow_private_urls: bool_cfg("security.allow_private_urls", true)
                && (bool_cfg("browser.allow_private_urls", true)
                    || bool_cfg("browser.auto_local_for_private_urls", true)),
            allow_lan: bool_cfg("permissions.allow_lan", true),
            allow_localhost: bool_cfg("permissions.allow_localhost", true),
            url_domain_whitelist: list("permissions.url_domain_whitelist"),
        }
    }

    /// true, wenn der Befehl mit einem Allowlist-Eintrag beginnt (Prefix-Match, trimmt Whitespace).
    /// Zusammengesetzte Befehle / Newlines / Redirections umgehen die Allowlist niemals.
    pub fn is_allowlisted(&self, cmd: &str) -> bool {
        let cmd = cmd.trim();
        if cmd.contains(['\n', '\r', '\0', ';', '|', '&', '`', '>'])
            || cmd.contains("$(")
            || cmd.contains("${")
        {
            return false;
        }
        self.command_allowlist.iter().any(|entry| {
            let e = entry.trim();
            !e.is_empty() && (cmd == e || cmd.to_lowercase().starts_with(&e.to_lowercase()))
        })
    }

    /// Some(Grund), wenn der Befehl destruktiv ist und `prevent_destructive` aktiv ist.
    pub fn destructive_block_reason(&self, cmd: &str) -> Option<String> {
        if self.prevent_destructive && is_destructive_command(cmd) {
            Some(format!(
                "Befehl blockiert (permissions.prevent_destructive): destruktives Pattern erkannt ({})",
                cmd.chars().take(120).collect::<String>()
            ))
        } else {
            None
        }
    }

    /// Glob-Match mit `*`-Wildcard (case-insensitive) — für blocked_paths-Einträge wie `C:\Users\*\*.ssh`.
    pub fn glob_match(pattern: &str, path: &str) -> bool {
        let p = pattern.trim().to_lowercase();
        let s = path.trim().to_lowercase();
        if p == s {
            return true;
        }
        // Wildcard-Matcher: * = beliebig viele Zeichen. Terminiert garantiert — der Backtracking-
        // Zweig erhöht si immer (niemals zurück), das Konsumieren von '*' erhöht pi.
        fn match_here(p: &[u8], s: &[u8]) -> bool {
            let (mut pi, mut si) = (0usize, 0usize);
            let mut star_pi: Option<usize> = None; // letztes gesehenes '*' in p
            loop {
                // aufeinanderfolgende '*' am aktuellen Pattern-Position konsumieren
                while pi < p.len() && p[pi] == b'*' {
                    star_pi = Some(pi);
                    pi += 1;
                }
                if pi >= p.len() {
                    // Pattern verbraucht: passt nur, wenn ein '*' den Rest schlucken kann
                    return si == s.len() || star_pi.is_some();
                }
                if si >= s.len() {
                    return false;
                }
                if p[pi] == s[si] {
                    pi += 1;
                    si += 1;
                } else if let Some(sp) = star_pi {
                    // '*' konsumiert ein Zeichen mehr: Rest des Patterns ab nächster String-Position
                    pi = sp + 1;
                    si += 1;
                } else {
                    return false;
                }
            }
        }
        match_here(p.as_bytes(), s.as_bytes())
    }

    /// F-02: Lexikalische Kanonisierung eines Pfads — löst `.`/`..`-Segmente auf und normalisiert
    /// Trenner zu `\`. Rein lexikalisch (kein Dateisystem-Zugriff); relative Escapes bleiben als
    /// `..` erhalten, damit sie nie gegen eine absolute Basis matchen können (fail-closed).
    fn normalize_path(path: &str) -> String {
        let mut out: Vec<&str> = Vec::new();
        for seg in path.trim().split(['/', '\\']) {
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
        if path.trim().starts_with('/') || path.trim().starts_with('\\') {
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
        let p = std::path::Path::new(path);
        if let Ok(canon) = std::fs::canonicalize(p) {
            return Some(Self::strip_windows_verbatim(&canon));
        }
        let mut suffix_parts: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = p;
        while let Some(name) = cur.file_name() {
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
        if norm.ends_with(".env.example")
            || norm.ends_with(".env.sample")
            || norm.ends_with(".env.template")
        {
            return false;
        }
        self.blocked_paths.iter().any(|entry| {
            let e_raw = entry.trim();
            if Self::glob_match(e_raw, &Self::normalize_path(path)) {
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

        // Tokenize preserving quoted spans and tracking leading-executable position per pipeline/command.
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
            if c == '"' || c == '\'' {
                let quote = c;
                i += 1;
                let mut buf = String::new();
                while i < chars.len() && chars[i] != quote {
                    buf.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == quote {
                    i += 1;
                }
                if !buf.is_empty() {
                    tokens.push((buf, leading, true));
                }
                expect_cmd = false;
                after_redirect = false;
                continue;
            }
            let mut buf = String::new();
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(chars[i], ';' | '|' | '&' | '>' | '<')
            {
                if chars[i] == '"' || chars[i] == '\'' {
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
                tokens.push((buf, leading, false));
            }
            expect_cmd = false;
            after_redirect = false;
        }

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
            let mut candidates: Vec<&str> = vec![trimmed];
            if let Some((_, rhs)) = trimmed.split_once('=') {
                let rhs_clean = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
                if !rhs_clean.is_empty() {
                    candidates.push(rhs_clean);
                }
            }
            let mut token_is_safe_exe = false;
            for cand in candidates {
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
                    if self.path_blocked(&expanded) {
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

    /// Sandbox-Check für Schreiboperationen: "project" → unter project_dir; "home" → unter $HOME.
    pub fn write_allowed(&self, path: &str) -> Result<(), String> {
        if self.path_blocked(path) {
            return Err(format!(
                "Pfad ist gesperrt (permissions.blocked_paths): {}",
                path
            ));
        }
        match self.sandbox_mode.as_str() {
            "project" => {
                let Some(base) = &self.project_dir else {
                    return Ok(()); // kein Projektordner konfiguriert → keine Einschränkung
                };
                // F-02: Basis und Request-Pfad kanonisieren (`..` entkommt nicht mehr); die Trenner-Grenze
                // verhindert, dass Geschwisterordner (C:\projectX) als Teil von C:\proj gelten.
                let base_l = Self::normalize_path(base).to_lowercase();
                let p_l = Self::normalize_path(path).to_lowercase();
                if p_l != base_l && !p_l.starts_with(&(base_l + "\\")) {
                    return Err(format!(
                        "Schreibzugriff außerhalb des Projektordners blockiert (permissions.sandbox_mode=project, Basis: {})",
                        base
                    ));
                }
                Ok(())
            }
            "home" => {
                let home = std::env::var("USERPROFILE")
                    .or_else(|_| std::env::var("HOME"))
                    .unwrap_or_default();
                let p_l = Self::normalize_path(path).to_lowercase();
                let home_l = home.trim().trim_end_matches(['/', '\\']).to_lowercase();
                if !home.is_empty() && p_l != home_l && !p_l.starts_with(&(home_l + "\\")) {
                    return Err("Schreibzugriff außerhalb des Benutzerprofils blockiert (permissions.sandbox_mode=home)".to_string());
                }
                Ok(())
            }
            _ => Ok(()), // unrestricted (Legacy-Default)
        }
    }

    /// Maskiert Secrets in Tool-Outputs (API-Keys, Tokens, Bearer, Passwort-Parameter).
    pub fn redact_output(&self, text: &str) -> String {
        if !self.redact_secrets && !self.redact_passwords {
            return text.to_string();
        }
        let mut out = text.to_string();
        if self.redact_secrets {
            // OpenAI/Anthropic-style keys, GitHub tokens, Slack tokens, AWS access keys
            for (re, mask) in [
                (r"sk-[A-Za-z0-9_\-]{16,}", "sk-****REDACTED****"),
                (
                    r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}",
                    "$1_****REDACTED****",
                ),
                (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "xox?-****REDACTED****"),
                (r"AKIA[0-9A-Z]{16}", "AKIA****REDACTED****"),
                (
                    r"(?i)Bearer\s+[A-Za-z0-9._\-]{16,}",
                    "Bearer ****REDACTED****",
                ),
            ] {
                if let Ok(r) = regex::Regex::new(re) {
                    out = r.replace_all(&out, mask).to_string();
                }
            }
            // api_key= / token: / secret= Zuweisungen
            if let Ok(r) = regex::Regex::new(r"(?i)\b(api[_-]?key|token|secret)([=:]\s*)\S+") {
                out = r.replace_all(&out, "$1$2****REDACTED****").to_string();
            }
        }
        if self.redact_passwords {
            // --password <wert>, -p <wert> (nur wenn Wert folgt), PASSWORD=...
            for re in [
                r"(?i)(--pass(word)?[=\s]+)\S+",
                r"(?i)\b(password|passwd|pwd)([=:]\s*)\S+",
            ] {
                if let Ok(r) = regex::Regex::new(re) {
                    out = r.replace_all(&out, "$1****REDACTED****").to_string();
                }
            }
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

    /// URL-Guard für Web-Tools: private/LAN/Localhost-Zugriffe + Domain-Whitelist.
    pub fn check_url(&self, url: &str) -> Result<(), String> {
        let lower = url.trim().to_lowercase();
        // Host extrahieren (ohne Scheme, Port, Pfad)
        let host_part = lower
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&lower);
        let host: String = host_part
            .chars()
            .take_while(|c| *c != '/' && *c != '?' && *c != '#')
            .collect();
        let host_no_port: String = host.split(':').next().unwrap_or("").to_string();

        if host_no_port.is_empty() {
            return Ok(()); // keine URL erkennbar → nicht blockieren (z. B. Suchbegriffe)
        }

        // IP-Adressen & localhost
        let is_localhost =
            host_no_port == "localhost" || host_no_port == "127.0.0.1" || host_no_port == "::1";
        if is_localhost {
            if !(self.allow_private_urls && self.allow_localhost) {
                return Err(format!(
                    "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): {}",
                    url
                ));
            }
            return Ok(());
        }

        let ip: Option<std::net::Ipv4Addr> = host_no_port.parse().ok();
        if let Some(a) = ip {
            let o = a.octets();
            // Loopback-Bereich (127.0.0.0/8)
            if o[0] == 127 {
                if !(self.allow_private_urls && self.allow_localhost) {
                    return Err(format!(
                        "Localhost-Zugriff blockiert (permissions.allow_localhost / security.allow_private_urls): {}",
                        url
                    ));
                }
                return Ok(());
            }
            // LAN-/Intranet-Bereiche
            let is_lan = (o[0] == 192 && o[1] == 168)
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254);
            if is_lan && !(self.allow_private_urls && self.allow_lan) {
                return Err(format!(
                    "LAN-Zugriff blockiert (permissions.allow_lan): {}",
                    url
                ));
            }
            return Ok(());
        }

        // Domain: Whitelist (leer = alle öffentlichen Domains erlaubt)
        if !self.url_domain_whitelist.is_empty() {
            let allowed = self.url_domain_whitelist.iter().any(|d| {
                let d = d.trim().trim_end_matches('/').to_lowercase();
                host_no_port == d || host_no_port.ends_with(&format!(".{}", d))
            });
            if !allowed {
                return Err(format!(
                    "Domain nicht in der Whitelist (permissions.url_domain_whitelist): {}",
                    host_no_port
                ));
            }
        }
        Ok(())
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
                "browser.auto_local_for_private_urls",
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
        assert!(g.write_allowed(r"C:\workspace\project\foo.txt").is_ok());
        assert!(g.allow_private_urls && g.allow_lan && g.allow_localhost);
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
        assert!(g.write_allowed(r"C:\workspace\project\src\x.rs").is_ok());
        assert!(g.write_allowed(r"C:\Windows\temp.txt").is_err());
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
        let g = cfg(); // Defaults: alles erlaubt
        assert!(g.check_url("http://127.0.0.1:1234/v1").is_ok());
        assert!(g.check_url("https://example.com/x?q=1").is_ok());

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

}