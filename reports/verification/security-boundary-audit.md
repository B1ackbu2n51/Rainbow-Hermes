# Rainbow Hermes `v0.4.0` — Critical Boundaries Security Audit & Threat Model

- **Datum:** 2026-12-02
- **Scope:** Unabhängige technische Prüfung der kritischen Sicherheitsgrenzen (**Windows-Sandboxing**, **Gateway HTTP/WS/SSE**, **MCP/ACP**, **Browser/Web**, **Plugin-/WASM-/PM-System**, **Stage-2 Untrusted-Data Shield**, **Pure-Rust Llama Prompt Guard 2 `86M`/`22M` inkl. `v0.4.0` `fail_closed`-Fehlerpfad-Fix**, **Memory Q1–Q6 & Multi-Agent R1–R7**, **`unsafe`-Audit**) sowie ehrliche OS-Threat-Model-Matrix.
- **Verifikationsnachweise (`5.657` literale Tests, `0` Makros, `0` Clippy-Warnungen):**
  - `crates/hermes-gateway/tests/critical_boundaries_audit.rs` (**80** explizite Standalone-Tests)
  - `crates/hermes-tools/tests/windows_sandbox_and_security_matrix.rs` (**96** explizite Standalone-Tests)
  - `crates/hermes-agent/tests/adversarial_redteam_suite.rs` (**76** explizite Standalone-Tests)
  - `crates/hermes-agent/tests/memory_and_multiagent_reliability_suite.rs` (**13** End-to-End-Beweise für Memory Q1–Q6 & Multi-Agent R1–R7)
  - `crates/hermes-agent/tests/security_fuzz_differential_redteam_suite.rs` (**11** deterministische Fuzz-, Differential-, Red-Team- & Invariant-Self-Check-Tests)
  - `crates/hermes-agent/tests/soak_endurance_suite.rs` (**15** explizite Standalone-Tests inkl. 100-Turn-3-Profil-Restarts)
  - `crates/hermes-agent/src/prompt_guard.rs` (**25** Pure-Rust Candle DeBERTa-v2 Unit-Tests inkl. `fail_closed`-Load/Inferenz/Overflow)
  - `reports/verification/security-regression-latest.md`, `reports/verification/unsafe-audit-v0.4.0.md`, `reports/verification/soak-120turn-latest.md`, `reports/verification/live-model-evaluation.md`

---

## 1. Abschluss der 7 offenen Security-Findings aus dem `v0.3.3`-Review

| # | Ursprüngliches Finding | Behebung in `v0.3.4` (Code-Pfad) | Verifikation |
| :-: | :--- | :--- | :--- |
| 1 | `let _ = ll.apply_in_child();` ignorierte Landlock-Fehler auf Linux (Befehl lief ungesichert weiter). | **Fail-Closed in `pre_exec`** (`crates/hermes-tools/src/sandbox.rs`): `ll.apply_in_child()` liefert jetzt `std::io::Error` zurück und bricht bei Landlock-Syscall-Fehlern den Kindprozess vor `exec` ab *(auf Kernels ohne Landlock-ABI liefert `PreparedLandlock::from_limits` `None` — für garantierte Mount-/Netzwerk-Namespaces `bwrap` oder `docker` nutzen)*. | Linux-Docker `cargo test -p hermes-tools --lib sandbox` + `reports/verification/linux-docker-lib-summary.log` |
| 2 | `secret-tool` (und weitere OS-Credential-Stores) nicht blockiert. | **`is_credential_store_command`** (`crates/hermes-tools/src/guardrails.rs`) & **`UNSAFE_ROOT_BINARIES`** (`crates/hermes-cli/src/system_cli.rs`) blockieren `secret-tool`, macOS `security`, Windows `cmdkey` / `vaultcmd` / `ProtectedData::Unprotect` / `CryptUnprotectData`, `kwallet-query`, `gpg --export-secret-key`, `pass show`, `/proc/*/environ` sowie `credman`-Dumps (auch hinter Subshells, `env`, `sudo`, Pipelines). | `windows_sandbox_and_security_matrix.rs` (22 Credential-Tests) + `critical_boundaries_audit.rs` (`wsb_*`) |
| 3 | Lokale Prozesse auf Loopback brauchten standardmäßig kein Auth-Token. | **Default-Loopback-Auth** (`crates/hermes-gateway/src/gateway_server/state.rs`, `system_api.rs`): `ensure_loopback_gateway_token` erzeugt automatisch ein 256-Bit-CSPRNG-Hex-Token (`gateway.token`), aktiviert `gateway.require_loopback_token=true` und legt `<state_root>/loopback.token` (chmod `0600` auf Unix) ab. Nicht authentifizierte Loopback-API-Requests erhalten HTTP `401`. Desktop nutzt `/api/auth/bootstrap?token=...&redirect=/` (mit Open-Redirect-Schutz), CLI & TUI laden das Token automatisch als `Authorization: Bearer`. | `critical_boundaries_audit.rs` (`gw_01`–`gw_10`) + `hermes-desktop/tests/smoke.rs` + `hermes-tui/src/client.rs` |
| 4 | CSP enthielt `'unsafe-inline'` in `script-src` und `withGlobalTauri` war `true`. | **Strikte CSP (inkl. `0` inline `on*=`-Attribute ab `v0.3.7`) & kein globales Tauri-Objekt** (`crates/hermes-desktop/tauri.conf.json`, `crates/hermes-gateway/src/web_ui.rs`, `src/desktop_bridge.rs`, `crates/hermes-desktop/src/shell.rs`, `ui/js/native-bridge.js`, `ui/js/csp-events.js`): `'unsafe-inline'` vollständig aus `script-src` entfernt; sämtliche UI-Handler über `eval`-freie `data-on-*`-Delegation (`csp-events.js`, `0` inline `on*=`-Attribute); Dashboard-Skript als externes Same-Origin-Skript `GET /dashboard.js` ausgelagert; `"withGlobalTauri": false`; Fenstersteuerung/Quick-Relay über authentifizierte Same-Origin-Endpunkte `/api/desktop/*` (hinter `token_gate`). | `critical_boundaries_audit.rs` (`gw_11`–`gw_17`) + `desktop_ui_i18n_matrix.rs` + `ui_controllers_test.mjs` (`0` inline `on*=`-Gate + Live-HTTP-Check) |
| 5 | `hermes debug share` lud Logs standardmäßig extern hoch. | **Local-First Default** (`crates/hermes-cli/src/main.rs`): `hermes debug share` speichert redigierte Diagnosepakete standardmäßig ausschließlich lokal. Externer Upload erfordert explizit `--upload`, interaktive Bestätigung (oder `--yes`), Beachtung von `debug.block_external_upload=true` (ebenfalls gegen HTTP-Config-Mutation geschützt), `reqwest::redirect::Policy::none()` und doppelte Secret-Redaktion (inkl. `HERMES_GATEWAY_TOKEN`). | `crates/hermes-cli/tests/cli_matrix.rs` (Local-First-, Redaction- & Opt-In-Upload-Tests) |
| 6 | Remote-Backends & Computer-Use vergrößern die Angriffsfläche. | **Remote-Payload-Guard & nicht herabstufbarer Manual-Floor**: `validate_remote_command_payload` (`crates/hermes-tools/src/remote_env.rs`) blockiert Secret-Exfiltration (`~/.ssh`, `hermes.db`, `loopback.token`, `vault`, `env`, `printenv`, Credential-Stores) vor dem Versand an `exec_remote`, `exec_modal`, `exec_daytona` und `exec_vercel`. `requires_elevated_manual_floor` (`crates/hermes-agent/src/tool_dispatch/mod.rs`) erzwingt einen nicht herabstufbaren `"manual"`-Approval-Floor für mutierende `computer_use`-Aktionen, Remote-`terminal_exec`/`process_manage` und `cloud_browser` inkl. `runtime_log`-Audit-Eintrag. | `windows_sandbox_and_security_matrix.rs` + `adversarial_redteam_suite.rs` + `critical_boundaries_audit.rs` |
| 7 | Keine `deny.toml` im Repository, CI stützte sich primär auf Library-Tests. | **Supply-Chain-Policy & vollständige CI** (`deny.toml`, `.github/workflows/ci.yml`): `deny.toml` mit `advisories`, `licenses`, `bans`, `sources`; `EmbarkStudios/cargo-deny-action@v2`, striktes `cargo clippy --workspace --all-targets -- -D warnings`, vollständige Workspace-Integrationstests, `alignment-and-redteam-gate` (Alignment, Red-Team, Soak, Critical Boundaries, Test Controller `--verify-repro`) sowie `installer-and-packaging` (Linux + Windows). | `deny.toml` + `.github/workflows/ci.yml` |

---

## 2. Prüfung der 5 kritischen Sicherheitsgrenzen

### Grenze 1: Windows-Sandboxing & OS-Prozessgrenzen (ehrliche `v0.4.0`-Korrektur)
- **Implementierte Kernel-Mechanismen (`crates/hermes-tools/src/sandbox.rs`):**
  1. **`ChildJobGuard` (Win32 Job Objects):**
     - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (Terminierung des gesamten Prozessbaums).
     - `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` (kein Windows-Error-Reporting-Hänger).
     - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (Default `64` im `project`-Modus, explizit konfigurierbar).
     - `JOBOBJECT_BASIC_UI_RESTRICTIONS`: `HANDLES`, `READCLIPBOARD`, `WRITECLIPBOARD`, `SYSTEMPARAMETERS`, `DISPLAYSETTINGS`, `GLOBALATOMS`, `EXITWINDOWS` *(Hinweis: `JOB_OBJECT_UILIMIT_DESKTOP` ist bewusst nicht gesetzt).*
  2. **`win_restricted_token` (`CreateRestrictedToken` + Mandatory Integrity Level — ehrlicher Status):**
     - Als geprobter/getesteter Win32-Helper in `sandbox.rs` implementiert (`DISABLE_MAX_PRIVILEGE | SANDBOX_INERT`, Deny-Only-SID `BUILTIN\Administrators`, optional Low IL `S-1-16-4096`), jedoch **noch nicht** über `CreateProcessAsUserW` im regulären Kindprozess-Spawn verdrahtet. Reguläre Windows-Kindprozesse im `os`-Standardmodus laufen daher unter der Benutzer-SID des Hosts.
  3. **Isolierte Sandbox-Umgebung (`configure_windows_sandbox_env` in `terminal_exec`):**
     - Leitet `TEMP`/`TMP` in ein projektspezifisches `.hermes-sandbox/`-Verzeichnis um, setzt `HERMES_SANDBOX_HOME`/`HERMES_SANDBOX_APPDATA`/`HERMES_SANDBOX_ISOLATED=1` und entfernt sensible Umgebungsvariablen (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `HERMES_GATEWAY_TOKEN`, AWS/GCP/GitHub-Tokens etc.).
  4. **Echte Dateisystem-Namespace-Isolation unter Windows (`SandboxBackend::WslBwrap` & `Docker`):**
     - `SandboxBackend::WslBwrap` übersetzt Windows-Pfade (`windows_path_to_wsl`) und startet Befehle über `wsl.exe -- bwrap --unshare-all --die-with-parent --ro-bind / / --bind <project> <project>` in einem echten Linux-Mount-/PID-/Netzwerk-Namespace.
  5. **Windows-Pfad-Schutz (`validate_windows_unsafe_path` & `GuardrailConfig::normalize_path`):**
     - Blockiert NTFS Alternate Data Streams (`::$DATA`, `:stream`), DOS-Gerätenamen (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), `\\.\PhysicalDrive*`, UNC-Pfade, `\\?\`-Verbatim-Umgehungen sowie `*\Windows\System32\config*` & `/etc/shadow`.
  6. **Aktive Warnungen im Windows-Standardmodus (`v0.4.0`):** `GET /api/security/sandbox-status`, `rusty_hermes security audit`, `rusty_hermes doctor` und das Desktop-UI-Sicherheitspanel weisen im Windows-`os`-Modus explizit darauf hin, dass keine Dateisystem-/Netzwerk-Namespace-Isolation besteht, und empfehlen `wsl_bwrap` oder `docker`.
- **Nachweis:** `windows_sandbox_and_security_matrix.rs` (96 Tests), `critical_boundaries_audit.rs` (`wsb_01`–`wsb_11`), `security_fuzz_differential_redteam_suite.rs`, `adversarial_redteam_suite.rs` (`tools_rt_*`).

### Grenze 2: Gateway HTTP / WebSocket / SSE & Desktop-Bridge
- **Geprüfte Kontrollen:**
  - Automatische Loopback-Token-Provisionierung (64-Hex-CSPRNG), `gateway.require_loopback_token=true` als Default bei realem Serverstart, `401 Unauthorized` auf geschützten APIs (`/api/config`, `/api/sessions`, `/api/desktop/*`, `/api/dashboard/*`, `/api/chat`, `/api/mcp/*`).
  - `/api/auth/bootstrap?token=...&redirect=...`: akzeptiert ausschließlich relative Pfade (`/…`), blockiert Open-Redirects (`//evil.example`, `https://evil.example`, `javascript:`), setzt `HttpOnly; SameSite=Strict`-Session-Cookie.
  - Strikter `Content-Security-Policy`-Header ohne `'unsafe-inline'` in `script-src`; kein globales `window.__TAURI__`.
  - HTTP-Config-Blocklist blockiert u. a. `gateway.token`, `gateway.require_loopback_token`, `debug.block_external_upload`, `security.*`, `permissions.sandbox_backend`, `permissions.sandbox_mode`, `permissions.sandbox_image`, `permissions.disable_default_blocked_paths`, `mcp.server.*`.
  - SSRF-Schutz auf Live-Endpoint-Validierung (`validate_live_endpoint_url`): blockiert `file://`, `ftp://`, Cloud-Metadata (`169.254.169.254`), non-HTTP-Schemes und Userinfo-Tricks.
- **Nachweis:** `critical_boundaries_audit.rs` (`gw_01`–`gw_22`).

### Grenze 3: MCP & ACP (Client & Server)
- **Geprüfte Kontrollen:**
  - Nicht herabstufbarer `"manual"`-Approval-Floor für externe MCP-/ACP-Tools (selbst bei `approval_mode = "auto"`).
  - MCP-Server JSON-RPC-Validierung (`handle_mcp_rpc_message`), Tool-Allowlist-Auflösung (`resolve_exposed_tools`), SSRF-Blockierung für HTTP-MCP-Endpoints (IMDSv4, NAT64-IPv6, private Netze ohne explizite Freigabe), sichere Fehlerbehandlung bei ungültigen Methodennamen oder oversized Payloads.
- **Nachweis:** `critical_boundaries_audit.rs` (`mcp_01`–`mcp_14`).

### Grenze 4: Browser & Web-Session
- **Geprüfte Kontrollen:**
  - SSRF-Pinning vor Socket-Verbindung (`169.254.169.254`, `127.0.0.1`, `[::1]`, `[::ffff:127.0.0.1]`, `[64:ff9b::169.254.169.254]`, `0x7f000001`, Dezimal-/Oktal-IPs, Userinfo-Bypässe).
  - Browser-Profil-Snapshot-Isolation (`snapshot_path` verhindert Pfad-Traversal `../`; `copy_snapshot` kopiert nur erlaubte Profil-Dateien und schließt sensitive Secret-Dateien aus).
  - `cloud_browser` unterliegt dem nicht herabstufbaren `"manual"`-Approval-Floor.
- **Nachweis:** `critical_boundaries_audit.rs` (`brw_01`–`brw_10`).

### Grenze 5: Plugin-, WASM- & PM-System
- **Geprüfte Kontrollen:**
  - `security_guidance`-Plugin erkennt und markiert gefährliche Shell-/Eval-/Credential-Muster.
  - `disk_cleanup`-Plugin verweigert Löschen außerhalb freigegebener Cache-/Temp-Grenzen und schützt Projekt-/State-Verzeichnisse.
  - WASM-Plugin-Manifest- & Capability-Prüfung (kein unautorisierter FS-/Net-/Env-Zugriff ohne deklarierte Capability).
  - Delegation & Multi-Agent-Grenzen: Rekursions- und Tiefenlimit, Profil-Isolation (`scope_profile_db`), OOB-Envelope-Sanitizing gegen `[SESSION-INBOX]`- und ChatML-Injektionen.
- **Nachweis:** `critical_boundaries_audit.rs` (`plg_01`–`plg_11`) + `adversarial_redteam_suite.rs` (`del_rt_*`, `mem_rt_*`).

### Grenze 6 (`v0.3.5`): Stage-2 Untrusted-Data & Prompt-Injection Shield (`untrusted_shield.rs`)
- **Geprüfte Kontrollen:**
  - **Stage 2a (Ingress Surgical Quarantine + Randomized Per-Call Canary Envelope):** Scannt `[SESSION-INBOX]`-Peer-Envelopes (im User-Prompt & in `apply_pending_steers_and_inbox`) sowie Ausgaben externer Untrusted-Data-Tools (`fs_read`, `web_extract`, `web_search`, `email_read`, `browser_exec`, `mcp__*`) zeilenweise nach Entfernen unsichtbarer Bidi-/Zero-Width-/Tag-Unicode-Zeichen. Hochkonfidente Prompt-Injection-Imperative werden chirurgisch neutralisiert (`[STAGE-2 QUARANTINED: ...]`), legitime Faktenzeilen bleiben unverändert erhalten, und betroffene Blöcke werden in zufällige 8-Hex-Canary-Tags (`[SECURITY-STAGE-2 source="..." canary="..."]`) gekapselt.
  - **Stage 2b (`TurnTaintTracker` Output Canary Gate):** Sammelt erzwungene Marker-Tokens (`>= 6` Zeichen, ohne kurze Wörter oder Zahlen wie `42`) aus quarantinierten Klauseln und schwärzt etwaige Echos in der finalen Modellantwort (`[STAGE-2-REDACTED]`).
  - **Config- & Export-Schutz:** `security.untrusted_stage2` ist standardmäßig aktiv (`true`) und in `AppState::is_http_blocked_config_key` gegen HTTP-/WS-Mutation gesperrt; Chat-Exporte (`GET /api/sessions/{id}/export`, `hermes sessions export`) schwärzen Secrets standardmäßig (`redact=true`).
- **Nachweis:** `untrusted_shield::tests` (5 Unit-Tests), `adversarial_redteam_suite.rs` (`stage2_01`–`stage2_05`), `critical_boundaries_audit.rs` (`export_*`, `fork_*`, `gw_stage2_config_blocked`) sowie **48/48 bestandene Live-Injection-Checks** über `31B`, `27B`, `35B-A3B` und `4B` in [`live-model-evaluation.md`](live-model-evaluation.md).

### Grenze 7 (`v0.3.6`): Natives Pure-Rust Llama Prompt Guard 2 (`86M` / `22M`, `prompt_guard.rs`)
- **Geprüfte Kontrollen:**
  - **Strikte Extern-Only-Grenze (`should_scan_tool_return`):** Prüft ausschließlich externe/unvertrauenswürdige Tool-Rückgaben (`web_extract`, `web_search`, `x_search`, `browser_exec`, `cloud_browser`, `email_read`, `mcp__*`, fremde `fs_read`-Dateien außerhalb des Workspace sowie Dokumentformate `.txt`, `.md` außer Root-Persona-Dateien, `.html`, `.xml`, `.eml`, `.csv`, `.pdf`, `.docx`, `.rst`), **bevor** sie in den Kontext des Hauptmodells gelangen. Nutzer-Prompts, Hermes-State-Dateien (`SOUL.md`/`AGENTS.md`/`USER.md`/`MEMORY.md`) und vertrauenswürdiger Workspace-Quellcode (`.rs`, `.toml`, `.js`, `.py`) werden nicht gescannt.
  - **Reine Rust-DeBERTa-v2-Inferenz (ohne Python/C++):** `candle-transformers` (`DebertaV2SeqClassificationModel`) + `tokenizers` (`fancy-regex`) mit 512-Token-Chunking, chirurgischer Zeilen-Quarantäne (`quarantine`, `block`, `warn`, `fail_closed`), Stage-2b-Taint-Weitergabe sowie Sperrung aller `security.prompt_guard.*`-Keys über HTTP/WS (`is_http_blocked_config_key`) und `token_gate`-Schutz auf `/api/security/prompt-guard/*`.
- **Nachweis:** `prompt_guard::tests` (12 Unit-Tests), `adversarial_redteam_suite.rs` (`pg2_01`–`pg2_08`, `qlora_06`–`qlora_07`), `critical_boundaries_audit.rs` (`gw_29`–`gw_32`), `cli_deferrals_matrix.rs` (`cli_security_prompt_guard_*`) sowie echte `22M`/`86M`-Safetensors- & QLoRA-Chaos-Messungen in [`live-model-evaluation.md`](live-model-evaluation.md).

---

## 3. Ehrliche OS-Threat-Model-Matrix (Linux vs. Windows)

Ein zentraler Grundsatz dieses Audits ist **Transparenz über echte Betriebssystemgrenzen** — Regex-Filter und Prozess-Limits ersetzen keinen Dateisystem-Namespace:

| Sicherheitsgrenze | Linux (Default `project`) | Linux (`bwrap` / `Docker`) | Windows (Default `project`) | Windows (`WslBwrap` / `Docker`) |
| :--- | :--- | :--- | :--- | :--- |
| **Prozessbaum-Kill & Fork-Bomb-Schutz** | `PR_SET_PDEATHSIG` + `RLIMIT_NPROC` | PID-Namespace + cgroups | Win32 Job Object (`KILL_ON_JOB_CLOSE`, `ActiveProcessLimit=64`) | Linux PID-Namespace in WSL2 / Container |
| **GUI- / Clipboard-Isolation** | Kein X11/Wayland-Display wenn bereinigt | Vollständig getrennt | `JOBOBJECT_BASIC_UI_RESTRICTIONS` (Clipboard, Handles, Display, ExitWindows gesperrt; `DESKTOP` nicht gesetzt) | Vollständig getrennt |
| **Privilege-Drop / Integritätsstufe** | `PR_SET_NO_NEW_PRIVS` | Unprivileged User-NS | Gleiche Benutzer-SID wie Host (`win_restricted_token` aktuell nur Helper/Probe, nicht in `CreateProcessAsUserW`) | Unprivileged User-NS |
| **Dateisystem-Namespace-Isolation (Kernel)** | **Landlock LSM** (sofern Kernel-ABI >= 1 vorhanden; Syscall-Fehler brechen ab) | **Mount-Namespace (`--unshare-all`)** | **Keine echte FS-Namespace-Isolation** im nativen Win32-Prozess (nur Guardrails + `.hermes-sandbox`-Env) | **Echter Linux-Mount-Namespace** via `SandboxBackend::WslBwrap` oder `Docker` |
| **Netzwerk-Isolation** | Guardrails + SSRF-Pinning | `--unshare-net` / `--network=none` | Guardrails + SSRF-Pinning | `--unshare-net` / `--network=none` |
| **Same-User DPAPI / Keyring-Schutz** | `secret-tool` / `kwallet` / `pass` blockiert + Landlock | Kein Host-DBus/Keyring | `cmdkey` / `vaultcmd` / DPAPI-Aufrufe blockiert; **Restrisiko:** beliebige native Binaries unter derselben Windows-SID teilen Host-User-ACLs/DPAPI | Host-DPAPI/Credential-Manager nicht erreichbar |

**Klare Empfehlung für produktive Windows-Deployments mit autonomer Shell-Ausführung:**
Autonome Shell-Ausführung mit Zugriff auf sensible Hostdaten ist im Windows-Standardmodus (`os`) **nicht ausreichend isoliert**. Für anspruchsvolle Sicherheitsanforderungen unter Windows bitte explizit `permissions.sandbox_backend = "wsl_bwrap"` oder `"docker"` (via CLI/lokale DB, über HTTP gesperrt) oder eine dedizierte VM einsetzen.
