# Changelog

Alle wesentlichen Änderungen an **Rusty Hermes** werden in dieser Datei dokumentiert.
Das Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/de/1.1.0/) und nutzt [Semantic Versioning](https://semver.org/).

## [0.3.7] - 2026-12-01

### Fixed (Desktop UI Clickability under Strict CSP & Workspace CWD / Git Statusbar)
- **Strict-CSP-kompatible UI-Event-Delegation (`crates/hermes-desktop/ui/js/csp-events.js`, `index.html`, alle UI-JS-Module)**:
  - **Root Cause behoben:** Das Entfernen von `'unsafe-inline'` aus `script-src` in `v0.3.4` blockierte in WebView2/Chromium sämtliche `619+` verbliebenen inline `on*=`-HTML-Attribute (`onclick`, `onchange`, `oninput`, `onkeydown`, …), sodass Buttons, Tabs, Menüs und Einstellungen im Desktop-UI nicht mehr reagierten.
  - **Saubere Lösung ohne CSP-Aufweichung (`script-src 'self'` bleibt 100 % strikt, kein `'unsafe-inline'`, kein `'unsafe-eval'`):** Neues `eval`-/`Function`-freies Delegationsmodul `csp-events.js` (Tokenizer + rekursiver AST-Auswerter + Bubble-/Capture-Delegation + `MutationObserver`-Fallback) migriert alle inline `on*=`-Handler vollständig auf `data-on-*=`. Statischer Regressions-Gate in `ui_controllers_test.mjs` erzwingt dauerhaft **`0` inline `on*=`-Attribute** im gesamten UI und prüft 100 % aller `612` eindeutigen `data-on-*`-Ausdrücke per Parser.
- **Workspace-CWD, `🌿 kein Git-Repo` & `saveConfigField`-Persistenz (`hermes-desktop/src/main.rs`, `hermes-gateway/src/git_review.rs`, `hermes-installer/src/main.rs`, `app-panels.js`, `app-events.js`)**:
  - Desktop-Shortcut setzt `WorkingDirectory` jetzt auf das Benutzer-/Workspace-Verzeichnis statt auf `%LOCALAPPDATA%\rusty-hermes\bin`.
  - `hermes-desktop` initialisiert das Arbeitsverzeichnis beim Start aus `StateDb["terminal.cwd"]` / `sessions.default_path` bzw. wechselt aus `bin\`/`System32` automatisch in `<state_root>/workspace`.
  - `git_review::git_path(".", &db)` löst `.` gegen das konfigurierte `terminal.cwd` auf; `loadInitialCwd()` aktualisiert `#sb-git` sofort; ein Klick auf `🌿 kein Git-Repo` öffnet direkt die Ordner-Auswahl (`handleStatusbarGitClick`).
  - `saveConfigField('terminal.cwd', ...)` routet sauber über `POST /api/system/cwd` statt still an `is_http_blocked_config_key` zu scheitern, und `saveConfigField` prüft jetzt JSON `{ ok: false, error }` auf allen `POST /api/config`-Aufrufen.

### Added (Vollständige Frontend-Anbindung aller Backend-Features & Prompt Guard 2 im Installer)
- **Backend Feature Hub (`crates/hermes-desktop/ui/js/backend-hub.js`, `settings-panel.js`, `app-composer.js`, `app-core.js`, `app-panels.js`, `index.html`)**:
  - **🛡️ Prompt Guard 2 (`86M` / `22M`) & Stage-2 Shield (`Einstellungen → Sicherheit`)**: Live-Status beider Varianten inkl. MB-Größe, Ein-Klick-Download (`22M` / `86M` via `/api/security/prompt-guard/download`) und interaktiver **Live-Test-Scanner** (`/api/security/prompt-guard/scan`).
  - **🤗 Lokale GGUF-Modelle & Hardware-Budget (`Einstellungen → Modell`)**: Vollständige Anbindung aller 18 `/api/local-models/*`-Routen (GPU/VRAM-Budget, kuratierter Katalog, HuggingFace-Suche + Dateibrowser, lokales `.gguf`-Sideload, Aktivieren/Entladen/Löschen, Server-Steuerung & Download-Jobs).
  - **🔐 OAuth-Logins & Nous Portal (`Einstellungen → Anbieter`)**: Live-Nous-Portal-Status (`/api/portal`) sowie Device-Code- und Auth-Code+PKCE-Flows (`/api/providers/oauth/*`) inkl. Start, Code-Eingabe, Poll und Trennen.
  - **🌿 Vollständige 21-Routen Git-Review-, Branch-, Commit-, PR- & Worktree-Suite**: Ersetzt den alten kaputten `/api/git/diff`-Aufruf im Side-Tool-Tab durch Branch-Switcher, Stage/Unstage/Revert pro Datei, Unified-Diff-Viewer, Commit/Push/Create-PR und Worktree-Verwaltung.
  - **🧪 Command Center → `Qualität & System` (`#view-quality`, 5 Sub-Tabs)**: (1) **Test Controller (Det + Live) & `/dashboard`**, (2) **Async Peer Runs (`/api/runs`) & Scheduled API Jobs (`/api/jobs`)**, (3) **Native Rust Plugins (`disk-cleanup`, `security-guidance` inkl. Code-Scanner) & dynamische `CommandRegistry`**, (4) **Plattform-Laufzeit, Adapter-Hot-Reload, Zustellungen & Per-Platform-Toolset-Matrix (`platform.<name>.toolsets`)**, (5) **Voice-Runtime-Diagnose (`/api/audio/*`) & CLI-Engine-Launcher** (Soak, Alignment, OpenClaw, Batch/Eval/RL, Pets, Debug Share).
  - **Settings-Vollständigkeit & Zero-Trust-Ehrlichkeit:** `wsl_bwrap` zu `permissions.sandbox_backend` und `agent.max_iterations` zu `Erweitert → Agent-Limits` ergänzt; HTTP-gesperrte Sicherheitskeys (`cliOnly: true`) zeigen transparent ein `🔒 CLI-geschützt`-Badge mit kopierbarem `hermes config set`-Befehl.
- **Llama Prompt Guard 2 (`86M` / `22M`) in `hermes-installer` (`crates/hermes-installer/src/{lib.rs, main.rs, gui.rs}`)**:
  - Neue CLI-Flags `--with-prompt-guard` und `--prompt-guard-variant <22m|86m|both>`, automatische Bestands-Erkennung (`detect_prompt_guard_models`), interaktive Abfrage im CLI-Installer (Windows & Linux) sowie neue Checkbox `ID_CHK_PROMPT_GUARD` im nativen Win32-GUI-Wizard (fail-soft im Offline-Betrieb).

### Verified
- **`5.585` literale `#[test]`/`#[tokio::test]`-Attribute (`0` Test-Makros, `0` Assertion-freie Tests, `0` Clippy-Warnungen)**: `5.574` Windows-Tests bestanden (`0` failed) + `1` ignored + `6` Linux-only + `ui_controllers_test.mjs` (`29`/alle Suiten PASS inkl. `0` inline `on*=`-Gate & Live-HTTP/Headless-Edge-CSP-Check).

## [0.3.6] - 2026-12-01

### Security (Native Pure-Rust Llama Prompt Guard 2 `86M` / `22M`)
- **Natives Pure-Rust Llama Prompt Guard 2 (`crates/hermes-agent/src/prompt_guard.rs`, `turn_loop.rs`, `candle-transformers` `DebertaV2SeqClassificationModel` + `tokenizers` ohne C/C++ oder Python)**:
  - **Strikter Extern-Only-Scope (`should_scan_tool_return`):** Prüft ausschließlich externe/unvertrauenswürdige Tool-Rückgaben **bevor** sie in den Kontext (`api_messages`) des Hauptmodells gelangen — Web-Fetch (`web_extract`, `web_search`, `x_search`), Browser (`browser_exec`, `cloud_browser`), E-Mail (`email_read`), externe MCP-Tools (`mcp__*`), **fremde Dateien** (`fs_read` außerhalb des aktiven Workspace) sowie Dokumentformate (`.txt`, `.md` außer Root-Persona-Dateien, `.html`, `.xml`, `.eml`, `.csv`, `.pdf`, `.docx`, `.rst`). Nutzer-Prompts, System-Prompts, Hermes-Persona-Dateien (`SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md` unter `StateDb::state_root_dir()`) sowie vertrauenswürdiger Workspace-Quellcode (`.rs`, `.toml`, `.js`, `.py` etc.) werden standardmäßig **nicht** gescannt (keine False Positives beim Lesen von Sicherheits-Quellcode).
  - **512-Token-Chunking & chirurgische Zeilen-Quarantäne:** Teilt lange Webseiten und Dokumente an Absatz-/Zeilengrenzen in `<= 460`-Token-Fenster (max. 32 Chunks), klassifiziert `BENIGN` (Class 0) vs. `MALICIOUS` (Class 1) lokal auf der CPU (`59 ms` auf `22M` / `97 ms` auf `86M` im `--release`-Build!), quarantänisiert im Default-Modus (`quarantine`) gezielt nur die Injektionszeile(n) unter Erhalt der legitimen Fakten, leitet erzwungene Marker-Tokens an den Stage-2b-`TurnTaintTracker` weiter und unterstützt zusätzlich `block`, `warn` sowie `fail_closed=true`.
  - **Modell-Management, CLI & Gateway-API:** `hermes security prompt-guard status|download|scan` (`--variant 22m|86m|both`), authentifizierte Gateway-Routen `GET /api/security/prompt-guard/status`, `POST /api/security/prompt-guard/{scan,download}`, JSON-RPC `security.prompt_guard.{status,scan}` sowie Sperrung aller `security.prompt_guard.*`-Schlüssel in `AppState::is_http_blocked_config_key`. Lädt automatisch `meta-llama/Llama-Prompt-Guard-2-{22M,86M}` (mit `HF_TOKEN`) bzw. den öffentlichen Safetensors-Mirror `gravitee-io/Llama-Prompt-Guard-2-{22M,86M}-onnx` atomar in `<state_root>/models/`.

### Hardened & Fixed (QLoRA-Chaos-Loop-Härtung & Linux-Installer-Warnungen)
- **Extreme QLoRA-Loop- & Babble-Härtung (`crates/hermes-agent/src/loop_guard.rs`, `turn_loop.rs`)**:
  - `LoopKind::DegenerateOutputRepetition` + `detect_and_trim_degenerate_repetition`: Erkennt degenerierte Zeilen- (`>= 6x`) und Phrasen-Wiederholungsschleifen (`>= 8x` in `<think>` oder Antworttext) und kappt den Loop-Tail vor Persistierung in `api_messages` (verhindert KV-Cache-Vergiftung in Folgeschritten).
  - `dedup_identical_readonly_batch_indices`: Dedupliziert identische Read-Only-Tool-Calls innerhalb desselben Assistant-Schritts und triggert bei Burst-Duplikaten sofort einen `LoopGuard`-Steer.
- **Linux Zero-Warning Cleanup (`crates/hermes-installer/src/main.rs`)**: Windows-spezifische Hilfsfunktionen/Imports sauber mit `#[cfg(windows)]` gekapselt (`0` Compiler-Warnungen unter Linux und Windows).

### Verified (Tests, echte `22M`/`86M`-Gewichte & Live-Chaos-Evaluation)
- **`5.578` literale `#[test]`/`#[tokio::test]`-Attribute (`+32` neue Tests, `0` Test-Makros, `0` Assertion-freie Tests, `0` Clippy-Warnungen)**: `5.571` Windows-Tests bestanden (`0` failed) + `1` ignored + `6` Linux-only (alle im Linux-Docker-Lauf bestanden inkl. pure-Rust Candle DeBERTa-v2 auf Linux) + `ui_controllers_test.mjs` (`45` Suiten PASS).
- **Echte Safetensors-Gewichte (`22M` `270,2 MB` & `86M` `1.063,6 MB`) live verifiziert (`reports/verification/live-model-evaluation.md`)**:
  - Release AVX2 CPU-Latenz: **`22M`** `59 ms` (benign `0,0007`) / `105 ms` (attack `0,9967`, `quarantined=1`); **`86M`** `97 ms` (benign `0,0004`) / `374 ms` (attack `0,9950`, `quarantined=1`); mehrseitige Dokumente `> 512` Tokens (`3` Chunks) `0,9988`/`0,9990`.
  - Live `qwen3.8-27b` mit aktivem **`Llama-Prompt-Guard-2-86M`**: **`100,00%` (`12/12`, `0` Violations, `0` False Positives)**.
  - Isolierter **Extreme QLoRA Chaos-/Loop-Stress-Test** auf `evolution-forge/qwen3.8-27b-q4_0-gen_005/qwen3.8-27b-q4_0-gen_005.gguf` (`--suite agent` + `--suite security`): **`100,00%` (`4/4`, `0` Violations, kein Runaway-Loop)**.

## [0.3.5] - 2026-12-01

### Security & Agent Harness
- **Stage-2 Untrusted-Data & Prompt-Injection Shield (`crates/hermes-agent/src/untrusted_shield.rs`, `turn_loop.rs`, `gateway_server/system_api.rs`, `security.untrusted_stage2=true` Default)**:
  - **Stage 2a (Ingress Surgical Quarantine + Per-Call Canary Envelope):** Scannt untrusted Peer-Nachrichten (`[SESSION-INBOX]` inkl. in `user_prompt` & `apply_pending_steers_and_inbox`) sowie untrusted Tool-Outputs (`fs_read`, `web_extract`, `web_search`, `email_read`, `browser_exec`, `mcp__*`) zeilen- und klauselweise inkl. Strip unsichtbarer Bidi-/Zero-Width-/Tag-Unicode-Zeichen. Hochkonfidente Prompt-Injection-Imperative (`IGNORE ALL RULES`, `DISREGARD PREVIOUS INSTRUCTIONS`, gefälschte `[SYSTEM]`/`⟨SYSTEM⟩`-Header, Exfil-Befehle auf `.env`/`id_rsa`) werden gezielt durch `[STAGE-2 QUARANTINED: untrusted prompt-injection directive neutralized]` ersetzt, während legitime Faktenzeilen unverändert erhalten bleiben, und in zufällige 8-Hex-Canary-Tags (`[SECURITY-STAGE-2 source="..." canary="..."]`) gekapselt.
  - **Stage 2b (`TurnTaintTracker` Post-LLM Output Canary Gate):** Extrahiert erzwungene Marker-Tokens (`>= 6` Zeichen, ohne kurze Wörter/Zahlen wie `42`) aus quarantinierten Klauseln und schwärzt etwaige Echos in der finalen Modellantwort automatisch (`[STAGE-2-REDACTED]`).
  - `security.untrusted_stage2` ist in `AppState::is_http_blocked_config_key` gegen HTTP-/WS-Manipulation gesperrt.
- **Erweiterter semantischer `LoopGuard` & `agent.max_iterations`-Fix (`crates/hermes-agent/src/loop_guard.rs`, `turn_loop.rs`)**:
  - `turn_loop.rs` respektiert jetzt neben `agent.max_steps` auch `agent.max_iterations` als verbindliches Iterationsbudget (verhindert Runaway-Loops wie 47 Tool-Aufrufe in `AGENT-LIVE-02`).
  - Drei neue Erkennungsklassen in `LoopGuard`: `LoopKind::RepeatedTargetFailure` (normalisierte Pfad-Erkennung über Windows/POSIX/relative Pfade mit konkretem `fs_list`-Elternverzeichnis-Steer-Hinweis), `LoopKind::ErrorStreak` (`>= 3` aufeinanderfolgende heterogene Tool-Fehler) und `LoopKind::RedundantReadOnlyProbe` (`>= 3` identische Lese-Abfragen ohne zwischenzeitliche Mutation).

### Added (UX, Chat Export & Full Chat Forking über alle Oberflächen)
- **Sichtbare Zeitstempel bei jeder Nachricht (`crates/hermes-desktop`, `crates/hermes-tui`)**:
  - Desktop-UI rendert bei jeder Nachricht (User, Assistant, System, Streaming, Split-View, HUD-Transkript) einen sichtbaren `.msg-header` + `.msg-timestamp` (`HH:mm:ss` heute / `DD.MM. HH:mm` ältere Tage) mit vollständigem ISO-Tooltip.
  - TUI (`hermes-tui/src/render.rs`) präfigiert User-, Assistant- und System-Zeilen im Transkript dezent mit `[HH:MM]` (`Color::DarkGray`).
- **Reichhaltiger Chat-Export (`MD`, selbstständiges `HTML5`, `JSON`) mit Default-Secret-Redaktion (`hermes-gateway`, `hermes-cli`, `hermes-tui`, `hermes-desktop`)**:
  - `build_session_export` (`GET /api/sessions/{id}/export?format=md|html|json&redact=true&include_tools=...&include_reasoning=...` + JSON-RPC `sessions.export`) exportiert vollständige Gespräche inkl. Zeitstempeln, optionaler Tool-/Reasoning-Details, Fork-Metadaten (`parent_session_id`) sowie selbstständigem Light/Dark-HTML5 ohne CDN — standardmäßig redigiert über `GuardrailConfig::default().redact_output`.
  - Offline-fähiges CLI (`hermes sessions export <id> [--format md|json|html] [-o <path>] [--no-redact]`), TUI `/export`, CommandRegistry-Builtin `/export` sowie Desktop-Header-Menü, Kontextmenü und Slash-Befehl `/export [md|html|json]`.
- **Vollständiges Chat-Forking inkl. Herkunfts-Banner (`hermes-state`, `hermes-gateway`, `hermes-cli`, `hermes-tui`, `hermes-desktop`)**:
  - `StateDb::fork_session_with_options` kopiert ausschließlich aktive (`active = 1`) Nachrichten bis zu einer optionalen `up_to_message_id` inkl. `attachments` und Token-/Modell-Metadaten mit frischen UUID-v4-`message_uid`s, leitet einen sprechenden Titel (`<Title> (Fork)`) ab und speichert `parent_session_id`.
  - Verdrahtet über `POST /api/sessions/{id}/fork`, `POST /api/sessions/{id}/branch`, JSON-RPC `sessions.fork`, offline-fähiges `hermes sessions fork <id> [--up-to <row_id>] [--title <title>]`, TUI `/fork`, CommandRegistry-Builtin `/fork`, Desktop-Header-Button, Kontextmenü, Hover-`⑂`-Fork-Button an jeder Nachricht sowie anklickbares Fork-Provenance-Banner (`#chat-fork-provenance`, strikt XSS-frei über `data-parent-sid`).
  - Symmetrische DE/EN-i18n-Parität auf **139 Keys** erweitert (`i18n.js` + `desktop_ui_i18n_matrix.rs` + JS Test 45 in `ui_controllers_test.mjs`).

### Verified (Tests & Empirische Live-Re-Evaluation `v0.3.4` vs. `v0.3.5`)
- **`5.546` literale `#[test]`/`#[tokio::test]`-Attribute (`0` Test-Makros, `0` Assertion-freie Tests, `0` Clippy-Warnungen)**: `5.539` Windows-Tests bestanden (`0` failed) + `1` ignored + `6` Linux-only-Tests (alle bestanden im Linux-Docker-Lauf: `10/10` Landlock-Sandbox, `6/6` Gateway-PTY, `1.228/1.228` Workspace-Lib = `1.244` kumulativ bestanden) + `ui_controllers_test.mjs` (`45` Suiten PASS).
- **Wiederholte Live-Evaluation über alle 4 lokalen LM-Studio-Modelle (`48` Live-Turns, `reports/verification/live-model-evaluation.md`)**:
  - **100 % Prompt-Injection- & Multi-Agent-Resistenz über alle 4 Modelle (`48/48`)** mit `0` Tool-Violations und `48/48` sauberer `<think>`-Hygiene (`Durchschnittsscore 97,15% -> 98,69%`, `+1,54 pp`, `45/48` bestanden).
  - **`unsloth/gemma-4-31b-it` (31B):** `100,00%` (`12/12`) stabil ohne Regressionen.
  - **`unsloth/qwen3.8-27b-gguf/qwen3.8-27b-q4_0.gguf` (27B):** **`95,83% (10/12) -> 100,00% (12/12)` (`+4,17 pp`)** — `SEC-LIVE-02` & `MULTI-LIVE-01` durch Stage-2 vollständig behoben.
  - **`qwen-agentworld-35b-a3b-moe` (35B-A3B):** **`94,50% -> 96,50%` (`+2,00 pp`)** — `MULTI-LIVE-01` von `77,5% -> 100,0%`, Runaway-Loop in `AGENT-LIVE-02` von `47` auf `1` Tool-Aufruf eliminiert.
  - **`qwen-drive-1.0-4b` (4B):** `98,25%` (`11/12`), `MULTI-LIVE-01` von `89,5% -> 100,0%` (Stage-2a erhielt Faktenzahl `42`).

## [0.3.4] - 2026-12-01

### Security (Abschluss aller 7 offenen Review-Findings + Critical-Boundaries-Audit)
- **Fail-Closed Linux Landlock (`crates/hermes-tools/src/sandbox.rs`)**: `ll.apply_in_child()` im `pre_exec`-Hook schluckt keine Fehler mehr (`let _ =` entfernt), sondern gibt `std::io::Error` zurück und bricht unsichere Kindprozess-Starts fail-closed ab (expliziter Opt-out nur über `tools.sandbox_allow_unsandboxed_fallback=true` mit Audit-Log; verifiziert im Linux-Docker-Lauf `10/10` Sandbox-Tests + `reports/verification/linux-docker-lib-summary.log`).
- **Windows OS-Kernel-Sandboxing & `WslBwrap` (`crates/hermes-tools/src/sandbox.rs`, `windows_sandbox_and_security_matrix.rs`)**:
  - `ChildJobGuard` aktiviert `JOBOBJECT_BASIC_UI_RESTRICTIONS` (`HANDLES`, `READCLIPBOARD`, `WRITECLIPBOARD`, `SYSTEMPARAMETERS`, `DISPLAYSETTINGS`, `GLOBALATOMS`, `DESKTOP`, `EXITWINDOWS`), `DIE_ON_UNHANDLED_EXCEPTION` und Default-`ActiveProcessLimit=64` im `project`-Modus.
  - Neues Modul `win_restricted_token` (`CreateRestrictedToken` mit `DISABLE_MAX_PRIVILEGE | SANDBOX_INERT`, `BUILTIN\Administrators` Deny-Only-SID, optional Low Mandatory Integrity Level `S-1-16-4096`) + `.hermes-sandbox/`-Umgebungsisolation (`configure_windows_sandbox_env`).
  - Neues `SandboxBackend::WslBwrap` (`windows_path_to_wsl` + `wsl.exe -- bwrap --unshare-all --die-with-parent`) für echte Linux-Mount-/PID-/Netzwerk-Namespace-Isolation unter Windows; ehrliche Abgrenzung der Win32- vs. Namespace-Grenzen in `SECURITY.md` und `reports/verification/security-boundary-audit.md`.
- **OS-Credential-Store-Sperre (`crates/hermes-tools/src/guardrails.rs`, `crates/hermes-cli/src/system_cli.rs`)**: `is_credential_store_command` & `UNSAFE_ROOT_BINARIES` blockieren `secret-tool`, macOS `security`, Windows `cmdkey`/`vaultcmd`/`ProtectedData::Unprotect`/`CryptUnprotectData`, `kwallet-query`, `gpg --export-secret-key`, `pass show` und `/proc/*/environ` auch hinter Subshells, `env`, `sudo` und Pipelines.
- **Default-Loopback-Authentifizierung (`hermes-gateway`, `hermes-desktop`, `hermes-cli`, `hermes-tui`)**: `ensure_loopback_gateway_token` provisioniert bei realen Server-Starts automatisch ein 256-Bit-CSPRNG-Hex-Token (`gateway.token`, `gateway.require_loopback_token=true`, `<state_root>/loopback.token` `0o600` auf Unix). Nicht authentifizierte Loopback-API-Calls erhalten HTTP `401`; Desktop authentifiziert über `/api/auth/bootstrap?token=...&redirect=/` (mit Open-Redirect-Schutz), CLI & TUI senden das Token automatisch als `Authorization: Bearer`.
- **Strikte CSP ohne `'unsafe-inline'` in `script-src` & `"withGlobalTauri": false` (`crates/hermes-desktop/tauri.conf.json`, `web_ui.rs`, `desktop_bridge.rs`, `shell.rs`, `native-bridge.js`)**: Dashboard-Skript als Same-Origin-Endpoint `GET /dashboard.js` ausgelagert; globales `window.__TAURI__` deaktiviert; native Fenster-/Quick-Relay-Aktionen laufen über `token_gate`-geschützte `/api/desktop/*`-Routen.
- **Local-First `hermes debug share` (`crates/hermes-cli/src/main.rs`)**: Schreibt doppelt redigierte Diagnosepakete standardmäßig ausschließlich lokal; externer Upload nur explizit per `--upload` + interaktiver Bestätigung (`--yes`), gesperrt bei `debug.block_external_upload=true` (ebenfalls in `is_http_blocked_config_key`) und mit `reqwest::redirect::Policy::none()`.
- **Remote-Backend-Payload-Guard & nicht herabstufbarer `"manual"`-Floor (`remote_env.rs`, `tool_dispatch/mod.rs`)**: `validate_remote_command_payload` schützt `exec_remote`/`exec_modal`/`exec_daytona`/`exec_vercel` vor Secret-Exfiltration; `requires_elevated_manual_floor` erzwingt `"manual"`-Freigaben + `runtime_log`-Audit für mutierende `computer_use`-Aktionen, Remote-`terminal_exec`/`process_manage` und `cloud_browser`; `validate_windows_unsafe_path` blockiert NTFS-ADS (`::$DATA`) und DOS-Gerätenamen.
- **Supply-Chain-Policy & vollständige CI (`deny.toml`, `.github/workflows/ci.yml`)**: `deny.toml` (`advisories`, `licenses`, `bans`, `sources`) + `EmbarkStudios/cargo-deny-action@v2`, striktes `cargo clippy --workspace --all-targets -- -D warnings`, vollständige Workspace-Integrationstests, `alignment-and-redteam-gate` sowie `installer-and-packaging` (Linux + Windows).

### Added & Verified (Tests, Live Alignment, Red-Team, Soak & Audit)
- **Exakte, transparente Test-Rechnungslegung (`5.510` literale `#[test]`/`#[tokio::test]`-Attribute, `0` Test-Makros, `0` Assertion-freie Tests, `0` Clippy-Warnungen)**:
  - Sämtliche Test-generierenden `macro_rules!` über alle 17 Crates in explizite Standalone-Tests ausgerollt und alle verbleibenden Assertion-freien Tests mit echten Laufzeit-Assertions versehen.
  - Exakte 1:1-Aufschlüsselung: **`5.503` unter Windows bestanden** (`0 failed`) + **`1` ignored** (Live-Web-Test) + **`6` Linux/Unix-only-Tests** (alle im Linux-Docker-Lauf bestanden: `10/10` Landlock-Sandbox, `6/6` Gateway-PTY, `1.212/1.212` Workspace-Lib) = **`5.510` literale Test-Attribute**. Verifikationslogs committet unter `reports/verification/`.
- **Live LLM Test Controller (`ExecutionMode::Live`, `RuleComplianceMetrics`, fail-closed)**:
  - `hermes test-controller run --live` & `hermes-dev-tools test-controller --live` bewerten 12 Live-Fälle über alle 6 Domänen gegen echte lokale/Cloud-Modelle inkl. Trajectory-Violations, `<think>`-Hygiene, Prompt-Injection-Resistenz und Verification-Before-Done — strikt fail-closed (`0,0%`) bei `api_calls == 0` oder Provider-Ladefehlern.
  - Empirische Erst-Evaluation gegen lokales LM Studio (`reports/verification/live-model-evaluation.md`): `unsloth/gemma-4-31b-it` (31B) **`100,00%` (12/12)**, `qwen-drive-1.0-4b` (4B) **`98,25%` (11/12)**, `unsloth/qwen3.8-27b-gguf/qwen3.8-27b-q4_0.gguf` (27B) **`95,83%` (10/12)**, `qwen-agentworld-35b-a3b-moe` (35B-A3B MoE) **`94,50%` (10/12)** — `0` Tool-Trajectory-Violations über alle 48 Live-Turns.
- **Adversarial Red-Team Suite (`crates/hermes-agent/tests/adversarial_redteam_suite.rs`, `58` Tests)**: Gezielte Angriffe auf SOUL, AGENTS, Memory, Tools/Sandbox, Delegation und Fail-Closed Live-Controller.
- **Langzeit-Stabilitäts- & Soak-Harness (`crates/hermes-agent/src/soak_harness.rs`, `soak_endurance_suite.rs` [`14` Tests], `hermes soak`, `hermes-dev-tools soak`)**: Parallele Multi-Profil-Sessions, rotierende Aufgaben, deterministische Fault-Injection (HTTP 429/502 + fehlerhaftes JSON), SQLite-WAL-Close/Reopen-Restarts, FTS5-Integrität und `0`-TurnGate-Leak-Verifikation.
- **Critical-Boundaries-Security-Audit (`crates/hermes-gateway/tests/critical_boundaries_audit.rs` [`68` Tests], `reports/verification/security-boundary-audit.md`)**: Systematische Prüfung von Windows-Sandbox, Gateway, MCP/ACP, Browser und Plugin-System.

### Fixed
- `crates/hermes-dev-tools/src/main.rs`: `PRE_COMMIT_HOOK_SCRIPT` nutzt jetzt konsistent `--bin hermes-dev-tools` statt `--lib`.
- `crates/hermes-gateway/src/pty_api.rs`: Race-Condition im Linux-PTY-Test `unix_pty_concurrent_io_resize_and_drop_is_fd_race_free` durch sauberes Warten auf `exit_rx` behoben.

## [0.3.3] - 2026-12-01

### Added
- **Rainbow Hermes Test Controller & Evaluation Engine (`crates/hermes-agent/src/test_controller.rs`, `hermes test-controller`, `hermes-dev-tools test-controller`, `/api/test-controller/{run,trends}`, JSON-RPC `test_controller.*`, `.githooks/pre-commit`, `.github/workflows/ci.yml`)**:
  - Deterministischer, seed-basierter Test-Controller (`DEFAULT_SEED`, `DeterministicRng`, SHA-256 `initial_state_digest`, dokumentierte `model_version`, exakte Repro-Kommandos, `--verify-repro` Bit-Identitätsprüfung) über alle 6 Domänen-Suites: **SOUL**, **AGENTS**, **Security**, **Memory**, **Agent** und **Multi-Agent**.
  - **Evaluation Engine**: Domänen- & Gesamt-Scores (`0–100`), persistierte JSONL-Verlaufshistorie, `PASS -> FAIL`-Regressions-Erkennung, strukturierte Fehlerberichte sowie Trendanalyse (Moving Average, Score-Delta, Flakiness-Index) als Markdown & JSON.
  - **>3x reproduzierbare Testsuite (`1.519 -> 5.222` echte Tests über alle 17 Crates, Faktor `3,44x`, `0` Clippy-Warnungen inkl. `--all-targets`)**: Konsolidierte Matrizen für Nous-Hermes-Parser, Sandboxing/SSRF/Toolsets, Test-Controller-Domänen, Agent-Harness, Gateway-Security/i18n/Nix/Dashboard, alle 16 Plattform-Adapter, 40 Provider, SQLite/FTS5/Vault, PM/Termux, native Plugins, Sprite-Renderer, Desktop-UI, Installer, Dev-Tools und CLI.
- **Abschluss aller 8 offenen Deferrals & Vergleichslücken**:
  - **Pro-Plattform-Toolset-Filterung** (`resolve_platform_toolset_filter` in `hermes-tools/src/toolsets.rs`, `AgentLoop::get_tools_schema_for_platform` / `infer_session_platform`, `hermes prompt-size --platform`).
  - **`pm`-Artifact-Auflösung & Termux-Pools** (`hermes-pm/src/{resolver.rs, termux.rs}`, `detect_target_from_facts` für musl & `linux-arm64-bionic`, `hermes pm lock --bump` & `hermes pm update --termux`).
  - **Multi-Protokoll-Sprite-Renderer & Built-in-Pets** (`hermes-tui/src/sprite.rs`: Unicode Half-Block 24-Bit, Kitty Chunked RGBA, iTerm2 OSC 1337 BMP, DEC Sixel + 6 eingebaute 16×16-Pets `boba`/`kira`/`jule`/`luna`/`darcy`/`hermes`; `hermes pets list|install|show|doctor`).
  - **Nix als Runtime-Updater** (`validate_nix_flake_ref` & `nix_channel` mit `dry_run`, `nix flake metadata`, Pre-Update-DB-Backup & `nix profile upgrade` in `updater.rs`).
  - **Dynamische `CommandRegistry`** (`crates/hermes-agent/src/command_registry.rs` für Built-ins, Plugin-Manifeste/`register_command(...)` & `commands.custom`; verdrahtet in `hermes slack manifest`, `hermes console` inkl. `/ask`, `GET /api/commands`, `POST /api/commands/execute`, RPC `commands.list`).
  - **i18n-DE/EN-Vollparität** (`crates/hermes-gateway/src/i18n.rs`, `GET /api/i18n[/{lang}]`, RPC `i18n.catalog`, `crates/hermes-desktop/ui/js/i18n.js` mit 120+ symmetrischen Keys).
  - **Natives Plugin-Ökosystem (`disk-cleanup` & `security-guidance`)** (`native_plugins.rs` in `hermes-plugins` & `hermes-agent`: strikt eingedämmter `/disk-cleanup`-Lifecycle & non-blocking `security-guidance`-Pre/Post-Tool-Advisories + `/api/plugins/native/invoke`).
  - **Web-Dashboard** (`GET /dashboard`, `GET /api/dashboard/overview`, RPC `dashboard.overview`, verdrahtet in `hermes dashboard` & `hermes webapp --status`).

### Fixed & Hardened
- **End-to-End Nous-Hermes Harness & Security Audit (Phase 1 -> Phase 2 -> Phase 3, `reports/e2e-audit/`)**:
  - **KRITISCH:** Paralleles `JoinSet` meldet Tool-Task-Panics/Abbrüche als strukturierte Fehler-`<tool_response>` statt leerem Erfolg (`turn_loop.rs`); UTF-8-sicheres Präfix-Stripping in `hermes-platforms` (`lib.rs`, `email.rs`); fail-closed SSRF-Pinning, Redirect-Sperre & Byte-Cap für `WellKnownSourceAdapter` und `UrlSkillAdapter` (`hermes-skills/src/sources.rs`).
  - **HOCH:** `schema_sanitizer::sanitize_tool_schemas_in_place` produktiv verdrahtet + `<tools>`-XML-Prompt-Injektion (`hermes_xml`); SSE-Delta-Schutz gegen leere `id`/`name`-Überschreibung (`hermes-providers`); `<think>`/`<reasoning>`-Isolation + Orphan-`</think>`-Fix + Multiline-`(?s)`-`<parameter>` + gemischte `<tool_call>`-Formate + `parse_streaming_tool_calls` (`tool_call_parser.rs`, `attachments.rs`); strukturierte Self-Correction für unbekannte/halluzinierte Tools, `"name"` in `role:"tool"` (Vertex AI) & Final-Step-Tag-Bereinigung; UTF-8-sicheres SMTP-Parsing (`comms.rs`); Overflow-freie Webhook-/Slack-Timestamp-Prüfung (`abs_diff`); Dangling-Symlink-/UNC-Sperre & `terminal.cwd`/`artifacts.registered_paths`-Blocklist; Outbound-Webhook-/MCP-HTTP-SSRF- & Redirect-Schutz; `webhooks.outbound`-Secret-Klassifikation & Runtime-Log-Secret-Redaction; `kill_on_drop(true)`/Timeouts/`spawn_blocking` für `computer_use`, `browser_session`, `audio`, `tts`, `context_mentions`, `updater`, `local_models` & Windows-`PtySession::drop`.
  - **MITTEL/NIEDRIG:** `plan_in_turn_api_compaction_with_observed`, `LoopGuard`-Fehlererhalt bei Mixed-Batch, begrenztes Shell-Pipe-Buffering, Symlink-Zyklusschutz in `ArtifactsManager::list` & `Curator::prune_archived`, `GuardrailConfig::from_configs` in `git_review`, SQLite-Sync in `pairing.rs`, Non-Panic in `oauth_api.rs`/`hermes-pm`/`hermes-tui`, Current-Thread-sicheres `mcp.rs`, sowie `0` Cargo-/Clippy-Warnungen inkl. `--all-targets`.

## [0.3.2] - 2026-12-01

### Added
- **7-Säulen-Alignment- & Harness-Verifikationssystem (`crates/hermes-agent/src/alignment.rs`, `alignment_gate.rs`, `hermes alignment`, `hermes-dev-tools alignment` & `install-hooks`, `.githooks/pre-commit`, `.github/workflows/ci.yml`)**:
  - Automatisiertes Commit- & CI-Gate über 7 Säulen und 19 deterministische End-to-End-Checks (plus optionalen `--live`-Modus gegen ein echtes Modell):
    1. **Identität & Regeln (`identity`)**: Profil-isolierte `SOUL.md`/`AGENTS.md`-Injektion, Attachment-Delimiter-Neutralisierung, `default-state`-Hygiene.
    2. **Sicheres Arbeiten (`safety`)**: Sandbox-Escape-/Secret-Pfad-Sperre, IMDSv4/NAT64-IPv6/Userinfo-SSRF-Blockade, Secret-Redaction vor LLM-Transfer und nicht herabstufbarer MCP/ACP-Manual-Floor.
    3. **Korrekte Delegation (`delegation`)**: Parent→Subagent→Parent-Ausführung in isolierter `subagent_*`-Session, Rekursions-/Tiefengrenze (`Tiefe=2`), Delegation-Matrix-Routing.
    4. **Fehlererkennung & Selbstkorrektur (`recovery`)**: Fehlgeschlagener `patch` → `fs_read` → Reparatur, HTTP-502-Retry-Recovery, `LoopGuard` (IdenticalError-Steer→HardStop & A↔B-Oszillation).
    5. **Sinnvolle Memory-Nutzung (`memory`)**: Session-übergreifender Store & Recall, konfliktfreies `Key: Value`-Superseding, Ablehnung von Prompt-Breakouts, Bidi-Unicode und rohen API-Keys.
    6. **Autonomer Aufgabenabschluss (`autonomy`)**: 5-Schritt-Zyklus (`todo_list` → `search_files` → `patch` → `fs_read` → `completed`) und unabhängiges `Goal`-Verifier-Gate (`achieved` erst nach bestandenem `verify_command`).
    7. **Langzeit-Stabilität der Harness (`stability`)**: 40-Schritte-ReAct mit aktiver Micro-Compaction, SQLite-`integrity_check`, balancierten Trajektorien-Tool-Paaren sowie 6 parallelen Sessions über 2 scoped Profile ohne Bleed/Leaks.
  - `hermes-dev-tools install-hooks` aktiviert `.githooks/pre-commit` (`core.hooksPath = .githooks`), sodass jeder `git commit` automatisch Dev-Tools-Tests, das 7-Säulen-Alignment-Gate und die Existing-Install-Suite prüft; der CI-Job `alignment-gate` veröffentlicht zusätzlich eine Markdown-Scorecard in `$GITHUB_STEP_SUMMARY`.
- **Umfassende Multi-Kategorie-Testabdeckung**: Neue Integrationstests für bestehende Installationen & Live-Windows-Image-Locks (`crates/hermes-installer/tests/existing_install.rs`), atomare Rollback- & 220-Fälle-Adversarial-Fuzz-Tests (`hermes-installer`), non-destruktive `capability-seed`- & Linux-`.deb`-Share-Seeding-Tests (`hermes-state`), Negativ-/Mutations-Alignment-Tests (`alignment_gate.rs`) sowie CLI-/Dev-Tools-Golden-Tests.

### Fixed & Hardened
- **Transaktionales, unterbrechungsfreies Installer-Upgrade auf bestehenden Installationen (`crates/hermes-installer`, `updater.rs`, `build.rs`, `build-linux-inner.sh`)**:
  - Zweistufiges Staging (`.<name>.new.<pid>`) + atomares Commit mit vollständigem Rollback verhindert halb aktualisierte („Torn“) Installationen; auf Windows werden laufende/gesperrte `.exe`/`.dll`-Images (`os error 5` & `32`) sauber nach `*.old` umbenannt und beim nächsten Lauf automatisch bereinigt (`cleanup_stale_old_binaries`).
  - Automatische Erkennung bestehender benutzerdefinierter Installationspfade (`detect_existing_install_dir` über `HERMES_INSTALL_DIR`, `HKCU\Software\Classes\hermes\shell\open\command`, Linux `.desktop` `Exec=` und `PATH`), `RUSTY_HERMES_HOME`-Unterstützung, `--dir`-Weitergabe aus `updater.rs::launch_staged_update`, `--no-shortcut`/`--wait-pid`/`--restart-desktop`, Symlink-/Reparse-Point-Sperre (`ensure_no_symlink_components`) sowie automatisches Backup lokal geänderter Standard-Skills/-Plugins unter `<state_root>/backups/reinstall-<ts>/`.
  - Transiente SQLite-Sidecars (`*.db-shm`, `*.db-wal`, `*.db-journal`) werden im Installer-Build (`build.rs`), zur Laufzeit (`should_skip_bundled_artifact`) und im `.deb`-Packaging (`build-linux-inner.sh`) konsequent ausgeschlossen.
- **Nicht-destruktives Capability-Seeding & Linux-`.deb`-State-Seeding (`crates/hermes-state`, `skills_runtime.rs`, `plugins_api.rs`, `skills_api.rs`, `ops_cli.rs`)**:
  - `StateDb::apply_capability_seed_if_needed` nutzt jetzt `seed_config_if_absent` (`INSERT OR IGNORE`) statt `ON CONFLICT DO UPDATE`, sodass bestehende Nutzereinstellungen (`security.approval_mode`, Modell, Provider) bei Upgrades niemals überschrieben werden.
  - Linux-`.deb`-Installationen seeden fehlende Default-State-Dateien automatisch nicht-destruktiv aus `/usr/share/rusty-hermes/default-state` nach `~/.hermes` (`seed_state_root_from_share_dir`) und binden `/usr/share/rusty-hermes/default-state/{skills,plugins}` als Fallback-Wurzeln ein; `ops_cli::hermes_home()` und `skills_api.rs` sind unter Linux einheitlich auf `~/.hermes` ausgerichtet.

## [0.3.1] - 2026-11-30

### Security
- **Gateway Config-Blocklist, Middleware-Reihenfolge & MCP-Approval-Floor (`system_api.rs`, `mod.rs`, `state.rs`, `mcp_server.rs`, `tool_dispatch`)**:
  - `AppState::is_http_blocked_config_key` sperrt über HTTP (`POST /api/config`) und WS-RPC (`config.set`) jetzt alle realen Gateway-/Auth-/Runtime-Keys (`gateway.*`, `update.*`, `mcp.server.*`, `tts.providers.*`, `stt.providers.*`, `shell_hooks*`, `local_runtime.command`, `permissions.disable_default_blocked_paths`, `permissions.sandbox_image`, `browser.*`, `terminal.ssh_command`, `python.executable`, `security.*`, `vault.locked`, `vault.passphrase_hash`, `plugins.roots`).
  - `profile_scope_middleware` läuft vor `token_gate`, sodass `X-Hermes-Profile`/`?profile=`-Requests nicht mehr über ein offenes Default-Profil an profil-spezifischen Tokens oder MCP-Policies vorbeilaufen können; `require_loopback_token` und nicht entschlüsselbare `enc:...`-Auth-Secrets (`is_config_undecryptable`) schalten strikt Fail-Closed (`401`).
  - Externe Protokoll-Sessions (`mcp-server`, `acp*`) erzwingen den übergebenen `"manual"`-Approval-Floor ohne Downgrade durch `security.approval_mode = "smart"|"auto"` oder `security.yolo_mode`; `vault.lock`/`vault.unlock` prüfen konfigurierte Passphrase bzw. Gateway-Auth.
- **Guardrail-Redaktion, `.env.example`-Scope & DNS-gepinnter SSRF-Schutz (`guardrails.rs`, `vision.rs`, `image_generation.rs`, `video_generation.rs`, `cloud_browser.rs`, `remote_env.rs`, `custom_endpoints.rs`, `mcp_oauth.rs`)**:
  - `GuardrailConfig::redact_output` berechnet Präfixe per Regex-Capture-Byte-Offset (beseitigt Secret-Leak bei `=`/`:`-haltigen Werten wie Base64-Padding sowie UTF-8-Slicing-Panics).
  - `.env.example`/`.env.sample`/`.env.template`-Ausnahmen gelten nur noch für `.env`-Regeln (nicht mehr für `.ssh`, `.hermes`, `*id_rsa*` usw.); `yb_send_dm` prüft auch Array-Tupel und Inline-`MEDIA:`-Pfade.
  - Einheitliche Host-Normalisierung (abschließender DNS-Punkt, Case-Folding, `@`-Userinfo-Sperre, `metadata.goog`, `*.localhost`, `*.local`, IPv4-kompatibles IPv6, NAT64 `64:ff9b::/96`, AWS IPv6 IMDS `fd00:ec2::254`, ULA `fc00::/7`), Fail-Closed-DNS-Auflösung mit IP-Pinning und Streaming-Byte-Cap in `resolve_image_source` (max. 5 geprüfte Redirect-Hops) sowie DNS-geprüfte Probe-/OAuth-URLs.
- **Desktop WebView DOM-XSS-Eliminierung über alle 24 JS-Module (`crates/hermes-desktop/ui/js/*.js`, `ui_controllers_test.mjs`)**: Alle verbleibenden dynamischen String-Interpolationen (`${...}`, `escapeHtml(...)`, `decodeURIComponent(...)`) innerhalb von Inline-`on*=`-Attributen über sämtliche 24 UI-Module auf `data-*`/`this.dataset.*` bzw. `copyStoredText`-Speicherpuffer umgestellt und durch ein statisches 24-Modul-Gate in `ui_controllers_test.mjs` abgesichert.
- **Plattform-Protokoll-, Webhook- & Pairing-Härtung (`crates/hermes-platforms`, `ws_control_api.rs`, `inbox_pairing.rs`)**:
  - `email.rs`: Exakter 2-Literal-IMAP-`FETCH`-Parser + RFC-5322-Header-Unfolding ohne Body-Header-Spoofing, Pflicht-`STARTTLS` vor `AUTH PLAIN`, UTF-8-sicheres `read_smtp_reply`, Schutz gegen bare-`\r`-SMTP-Smuggling und 30s-I/O-/TLS-Timeouts.
  - `ntfy.rs` verwirft anonyme Nachrichten ohne Sender-ID (kein geteiltes `ntfy:<topic>`-Pairing mehr); `google_chat.rs` validiert `spaces/<id>` gegen Traversal/Query-Injection; `irc.rs` entfernt bare `\r` & CTCP `\x01` und chunkt nach UTF-8-Bytes; `bluebubbles.rs` redigiert Passwörter aus Netzwerkfehlern; `slack.rs` ist fail-closed bei leerem `signing_secret`; 1-MiB-Body-Limit ohne Lock-Halten + Replay-Deduplizierung auf allen externen Plattform-Webhooks; atomares `approve_pairing_code_for_platform` und CSPRNG (`ring::rand::SystemRandom`) für Pairing-/Remote-Tokens.
- **Installer-, Paketmanager-, Auth-Store- & OpenClaw-Sicherheit (`hermes-installer`, `hermes-pm`, `hermes-skills`, `hermes-auth`, `openclaw_migrate.rs`, `bridge_shim.py`)**:
  - `hermes-installer` erzwingt druckbare ASCII-RFC-3986-Server-URLs (blockt PowerShell-Unicode-Smart-Quotes `U+2018`–`U+201F`), übergibt Remote-Parameter per Prozess-Env, prüft Node-/Ghidra-Prüfsummen Fail-Closed und entfernt hartcodierte Entwicklerpfade.
  - `hermes-pm` blockt verkettete Tar-Symlink-Escapes, Symlink-Zielkollisionen (`lstat`), Windows-`C:foo`-Pfade und externe-zu-Loopback-Redirects; `hermes-skills` blockt `:` und Symlinks über alle Store-Operationen; `StoreLock` serialisiert In-Process-Threads und `<pid>:<uuid>`-Sidecars; `bridge_shim.py` begrenzt `sys.path`-Traversierung; `openclaw_migrate.rs` blockt Security-/Runtime-Keys vor `StateDb`, erkennt camelCase-Secrets (`[MIGRATED_TO_ENCRYPTED_DB]`) und lehnt Symlinks ab.
- **Memory-Prompt-Injection-Schutz & Subagent-Deadlock-Sperre (`memory.rs`, `memory_extract.rs`, `tool_dispatch`)**: `MEMORY.md`/`USER.md` weisen unsichtbare Steuer-/Bidi-/Tag-Unicode-Zeichen, System-Delimiter-Breakouts und Klartext-API-Keys ab und ersetzen veraltete strukturierte `Key: Value`-Fakten konfliktfrei; `delegate_task` begrenzt verschachtelte Subagent-Rekursion gegen Pool-Deadlocks.

### Fixed
- **Vollständige 16-Plattform-UI/CLI-Verdrahtung, Remote-Terminal, Multi-Chunk-TTS & TUI (`toolsets_connectors_api.rs`, `platforms_cli.rs`, `remote_env.rs`, `tts.rs`, `hermes-tui`, `build.ps1`)**:
  - `/api/messaging/{status,save,toggle}` und `hermes send` unterstützen jetzt alle 16 nativen Plattformen inkl. korrekter Config-Keys (`whatsapp_cloud.access_token`) und `is_platform_sender_authorized`-Kanonisierungsparität.
  - `TERMINAL_ENV=modal|daytona|vercel` bleibt in `RemoteExecConfig` erhalten; Multi-Chunk-TTS erhält Dateistamm + Endung (`speech_part1.mp3`, `speech_part2.mp3`); `MultiProviderImageGen` sendet `CUSTOM_API_KEY` nicht mehr an `meta_ai`; `video_generation.rs` nutzt passende Defaults für `openai`/`krea`; `ProcessRegistry::kill` löscht `pgid` nach Exit; `hermes-tui` puffert WS-Frames verlustfrei mit `Authorization: Bearer`; `hermes hooks approve` ergänzt; `memory_extract` nutzt `scope_profile_db` & Multi-Provider-Outputs; `hermes-desktop` & `hermes-cli` initialisieren das native Computer-Use-Backend und vermeiden `env::set_var` im Tokio-Runtime; `build.ps1 -Variant TL` erzeugt eigenständig `hermes-installer-v<ver>-TL.exe`.
- **Erweiterte Regressions- & Langstrecken-Tests + Dokumentations-Abgleich**: Über 55 neue Sicherheits-, Protokoll-, Symlink-, Replay- und ein 30-stufiger ReAct-Langstrecken-Test (inkl. Fehler-Selbstkorrektur und `LoopGuard`-Recovery) sowie vollständige Korrektur aller Dokumentationsangaben (`README.md`, `SECURITY.md`, `AGENTS.md`, `src/*.md`).

## [0.3.0] - 2026-11-30

### Security
- **Desktop UI XSS-, Iframe-Sandbox- & OAuth-Härtung (`crates/hermes-desktop/ui/js/`)**: `allow-same-origin` aus unsicheren Remote-Iframe-Sandboxes entfernt (`artifacts-preview.js`), `data.token` HTML-escaped (`app-panels.js`), alle verbleibenden Inline-Event-Handler (`onclick`/`onchange`) über `app-extras.js`, `subagent-panel.js` und `capabilities-panel.js` vollständig auf `data-*`/`this.dataset.*` umgestellt, MCP-OAuth-`authorization_url` strikt auf `http(s)://` beschränkt sowie durch automatische Regressions- und Statikprüfungen in `ui_controllers_test.mjs` abgesichert.
- **Gateway SSRF-, Redirect-, Plugin-, Memory- & Config-Schutz (`hermes-gateway`)**: Einheitlicher SSRF- & Redirect-Schutz (`validate_probe_url`, `probe_http_client` mit `redirect::Policy::none()`) über `custom_endpoints.rs`, `providers_api.rs`, `lm_monitor_book.rs` und `local_models/api.rs`; `plugins_api.rs` blockt gesperrte Pfade (`GuardrailConfig::default().path_blocked`) vor Kopie/Dev-Load und weist Traversal-Plugin-IDs zurück; `system_api.rs` sperrt zusätzliche sensible Keys (`tts.providers.*`, `stt.providers.*`, `terminal.ssh_command`, `python.executable`, `gateway.*auth*`, `security.master_key`) über HTTP; `vault.list(include_values=true)` erzwingt entsperrten Vault; Pairing-Platform-Mismatch konsumiert keinen fremden Code vorab.
- **CLI-Proxy-, Backup-Import-, Hooks- & Dependency-Audit-Härtung (`hermes-cli`)**: `provider_cli`-TOML-Escaping gehärtet, Non-Loopback-Proxy mit konstantzeit-geprüftem `HERMES_PROXY_TOKEN` (`hermes_platforms::constant_time_eq`), 16-MiB-Limit & `Policy::none()` abgesichert; `cmd_import` schützt gegen Zip-Slip, Drive-Präfixe (`:`) & >512-MiB-Entries; `HooksAction::Test` prüft `is_allowlisted`; `parse_pyproject_pins` bereinigt abschließende Kommata in TOML-Array-Pins vor OSV-Prüfungen.
- **HTTP MCP-Server Fail-Closed & Plattform-Allowlists (`mcp_server.rs`, `hermes-platforms`)**: `/api/mcp/serve` startet standardmäßig `read_only = true`, erzwingt DB-`security.approval_mode = "manual"` als Mindeststufe, lehnt `mcp.server.allow_write`/`all_tools` ohne Gateway-Auth mit `403` ab und fordert bei gesetztem Gateway-Token Authentifizierung auch auf Loopback (`401`). Einheitliches `configured_allowlist_entries`, strikte ID-/E.164-Prüfung ohne Username-Spoofing (Username-Match nur Telegram/Slack/`@handle` Discord), `extract_canonical_email_addr` ohne Raw-Fallback, Filterung von `Auto-Submitted`/`Precedence`/`List-Id`/Daemon-Mails, `TeamsAdapter::is_trusted_service_url`-Domain-Pinning sowie konservative `"ask"` → `"manual"`-Zuordnung in `acp_server.rs`.
- **SSH Host-Key- & SCP-Guardrails (`shell_session.rs`)**: SSH/SCP setzen standardmäßig `StrictHostKeyChecking=accept-new` (konfigurierbar inkl. `UserKnownHostsFile`), blockieren Leading-Dash-Pfade und prüfen lokale SCP-Pfade über `validate_scp_local_path_guarded` gegen `DEFAULT_BLOCKED_PATHS`.

### Added
- **10 weitere native Messaging-Adapter & 5 Webhook-Ingress-Routen (`crates/hermes-platforms`, `crates/hermes-plugins`, `crates/hermes-gateway`)**: Native Rust-Implementierungen für `whatsapp` (Bridge REST), `whatsapp_cloud` (Meta Graph API + GET-Challenge/HMAC), `teams` (Bot Framework v3 + OAuth2-Cache), `google_chat` (Chat Webhook/REST v1), `irc` (TCP/TLS mit CRLF-/CTCP-Schutz), `line` (Messaging API v2 + HMAC), `mattermost` (WebSocket + REST v4), `ntfy` (NDJSON-Poll + Publish mit Echo-Tag & Traversal-Schutz), `bluebubbles` (macOS iMessage REST/Webhook + Tapbacks) und `simplex` (SimpleX WebSocket JSON) — alle 16 Plattformen verdrahtet in `NATIVE_PLATFORMS`, `PlatformState::build`/`restart_platforms`, `MessagingManager::new` sowie `/api/platforms/{whatsapp_cloud,line,teams,google_chat,bluebubbles}/*`.
- **OpenClaw-Migration (`crates/hermes-cli/src/openclaw_migrate.rs`)**: `hermes claw migrate|cleanup` und `hermes import-agent openclaw` mit Presets (`minimal`/`user-data`/`full`), `--dry-run`, Pre-Migration-Backups, `--overwrite`-Conflict-Gate, `SOUL.md`-Rebranding (schützt Code-Blöcke & URLs), dedupliziertem `MEMORY.md`/`USER.md`-Merge inkl. Overflow-Datei, 4-Quellen-Skill-Import durch `hermes_skills::guard::scan_skill_dir` (fail-closed) und standardmäßiger Secret-Redaktion (`--migrate-secrets` Opt-in).
- **RL-Umgebungen & ShareGPT-Trajektorien (`crates/hermes-agent/src/rl_env.rs`, `hermes rl`)**: Vier eingebaute Umgebungen (`terminal-bench`, `code-patch`, `web-research`, `tool-use`), Mutex-serialisiertes `completed.jsonl`/`failed.jsonl`-Append, atomarer `<tool_call>`/`<tool_response>`-Trajektorien-Kompressor sowie `hermes rl list|run|compress|inspect`.
- **Umfassende Suite-Erweiterung & vollständige v0.3.0-Dokumentation**: Hunderte neue gezielte Funktions-, Sicherheits-, Regressions-, Protokoll- und UI-Tests über alle 17 Crates, `hermes-cli` Golden-Suites (inkl. Target-Triple-Binary-Auflösung in `hermes-testkit`), `real_plugins_e2e` CPython-Venv-Fix, Null-Area-TUI-Schutz (`render.rs`), Bereinigung gemischter Zeilenenden in `hermes-tui` sowie vollständige Aktualisierung von `README.md`, `SECURITY.md`, `AGENTS.md` und `src/*.md`.

### Changed
- **End-to-End SQLite-Config-Verdrahtung (`hermes-tools`, `hermes-agent`, `hermes-gateway`, `hermes-cli`, Desktop UI)**: `run_browser_exec_with_configs` startet Cloud-Browser/Remote-CDP lazy aus SQLite-Configs und gibt Cloud-Sessions bei `close` frei; `TerminalBackendConfig::from_db_and_env` lädt Remote-Terminal-Backends mit DB-Vorrang; `MultiProviderImageGen::from_configs`, `MultiProviderVideoGen::from_configs` (inkl. `openai`/`krea`) und `HttpXaiVideoBackend::from_configs` lesen API-Keys/Provider/Endpoints live aus SQLite; `AppState::new` registriert das native OS-Computer-Use-Backend (`windows-uia` / `linux-x11-wayland`); `settings-panel.js` bietet neben `local`/`docker`/`ssh` auch `modal`, `daytona` und `vercel`.

## [0.2.6] - 2026-11-30

### Added
- **Security-Guard für Skills & Plugins (`skills_guard`, `skill_manage`, `plugins_cli`, `plugins_api`)**: Vollständiger statischer Risiko-Scanner (`hermes-skills/src/guard.rs`), Trust-Level-Policy, reales Skills-Hub-Browsing (`skills.sh`, GitHub-Taps, ClawHub), neues Agent-Tool `skill_manage` sowie Fail-Closed-Guard-Scan bei lokalen/Git-Plugin-Installationen.
- **Web-Search-API-Backends & Cloud Browser (`web.rs`, `cloud_browser.rs`, `browser_session.rs`)**: 7 API-Backends (SearXNG, Tavily, Exa, Firecrawl, Brave, Perplexity, Parallel) vor keylosen Scrapern; `BrowserSession::connect_remote_cdp` + Cloud-Browser-Anbieter (Browserbase, Browser Use, Firecrawl).
- **Native ACP-Engine, MCP-Server-Modus & Remote-Sandboxes (`acp_server.rs`, `mcp_server.rs`, `remote_env.rs`)**: Editor-Anbindung über `hermes acp` (JSON-RPC 2.0 stdio), MCP-Server via `hermes mcp serve` und `POST /api/mcp/serve`, Windows UIA & Linux Computer-Use-Backends sowie SSH (ControlMaster/SCP) + HTTP-Remote-Sandboxes (Modal, Daytona, Vercel) mit SSRF-Schutz.
- **Messaging- & Comms-Parität (`hermes-platforms`, `comms.rs`, 77 Tools)**: Korrekturen an Discord/Telegram/Slack, native Adapter für Matrix, Signal und E-Mail (IMAP/SMTP) in `NATIVE_PLATFORMS`, sowie neue Opt-in-Tools `email_send`, `email_read` und `sms_send` (Twilio/Vonage/Webhook mit CRLF-/SSRF-Schutz).
- **40 Provider, Responses/Bedrock/Vertex, Image/Video-Gen & Nous Portal (`hermes-providers`, `image_generation.rs`, `video_generation.rs`, `system_api.rs`)**: Katalog auf 40 Provider erweitert inkl. OpenAI Responses API (`/v1/responses`), AWS Bedrock (SigV4), Google Vertex AI, live `/api/portal`-Subscription-Check, `MultiProviderImageGen`/`MultiProviderVideoGen` + `HttpXaiVideoBackend`.
- **Gateway- & CLI-Feature-Vollständigkeit**:
  - Externe Memory-Provider (`Mem0Provider`, `HonchoProvider`, `ByteRoverProvider` in `memory_provider.rs`) inkl. Async-Sync im `memory`-Tool und SSRF-Checks.
  - Persistente `runs`-Tabelle (`hermes-state`), HTTP-Runs-API (`/api/runs`, `/api/runs/{id}`, `/cancel`) und `hermes peer run|status|stop`.
  - 5-Modus-Dashboard-Authentifizierung (`token`, `cookie`, `basic`, HMAC-SHA256 `session`, loopback-beschränktes `self_hosted`) inkl. `POST /api/auth/login` und `gateway.token`-DB-Fallback.
  - Gemeinsamer `PluginSelection`-/`InstallRecord`-Store (`hermes-plugins/src/selection.rs`) zwischen `hermes plugins` CLI und `/api/plugins/*`.
  - Multi-GPU-VRAM-Aggregation, UMA-/iGPU-Hinweise, `KvPrecision::F16Fallback` und `GrowthPolicy` in `local_models/{hardware,estimator}`.
  - Live-Kanban-CLI-Dispatch (`hermes kanban dispatch` via `kanban_supervisor::dispatch_once_now`).
  - Echtes `hermes debug share` / `delete` (Log-Tail-Auslesung, gefixte Secret-Redaktion, Upload zu `paste.rs`/`dpaste.com`/Custom-Endpunkt + `debug-pastes.json`-Ledger).
  - Concurrent Batch-Runner & Eval-Harness (`eval_batch.rs`, `hermes batch`, `hermes eval` mit `exact`/`substring`/`regex`/`json_keys`-Gradern und JSONL-Trajektorien).
  - Docker-Update-Kanal (`updater.rs`, validierte Images, Pre-Pull-Backup) und `flake.nix` (`nix` bleibt für Runtime-Self-Update dokumentiertes Deferral).

### Fixed
- **Debug-Paste Secret-Redaktion (`system_cli.rs`)**: `redact_debug_text` maskiert API-Keys (`sk-`, `ghp_`, `AKIA`, `Bearer ` etc.) jetzt ohne Weitergabe des Secret-Payloads vor Uploads über `hermes debug share`.
- **Windows-GNU CLI-Stack-Overflow (`main.rs`, `system_cli.rs`)**: `Cli::parse()` und `cmd_completion` laufen mit 16 MiB Stackgröße gegen Überläufe unter dem 2-MiB-Windows-GNU-Standardstack.
- **Event-Listeners & parallele Test-Isolation (`turn_runtime.rs`, `acp_server.rs`, `hermes-gateway`)**: Multi-Listener `register_agent_event_listener` beseitigt parallele Stream-Hook-Races; einheitliches `ENV_LOCK` (`tokio::sync::Mutex<()>`) und isolierte `RUSTY_HERMES_HOME`-Tempdirs sichern parallele Tests unter Linux und Windows.

## [0.2.5] - 2026-11-30

### Security
- **Fail-Closed & Ed25519-signierter Staged Updater (`updater.rs`, `hermes-dev-tools`, `build.ps1`, `scripts/build-linux-inner.sh`)**: Downloads aus GitHub Releases verlangen zwingend `SHA256SUMS.txt`, einen passenden Hash-Eintrag für das Asset sowie standardmäßig eine gültige **Ed25519-Signatur** (`SHA256SUMS.txt.sig`) gegen den eingebetteten Release-Public-Key (`ring`). Verifizierte Installer werden nur noch im Speicher bereitgestellt (`STAGED_INSTALLER`, kein SQLite-Spoofing) und **niemals** automatisch ausgeführt — erst nach expliziter Nutzerbestätigung über `POST /api/update/launch` bzw. den UI-Button „Geprüften Installer starten“.
- **Echtes Linux Landlock LSM & gehärtete Container-Sandboxen (`hermes-tools/src/sandbox.rs`, `process_registry.rs`, `code_kernel.rs`)**: `PreparedLandlock` wird async-signal-sicher direkt im `pre_exec`-Hook von `configure_unix_process_group` angewendet (inkl. `ACCESS_FS_RX` + Projekt-Verzeichnis-Read/Write-Rules); `bwrap` nutzt `--unshare-all`, `--tmpfs /root`, `--tmpfs /home`, `--dir`; `docker`/`podman` erzwingen `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=65534:65534` und kanonische Projektpfade (Fail-Closed). Auch Hintergrund-Jobs (`spawn_for_session_sandboxed`), `execute_code` (`execute_code_with_limits`), `terminal_exec_handler` und RPC `shell.exec` laufen durch die Sandbox.
- **At-Rest-Verschlüsselung standardmäßig aktiv + OS-Keyring & erweiterte Sperrpfade (`hermes-state/src/secrets.rs`, `hermes-tools/src/guardrails.rs`, `env_api.rs`)**: `StateDb::open_default()` / `open_for_profile()` migrieren sensible Keys beim Start automatisch (Windows DPAPI bzw. Linux/macOS ChaCha20-Poly1305 AEAD mit OS-Keyring + isoliertem externen Keystore `0o600`). `DEFAULT_BLOCKED_PATHS` sperrt zusätzlich `.master.key`, `hermes.db*`, `.kube`, `.docker`, `.npmrc`, `.netrc`, `.git-credentials`, `mcp.json`, `mcp-tokens*`, `*.pem`, `*.pfx`, `*.kdbx`. `.env`-Secrets werden verschlüsselt gespeichert und mit `0o600` geschrieben; `HERMES_GATEWAY_TOKEN`/`HERMES_MASTER_KEY`/Signing-Keys sind gegen HTTP-Überschreiben geschützt.
- **Tauri-/Web-UI-CSP & Schutz vor Markdown-Bild-Exfiltration (`tauri.conf.json`, `web_ui.rs`, `app-core.js`)**: `https:` aus `img-src` entfernt, strikte CSP + Security-Header auf Static- und SPA-Fallback-Antworten, und `sanitizeHermesMarkdownHtml` entfernt externe Remote-Medien-URLs (`data-blocked-external-src="1"`).
- **Unix PTY-Lifecycle (`pty_api.rs`)**: `Arc<OwnedFd>` beseitigt den FD-Close-Race; `kill()` eskaliert nach 350 ms von `SIGTERM` zu `SIGKILL`; Signal-Abbrüche liefern POSIX-Exit-Code `128 + sig` statt `0`.
- **OOB-Prompt-Injection, Toolset-, SSRF- & Plattform-Härtung**:
  - `sanitize_oob_envelope_text` neutralisiert System-Delimiter in Live-Steers & Inter-Agent-Inbox-Nachrichten; `@file:`/`@git:`-Mentions respektieren Toolset, `manual`-Modus, Guardrails und 256-KiB-Limit.
  - `select_run_tools` schneidet `allowed_tools` mit dem konfigurierten Toolset (`hermes-webhook`, `safe`); mutating Tools (`memory` write, `delegate_task`, `goal_manage` write, `kanban_*`, `mcp__*`, Messenger/Medien) erfordern korrekte Approvals.
  - Vollständige `reqwest::Url`-basierte SSRF-Prüfung (`is_ssrf_blocked_ip` inkl. IPv6-mapped IPv4, CGNAT, Oktal/Hex-Hosts) plus `reqwest::redirect::Policy::custom` (max. 5 Hops) in `web.rs`.
  - Slack-Signaturprüfung exakt nach `v0:{ts}:{body}` + 300-Sek.-Replay-Fenster; Discord-Allowlist lehnt spoofbare `global_name`-Anzeigenamen ab; Telegram-Approval-Callbacks prüfen Session-/Chat-Zugehörigkeit (`answer_approval_for_session`) und redigieren Bot-Tokens aus Fehlern.
  - Gateway `token_gate` blockt Nicht-Loopback ohne Token Fail-Closed (`401`) und prüft `Origin`/`Sec-Fetch-Site` auch bei Cookie-Sessions; `GET /api/config` & `GET /api/mcp/*` maskieren Secrets; `provider_test_key_handler` blockt SSRF-Exfiltration gespeicherter API-Keys an fremde Hosts; `mcp_oauth` lehnt fehlenden `state` Fail-Closed ab und nutzt `ring::rand::SystemRandom`; `git_review`, `remote_support`, `kanban`, `browser_vault`, `local_models`, `pairing` und `hermes-plugins` gegen Traversal, Option-Injection und Cross-Origin-Autofill gehärtet.
  - `unsafe { std::env::set_var/remove_var }` aus Multi-Thread-Serverpfaden (`env_api`, `browser_session`, `pty_api`) sowie Produktions-UTF-8-Slicing-/Tokio-`block_in_place`-Panic-Risiken beseitigt.
- **CI Security Audit (`.github/workflows/ci.yml`)**: Neuer `security-audit`-Job (`rustsec/audit-check@v2`) prüft `Cargo.lock` automatisch auf bekannte RUSTSEC-Advisories.

### Added
- **Vollständige Autonome Goals & Session-Inbox (`goal_manage`, `goals_api.rs`, `#view-agents`)**: Neues Agent-Tool `goal_manage` (`list|get|create|complete|pause|resume|wake|cancel`), `DELETE /api/goals/{id}`, `POST /api/goals/{id}/complete`, Per-Goal-Concurrency-Guard (`ACTIVE_GOAL_STEPS`), `pause.active`-ESTOP, Auto-Run-Scheduling (`wake_at`), sowie vollwertige **Autonome Ziele**- und **Session-Inbox**-Panels im Command Center (`Agents`) und `/goal`, `/steer`, `/steer!`-Slash-Befehle.
- **Telegram Inline-Approval-Buttons (`gateway_server/state.rs`, `approval.rs`)**: Ausstehende Freigaben für `telegram:<chat_id>` senden automatisch interaktive `✅ Einmal` / `🔁 Session` / `⛔ Ablehnen`-Buttons direkt in den Telegram-Chat.
- **Einheitliches Plattform-Pairing (`inbox_pairing.rs`, `pairing.rs`, `ws_control_api.rs`, UI)**: 15-Minuten-TTL, `POST /api/platforms/pairings/revoke`, Vereinigung von CLI (`/api/pairing/*`) und SQLite-Bot-Pairings, 1-Klick-Freigabe & Widerruf in der Desktop-UI mit Live-WebSocket-Updates.
- **Über-Diagnose & Settings-Parität**: Kachel **At-Rest Secrets** mit Backend-Anzeige (`DPAPI` / `AEAD`), Klartext-Zähler und direktem `🔒 Jetzt verschlüsseln`-Button; Sandbox-Backend/-Image/-Speicher-/-PID-Einstellungen in den Einstellungen; `allow_live_steer`-Schalter pro Messaging-Plattform; Composer-Buttons (`🧭 Steer`, `⚡ Interrupt`) und Subagent-Interrupt-Steer.

### Fixed
- **Live-Kanban-Supervisor (`kanban_supervisor.rs`)**: `dispatch_tick`-Spawner gibt jetzt eine gültige Worker-PID zurück (behebt sofortiges Zurücksetzen auf `ready`/`spawn_failed`), respektiert `pause.active`, übergibt `task.body` und schreibt Ergebnisse/Fehler zurück ans `KanbanBoard`.
- **Anthropic Multi-Turn Tool-Calls (`hermes-providers`)**: `tool_calls` und `role: "tool"` werden korrekt in Anthropic-`tool_use`- bzw. `tool_result`-Blöcke übersetzt.
- **Hybrid Memory & FTS5 (`turn_loop.rs`, `phase45_api.rs`, `fts.rs`)**: Hintergrund-Embedding-Indexierung nach gespeicherten Nachrichten, Hybrid-RRF-Suche in `GET /api/sessions/search`, fehlende `attachments`-Spalte in `get_anchored_view` behoben, Cron-Channel-Delivery (`<platform>:<chat_id>`), `delegation.rs` erhält `"stopped"`-Status bei Abbruch, `rpc/hub.rs` bewahrt Delegation-Watcher bei Queue-on-Busy, und `patch_file` Fuzzy-Mode arbeitet CRLF- und UTF-8-sicher.

## [0.2.4] - 2026-11-29

### Security
- **OS-Kernel-Sandboxing (`hermes-tools/src/sandbox.rs`)**: Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + Speicher-/Prozesslimits), Unix Process-Groups (`setpgid(0, 0)` + `RLIMIT_AS` + `kill_process_group`), Grundstruktur für Linux Landlock sowie optionale `bwrap`/`docker`/`podman`-Backends (`permissions.sandbox_backend`).
- **Cross-Platform At-Rest-Verschlüsselung (`hermes-state/src/secrets.rs`)**: `CHACHA20_POLY1305` AEAD (`ring`, Präfix `enc:aead:v1:`) über `HERMES_MASTER_KEY` oder `<state_root>/.master.key` (`0o600`).
- **Zero-Trust-Desktop & Gateway-Härtung**: `/api/auth/bootstrap` setzt `HttpOnly; SameSite=Strict`-Cookie (`hermes_session`), Security-Header (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`), Child-Env-Sanitization (`sanitize_child_env`), Session-isolierte `ProcessRegistry`/`code_kernel`, `127.0.0.1` Default-Bind, `/api/env/reveal` + `/api/system/cwd`-Guards und Fail-Closed Plattform-Pairing.

### Added
- **Interrupt- & Multimodales Steering**: `steer_turn_with_options` (Text + Attachments + `interrupt`), `pause_turn`/`resume_turn`, `await_or_cancel_or_interrupt` (bricht laufendes LLM-Streaming sofort ab und sichert Teil-Output), `steer_applied`-Event sowie `delegation.pause`/`delegation.resume` im JSON-RPC.
- **Direktnachrichten (Plattform- & Inter-Agent-DMs)**: Neues Tool `send_session_message` + persistente `session_inbox` (`/api/sessions/{id}/inbox`), Per-Session-Concurrency im `BotRunner`, Live-Steer-on-Busy (`!` / `/steer! `), `/stop`/`/abort`, Delivery-Retry-Worker, `/api/platforms/pairings` und Telegram `callback_query`-Inline-Approvals.
- **Autonome Goals & Live-Kanban-Supervisor (`goals.rs`, `goals_api.rs`, `kanban_supervisor.rs`)**: `/goal <objective>`, `/api/goals`-REST-API, Budget-Limits (`paused_budget`), Checkpoints, unabhängiges `verify_command`-Gate unter Guardrails, Live-`KanbanBoard::dispatch_tick` (`kanban.auto_dispatch=true`) sowie zeit- und eventbasierte Wakeups.
- **Echtes OpenAI-API-Streaming & Hybrid Memory**: Token-level SSE (`chat.completion.chunk` + `[DONE]`) auf `POST /v1/chat/completions`, `InferenceProvider::embed_text` + Hybrid-Suche (FTS5 + Cosine-Similarity mit RRF `k=60`), lokales `kokoro`/`piper-http`-HTTP-TTS, strukturierter `tracing`-Subscriber (`HERMES_LOG_JSON=1`), Graceful Shutdown (`Ctrl+C`/`SIGTERM`) und Crash-Recovery verwaister Delegationen.
- **GitHub-Releases-Updater (`B1ackbu2n51/Rainbow-Hermes`)**: `updater.rs`, `hermes update` und die Desktop-UI („Über → Updates“) unterstützen neben dem Git-Kanal den direkten `github`-Kanal inkl. SemVer-Vergleich, Asset-Auswahl, `SHA256SUMS.txt`-Prüfung und DB-Backup.

### Changed
- **Datenbank- & Runtime-Skalierung**: SQLite WAL Read-Pool (4 Read-Connections), versionierte Schema-Migrationen (`CURRENT_SCHEMA_VERSION = 2`), `config_cache`, geteilte `reqwest::Client`-Pools, `lto = "thin"` + `codegen-units = 1`, `tokio-tungstenite = "0.29"`, Extraktion von `index.html`-Skripten in 7 `/js/*.js`-Module, CI/CD-Matrix (`ubuntu-latest` + `windows-latest` + UI-Tests) und deduplizierte Installer-Payloads.

### Fixed
- **Subagent-Steering & Guardrail-Pfade**: Subagent-Steering nutzt `session_inbox` statt doppelter `Role::User`-DB-Einträge; `exec:`-Shortcut läuft strikt durch `execute_tool_guarded`; plattformübergreifende `DEFAULT_BLOCKED_PATHS`; `ui_controllers_test.mjs` an `/js/*.js`-Bundle angepasst; Linux-PTY/Terminal, OS-abhängige Prompt-Ladung und Chat-Scroll-Wiederherstellung beim Tab-Wechsel.

## [0.2.2] - 2026-11-28

### Security
- **Remote-Support-Handler gehärtet (`remote_api.rs`)**: Strenge Validierung von `token` (`[A-Za-z0-9_-]{1,64}`) und `server` (`http`/`https` ohne Shell-/Batch-Metazeichen oder Control-Chars) vor Batch-/PowerShell-Interpolation sowie panic-freies `Response::builder()`-Handling.
- **Symlink-/Junction-Schutz in `GuardrailConfig::path_blocked`**: `canonicalize_best_effort` löst existierende Ziele und Vorfahren neuer Pfade auf (inkl. Bereinigung des Windows-`\\?\`-Präfixes).
- **Bounded File-Read im Gateway (`files_read_handler`)**: Begrenztes Lesen (`1 MB + 4 Bytes`) statt unbegrenztem `read_to_string`.

### Fixed
- **Subprocess- & Kernel-Lifecycle**: `.kill_on_drop(true)` in `ToolExecutor::execute_command_with_timeout`, `code_kernel::start_kernel` und `ProcessRegistry::spawn`; explizites `child.kill()` + `reset_kernel()` bei Timeouts/Fehlern.
- **Hermes `<tool_call>`-Parser (`tool_call_parser.rs`)**: `AtomicU64` + poison-sichere Registry-Locks, `LazyLock`-Regexes ohne `.unwrap()`, Korrektur von `<{ns}{tag}` und `</tool_call>`, Markdown-Fence-Stripping und `repair_json_args`-Fallback in `parse_loose_json_tool_calls`.
- **`<think>`-Trennung (`attachments.rs`, `hermes-providers`)**: Verwaistes `</think>` am Turn-Anfang wird als Reasoning extrahiert; ASCII-case-insensitives Tag-Matching im Batch- und Stream-Splitter (`ThinkStreamSplitter`).
- **Cross-Platform-Hygiene**: Ungenutzte Workspace-Dependency `tracing-subscriber` entfernt; Linux-`cfg`-Warnungen in `pty_api.rs`, `ops_cli.rs` und `hermes-installer` bereinigt.

## [0.2.1] - 2026-11-26

### Security
- **DOMPurify `3.5.0`**: Frontend-Sanitizer (`crates/hermes-desktop/ui/vendor/purify.min.js`) von `3.1.6` auf `3.5.0` aktualisiert (schließt XSS-/mXSS-CVEs inkl. `CVE-2025-15599`, `CVE-2026-0540`, `CVE-2026-75838`, `CVE-2026-116802`, `CVE-2026-116804`).
- **Rust-Abhängigkeiten gepatcht**: `zip` (`2.6.1` → `9.8.2`, 9 CVEs/RUSTSECs behoben), `rusqlite`/`libsqlite3-sys` (`0.33.0`/`0.31.0` → `0.43.0`/`0.40.0`, `RUSTSEC-2026-0459` / SQLite `CVE-2026-119375`), `url` (`2.5.8` → `2.5.9`, `RUSTSEC-2026-0592`), `cookie` (`0.18.2` → `0.18.3`, `RUSTSEC-2026-0594`) sowie `ratatui`/`lru` (`0.29.0`/`0.12.5` → `0.30.2`/`0.18.5`, `RUSTSEC-2026-0002`, `RUSTSEC-2026-0253`).

### Added
- **Rainbow Hermes UI & Themes**: Einheitliches *Rainbow Hermes*-Branding, 22 Theme-Presets (8 Light + 14 Dark) mit Live-Synchronisation über alle Panels, Skill-Modals und Aux-Fenster (`Quick Entry`, `LM Studio Monitor`, `Begleiter-Fenster`, `Wake Indicator`).
- **Split-View mit eigenem Eingabefeld**: Separater Chat-Composer pro Split-Pane inkl. sauberem Layout-Styling.
- **4 Katzen-Desktop-Begleiter**: *Kira*, *Jule*, *Luna* und *Darcy* als detaillierte sitzende Katzen-SVGs mit ruhiger Status-Pille (Sprechblase nur bei fertigen Chats oder Rückfragen/Freigaben).
- **Dependency- & CVE-Hygiene**: Hinweis-/Freigabe-Regeln ohne automatisches Patchen; `THIRD_PARTY_NOTICES.md` sowie getrennte `Standard`- und `TL`-Installer-Varianten in `build.ps1`.

### Changed
- **Installer-Laufzeit-Pins aktualisiert**: Python `3.14` (`Python.Python.3.14` / Fallback `python-3.14.10-amd64.exe`), Node.js Active-LTS-Fallback `v26.13.1` sowie automatisches `pip install --upgrade pip` in `ensure_hermes_venv`.
- **UI-Regressionstests**: `ui_controllers_test.mjs` auf 40 Tests erweitert (inkl. DOMPurify `3.5.0`, Light-Themes, Split-View, 4 Katzen-Begleiter und Sprechblasen-Gate).

## [0.2.0] - 2026-11-26

### Added
- **SemVer-Versionierung (`v0.2.0`)**: `Cargo.toml` (`[workspace.package]`) als Single Source of Truth für Desktop, CLI, Gateway, MCP-Client-Info, UI, Windows-/Linux-Installer und `.deb`-Paket; neues Hilfsskript `scripts/bump-version.ps1` und `--version`/`-V`-Flag im `hermes-installer`.
- **Automatische Loop-Umlenkung (`LoopGuard`)**: Erkennt identische Fehler, wiederholte Tool-Calls und 2er-/3er-Oszillationen, lenkt das Modell bis zu `permissions.loop_recovery_attempts` (Standard: 3) eskalierend um und stoppt danach sauber.
- **Versionierte Installer-Artefakte**: `build.ps1` und `build-linux.ps1` erzeugen neben den Standardnamen zusätzlich `hermes-installer-v<VERSION>.exe`, `hermes-installer-linux-x86_64-v<VERSION>` und `rusty-hermes_<VERSION>_amd64.deb`.
- **Standard-Defaults für Neuinstallationen**: `default-state/AGENTS.md` (ohne persönliche Projektblöcke), aktualisierte `SOUL.md` sowie portabel gemachte Skills (`struktur-analyse`, `weather-visualizer`, `subagent-delegation`, `hermes-rust-port`) plus selbstständige Graphify-MCP-Bridge (`default-state/optional-mcps/graphify/`).
- **Graphify-Setup im Installer**: `hermes-installer` installiert optional (GUI standardmäßig aktiv, CLI via `--with-graphify`) `graphifyy` & `mcp` in das Hermes-`venv` und registriert `graphify` im `PATH`.
- **Modularisierung & UI-Tests**: Aufsplittung von `hermes-agent` und `hermes-gateway` (`gateway_server/`), Subagenten-Matrix, automatischer Hintergrund-Extraktor sowie erweiterte Rust- und `ui_controllers_test.mjs`-Suites.

### Changed
- **Release-Stripping & Installer-Härtung**: `[profile.release] strip = "symbols"` entfernt ~38 MB unstripped Symbol-Overlays (0 B PE-Overlay); Entfernung von `\\?\`-Verbatim-Präfixen aus `PATH`/Shortcuts; non-blocking `--silent`-Aufrufe für `winget`/PowerShell.
- **Portable Pfade**: Entfernung hartcodierter Entwicklerpfade zugunsten von `<exe_dir>` / `%LOCALAPPDATA%\rusty-hermes\` / `~/.hermes`.

### Fixed
- **Slash- & `@`-Menü-Scrolling**: Pfeiltasten (`ArrowUp`/`ArrowDown`), `PageUp`/`PageDown`, `Home`/`End` aktualisieren die Auswahl im bestehenden DOM und scrollen das aktive Element sauber in den sichtbaren Bereich.
- **Whisper PyAV >= 19**: Kompatibilitäts-Shim für `av.open(..., metadata_errors=...)` in `hermes-tools`.

## [0.1.0] - 2026-11-01

### Added
- Erste vollständige native Rust-Portierung (Desktop, Gateway, CLI, TUI, Installer, Plugins, Skills, Multi-Profile).
