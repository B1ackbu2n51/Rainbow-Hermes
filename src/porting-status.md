# Portierung & Projektstatus

Zentrale Übersicht des Rust-Ports von Hermes Agent (`NousResearch/hermes-agent`).
Details zur Architektur: [`architecture.md`](architecture.md) · Modulinventar: [`implementation.md`](implementation.md) · Entwickler-Hub: [`AGENTS.md`](../AGENTS.md).

## 1. Aktueller Stand

**Rusty Hermes** ist ein vollständiges **17-Crate-Rust-Workspace** mit nativer WebView2-Desktop-App (`hermes-desktop`), Axum-HTTP/SSE/WS/JSON-RPC-Gateway (`hermes-gateway`), CLI (`hermes-cli`) und Ratatui-TUI (`hermes-tui`).

- **Modularisierte Kern-Crates:** `crates/hermes-agent`, `crates/hermes-gateway` (`gateway_server/`, `rpc/`, `local_models/`) und `crates/hermes-desktop/ui/js/` (26 Controller-Module inkl. `csp-events.js` & `backend-hub.js`) sind sauber modularisiert.
- **Desktop & Web-UI:** Einheitliches Command Center (inkl. `Qualität & System` 5-Tab-Hub) + 4-Button-Nav-Rail (`.rail-btn`), 22 Themes, Split-View, Multi-Profile-Switching (`X-Hermes-Profile`), integrierte `SOUL.md`/`AGENTS.md`/`USER.md`/`MEMORY.md`-Verwaltung, Subagenten-Matrix, Autonome Goals & Session-Inbox, Hintergrund-Memory-Extraktor, ConPTY/POSIX-PTY-Terminals, Prompt Guard 2 & Local-GGUF/OAuth/21-Routen-Git-Review-UI und strikt CSP-sichere `data-on-*`-Event-Delegation (`0` inline `on*=`, `ui_controllers_test.mjs`).
- **Tools, Provider & Plattformen (v0.3.7):** **77 registrierte Agent-Tools in 59 Toolsets** (inkl. **Pro-Plattform-Toolset-Filterung** für 22 Plattformen & `hermes prompt-size --platform` + UI-Matrix), **40 inferenzfähige Provider** über 6 Protokolle (Chat Completions, Responses API, Anthropic, Gemini, Bedrock, Vertex AI + Schema-Sanitization & `<tools>`-XML-Injektion), **16 native Messaging-Plattform-Adapter**, **natives Pure-Rust Llama Prompt Guard 2 (`86M`/`22M`, `prompt_guard.rs`, in CLI, Desktop-UI & Installer)** + **Stage-2 Untrusted-Data & Prompt-Injection Shield (`untrusted_shield.rs`)**, semantischer **`LoopGuard`** inkl. QLoRA-Degenerationsschutz + `agent.max_iterations`, sichtbare **Nachrichten-Zeitstempel**, **MD/HTML/JSON-Chat-Export** (mit Default-Secret-Redaktion) & **vollständiges Chat-Forking** über Desktop/CLI/TUI/Gateway/StateDb, `skills_guard`-Scanner & SSRF-gehärteter Skills Hub, ACP-Engine (`hermes acp`), fail-closed MCP-Server (`hermes mcp serve` + `/api/mcp/serve`), OpenClaw-Migration (`hermes claw migrate`), Batch/Eval/RL-Trajektorien-Harness, **7-Säulen-Commit-Alignment-Gate**, **Rainbow Hermes Test Controller & Evaluation Engine** (deterministisch + **`--live` LLM-Rule-Compliance**, 6 Domänen-Suites, **`5.585` literale `#[test]`-Attribute**, `0` Test-Makros, `0` Assertion-freie Tests, `0` Clippy-Warnungen), **76-Test Adversarial Red-Team Suite**, **Langzeit-Soak-Harness (`hermes soak`)**, **78-Test Critical-Boundaries-Audit**, **Windows OS-Kernel-Sandbox** (`JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`/Low-IL + `WslBwrap`), **fail-closed Linux Landlock**, **Default-Loopback-Auth**, **strikte CSP ohne `'unsafe-inline'`/`'unsafe-eval'` + `withGlobalTauri: false`**, **local-first `debug share`**, **`deny.toml` + vollständige CI**, **dynamische `CommandRegistry`**, **Multi-Protokoll-Sprite-Renderer**, **`pm`-Artifact-Resolver & Termux-Pools**, **Nix-Runtime-Updater**, **139-Key-i18n-Parität**, **native `disk-cleanup`/`security-guidance`-Plugins**, **Web-Dashboard (`/dashboard`)**, transaktionale Installer-Upgrades sowie Ed25519-signierter Staged Updater.

## 2. Paritätsstatus je Oberfläche

| Oberfläche | Status | Anmerkung |
|---|---|---|
| **CLI** | ✅ 83 Commands | `model`, `tools`, `gateway`, `tui`, `kanban`, `pm` (inkl. Resolver & Termux-Pools), `pets` (Sprite-Renderer), `skills`, `acp`, `mcp`, `claw`, `batch`, `eval`, `rl`, `alignment`, `test-controller`, `dashboard`, `console`, `update` (inkl. Nix), `security`, `doctor`, … |
| **Gateway-API** | ✅ vollständig | REST, SSE, WS (`/api/ws/events`, `/api/ws` JSON-RPC 2.0), PTY, Audio, Local Models, MCP-OAuth, `/api/runs`, `/api/goals`, `/api/mcp/serve`, `/api/commands`, `/api/i18n`, `/dashboard`, `/api/dashboard/overview`, `/api/test-controller/*`, `/api/plugins/native/invoke` |
| **Tools** | ✅ 77 Tools / 59 Toolsets | Shell, Files, Git, 7 Web-Search-APIs + Scraper, Python-Kernel, CDP & Cloud Browser, Windows UIA / Linux Computer-Use, Kanban, Memory (+ Mem0/Honcho/ByteRover), Skills, Delegation, Email/SMS, Media/Platform + Pro-Plattform-Filterung & native Plugin-Hooks |
| **Desktop / GUI** | ✅ WebView2 / WebKitGTK | Single-Source-of-Truth (`crates/hermes-desktop/ui/`) via `rust_embed` im Gateway; 139-Key-DE/EN-i18n-Parität; Nachrichten-Zeitstempel, MD/HTML/JSON-Export & Forking; XSS-/Iframe-Sandbox-/CSP-gehärtet |
| **TUI** | ✅ Ratatui | Chat-REPL, Session-Browser, Approvals, Clarify, Model-Picker, Null-Area-Schutz, Multi-Protokoll-Sprite-Renderer (Unicode/Kitty/iTerm2/Sixel) |
| **Plattformen** | ✅ 16 native Adapter | Telegram, Discord, Slack, Matrix, Signal, E-Mail, WhatsApp/Cloud, Teams, Google Chat, IRC, LINE, Mattermost, ntfy, BlueBubbles, SimpleX + opt. Python-Bridge |

## 3. Build & Verifikation

```powershell
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Release-Builds (Standard-Installer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Variant Standard          # Windows → .\bin\
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1 -Variant Standard    # Linux (.deb + Installer via Docker) → .\bin\linux\
```

## 4. Dokumentations-Karte

| Datei | Inhalt |
|---|---|
| [`README.md`](../README.md) | Projektübersicht, Quick-Start & Build-Befehle |
| [`AGENTS.md`](../AGENTS.md) | Entwickler- & Agent-Leitfaden, Invarianten, Routing-Tabelle |
| [`SECURITY.md`](../SECURITY.md) | Sicherheitsgrenzen, Guardrails, Token-Gate & Vault |
| [`src/`](SUMMARY.md) | mdBook: Einleitung, Architektur, Implementierungsstand, Porting-Status, Betrieb |
| [`old_dont_use/README.md`](../old_dont_use/README.md) | Archivierte Upstream-Python-Doku & historische Audit-Protokolle |
