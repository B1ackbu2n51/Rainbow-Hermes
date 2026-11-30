# Portierung & Projektstatus

Zentrale Übersicht des Rust-Ports von Hermes Agent (`NousResearch/hermes-agent`).
Details zur Architektur: [`architecture.md`](architecture.md) · Modulinventar: [`implementation.md`](implementation.md) · Entwickler-Hub: [`AGENTS.md`](../AGENTS.md).

## 1. Aktueller Stand

**Rusty Hermes** ist ein vollständiges **17-Crate-Rust-Workspace** mit nativer WebView2-Desktop-App (`hermes-desktop`), Axum-HTTP/SSE/WS/JSON-RPC-Gateway (`hermes-gateway`), CLI (`hermes-cli`) und Ratatui-TUI (`hermes-tui`).

- **Modularisierte Kern-Crates:** `crates/hermes-agent`, `crates/hermes-gateway` (`gateway_server/`, `rpc/`, `local_models/`) und `crates/hermes-desktop/ui/js/` (24 Controller-Module) sind sauber modularisiert.
- **Desktop & Web-UI:** Einheitliches Command Center + 4-Button-Nav-Rail (`.rail-btn`), 22 Themes, Split-View, Multi-Profile-Switching (`X-Hermes-Profile`), integrierte `SOUL.md`/`AGENTS.md`/`USER.md`/`MEMORY.md`-Verwaltung, Subagenten-Matrix, Autonome Goals & Session-Inbox, Hintergrund-Memory-Extraktor, ConPTY/POSIX-PTY-Terminals und gehärtete `data-*`-Event-Bindung (`ui_controllers_test.mjs`).
- **Tools, Provider & Plattformen (v0.3.1):** **77 registrierte Agent-Tools in 59 Toolsets** (41 Core-Tools; kompaktes Toolset-Scoping wie `coding`/`safe`/`hermes-webhook` für kleinere 7B–27B-Modelle), **40 inferenzfähige Provider** über 6 Protokolle (Chat Completions, Responses API, Anthropic, Gemini, Bedrock, Vertex AI), **16 native Messaging-Plattform-Adapter** (vollständig in Gateway-UI & `hermes send` verdrahtet), `skills_guard`-Scanner & Skills Hub, ACP-Engine (`hermes acp`), fail-closed MCP-Server (`hermes mcp serve` + `/api/mcp/serve`), OpenClaw-Migration (`hermes claw migrate`), Batch/Eval/RL-Trajektorien-Harness (klare Trennung zwischen persistentem *Memory Learning*, kuratiertem *Skill Learning* und *Offline-Trajektorien-Export* ohne Online-Gewichtstraining), Windows UIA / Linux Computer-Use, SSH/Modal/Daytona/Vercel Remote-Sandboxes sowie aktiver Linux-Landlock-LSM und Ed25519-signierter Staged Updater.

## 2. Paritätsstatus je Oberfläche

| Oberfläche | Status | Anmerkung |
|---|---|---|
| **CLI** | ✅ 81 Commands | `model`, `tools`, `gateway`, `tui`, `kanban`, `pm`, `skills`, `acp`, `mcp`, `claw`, `batch`, `eval`, `rl`, `debug`, `update`, `security`, `doctor`, … |
| **Gateway-API** | ✅ vollständig | REST, SSE (`/api/sessions/{id}/chat/stream`), WS (`/api/ws/events`, `/api/ws` JSON-RPC 2.0), PTY, Audio, Local Models, MCP-OAuth, `/api/runs`, `/api/goals`, `/api/mcp/serve` |
| **Tools** | ✅ 77 Tools / 59 Toolsets | Shell, Files, Git, 7 Web-Search-APIs + Scraper, Python-Kernel, CDP & Cloud Browser, Windows UIA / Linux Computer-Use, Kanban, Memory (+ Mem0/Honcho/ByteRover), Skills, Delegation, Email/SMS, Media/Platform |
| **Desktop / GUI** | ✅ WebView2 / WebKitGTK | Single-Source-of-Truth (`crates/hermes-desktop/ui/`) via `rust_embed` im Gateway; XSS-/Iframe-Sandbox-/CSP-gehärtet |
| **TUI** | ✅ Ratatui | Chat-REPL, Session-Browser, Approvals, Clarify, Model-Picker, Null-Area-Schutz |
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
