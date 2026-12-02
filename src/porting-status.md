# Portierung & Projektstatus

Zentrale Übersicht des Rust-Ports von Hermes Agent (`NousResearch/hermes-agent`).
Details zur Architektur: [`architecture.md`](architecture.md) · Modulinventar: [`implementation.md`](implementation.md) · Entwickler-Hub: [`AGENTS.md`](../AGENTS.md).

## 1. Aktueller Stand

**Rusty Hermes** ist ein vollständiges **17-Crate-Rust-Workspace** mit nativer WebView2-Desktop-App (`hermes-desktop`), Axum-HTTP/SSE/WS/JSON-RPC-Gateway (`hermes-gateway`), CLI (`hermes-cli`) und Ratatui-TUI (`hermes-tui`).

- **Modularisierte Kern-Crates:** `crates/hermes-agent`, `crates/hermes-gateway` (`gateway_server/`, `rpc/`, `local_models/`) und `crates/hermes-desktop/ui/js/` (26 Controller-Module inkl. `csp-events.js` & `backend-hub.js`) sind sauber modularisiert.
- **Desktop & Web-UI:** Einheitliches Command Center (inkl. `Qualität & System` 5-Tab-Hub) + 4-Button-Nav-Rail (`.rail-btn`), 22 Themes, Split-View, Multi-Profile-Switching (`X-Hermes-Profile`), integrierte `SOUL.md`/`AGENTS.md`/`USER.md`/`MEMORY.md`-Verwaltung, Subagenten-Matrix, Autonome Goals & Session-Inbox, Hintergrund-Memory-Extraktor, ConPTY/POSIX-PTY-Terminals, Prompt Guard 2 & Local-GGUF/OAuth/21-Routen-Git-Review-UI und strikt CSP-sichere `data-on-*`-Event-Delegation (`0` inline `on*=`, `ui_controllers_test.mjs`).
- **Tools, Provider, Security & Zuverlässigkeit (`v0.4.0`):** **77 registrierte Agent-Tools in 59 Toolsets**, **40 inferenzfähige Provider** über 6 Protokolle, **16 native Messaging-Plattform-Adapter**, **Pure-Rust Llama Prompt Guard 2 (`86M`/`22M`, `fail_closed=false` Default, bei `fail_closed=true` durchgängig abgesichert inkl. Load-/Inferenz-/JoinError-Fehlern)** + **Stage-2 Untrusted-Data Shield (`untrusted_stage2=true` Default)**, **Memory Q1–Q6** (atomares Locking, kanonisches Superseding, Jaccard-Dedup, Expiry-Pruning, Taint-/Qualitäts-Gating, `active=1`/Model-Recall), **Multi-Agent R1–R7** (Single-Mutex-`TurnGate`, Kanban `busy_timeout`/Idempotenz/Rollback, Crash-Recovery für alle Profile + `runs` + Dangling-`tool_calls`, Parent-Abort & Tree-Spawn-Caps, profil-gescopte `APPROVED_PATTERNS`), **6 behobene `unsafe`-UB-Findings** (`unsafe-audit-v0.4.0.md`), ehrliche Windows-Sandbox-Warnungen (`/api/security/sandbox-status`, CLI & UI), **`5.657` literale `#[test]`-Attribute** (`0` Makros, `0` Clippy-Warnungen), **Memory/Multi-Agent-Suite (13)**, **Fuzz-/Differential-/Red-Team-Suite (11)**, **Adversarial Red-Team (76)**, **Critical Boundaries (80)**, **Soak (15)**, **Alignment-Gate (19/19)**, **Test Controller (`--verify-repro` + `--live`)**, nativer Uninstaller (Apps & Features, Startmenü, GUI, CLI), kollisionsfreie `rusty_hermes`-CLI + `rusty-hermes://`-Protokoll und Ed25519-signierter Staged Updater.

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
