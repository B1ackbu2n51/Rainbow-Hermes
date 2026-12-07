# Portierung & Projektstatus

Zentrale Übersicht des Rust-Ports von Hermes Agent (`NousResearch/hermes-agent`).
Details zur Architektur: [`architecture.md`](architecture.md) · Modulinventar: [`implementation.md`](implementation.md) · Entwickler-Hub: [`AGENTS.md`](../AGENTS.md).

## 1. Aktueller Stand

**Rusty Hermes** ist ein vollständiges **17-Crate-Rust-Workspace** mit nativer WebView2-Desktop-App (`hermes-desktop`), Axum-HTTP/SSE/WS/JSON-RPC-Gateway (`hermes-gateway`), CLI (`hermes-cli`) und Ratatui-TUI (`hermes-tui`).

- **Modularisierte Kern-Crates:** `crates/hermes-agent`, `crates/hermes-gateway` (`gateway_server/`, `rpc/`, `local_models/`) und `crates/hermes-desktop/ui/js/` (26 Controller-Module inkl. `csp-events.js` & `backend-hub.js`) sind sauber modularisiert.
- **Desktop & Web-UI:** Einheitliches Command Center (inkl. `Qualität & System` 5-Tab-Hub) + 4-Button-Nav-Rail (`.rail-btn`), **interaktiver 5-Schritte-Sicherheits- & Setup-Assistent**, **1M-Kontext- & 1M-VRAM-Deckel-Slider** (VRAM-Deckel standardmäßig Aus), 22 Hell-/Dunkel-Themes, Split-View, Multi-Profile-Switching (`X-Hermes-Profile`), integrierte `SOUL.md`/`AGENTS.md`/`USER.md`/`MEMORY.md`-Verwaltung, Subagenten-Matrix, Autonome Goals & Session-Inbox, Hintergrund-Memory-Extraktor, ConPTY/POSIX-PTY-Terminals, interaktive Begleiter-Buttons, 5-Format-Einzel-/Chat-Export (`md`/`html`/`txt`/`rtf`/`json`), Prompt Guard 2 & Local-GGUF/OAuth/21-Routen-Git-Review-UI, Lizenz-/Drittanbieter-Übersicht und strikt CSP-sichere `data-on-*`-Event-Delegation (`0` inline `on*=`, `787` AST-validierte Handler, `ui_controllers_test.mjs`).
- **Tools, Provider, Security & Zuverlässigkeit (`v0.5.1`):** **77 registrierte Agent-Tools in 59 Toolsets**, **40 inferenzfähige Provider** über 6 Protokolle (inkl. Qwen4/LM-Studio `reasoning_effort: "none"` + HTTP-400-Summarizer-Retry & realem `last_prompt_tokens`-Compaction-Abgleich), **16 native Messaging-Plattform-Adapter**, **einheitliche Root-Prozessstruktur** (`attach_process_tree_root`: Windows Nested Root Job Object / Linux `PR_SET_CHILD_SUBREAPER`), **Pure-Rust Llama Prompt Guard 2 (`86M`/`22M`, `fail_closed=false` Default, bei `fail_closed=true` durchgängig abgesichert inkl. Load-/Inferenz-/JoinError-Fehlern)** + **Stage-2 Untrusted-Data Shield (`untrusted_stage2=true` Default)**, **Memory Q1–Q6**, **Multi-Agent R1–R7**, Per-IP-Auth-/Pairing-Rate-Limiting (`HTTP 429`), **6 behobene `unsafe`-UB-Findings** (`unsafe-audit-v0.4.0.md`), ehrliche Windows-Sandbox-Warnungen (`/api/security/sandbox-status`, CLI & UI), **`5.762+` literale `#[test]`-Attribute** (`0` Makros, `0` Clippy-Warnungen), **Memory/Multi-Agent-Suite (13)**, **Fuzz-/Differential-/Red-Team-Suite (20)**, **Adversarial Red-Team (77)**, **Critical Boundaries (83)**, **Soak (15)**, **Alignment-Gate (19/19)**, **Test Controller (`--verify-repro` + `--live`)**, nativer Uninstaller (Apps & Features, Startmenü, GUI, CLI), kollisionsfreie `rusty_hermes`-CLI + `rusty-hermes://`-Protokoll und Ed25519-signierter Staged Updater.

## 2. Paritätsstatus je Oberfläche

| Oberfläche | Status | Anmerkung |
|---|---|---|
| **CLI** | ✅ 84 Commands | `model`, `tools`, `gateway`, `tui`, `kanban`, `pm` (inkl. Resolver & Termux-Pools), `pets` (Sprite-Renderer), `skills`, `acp`, `mcp`, `claw`, `batch`, `eval`, `rl`, `alignment`, `test-controller`, `dashboard`, `console`, `update` (inkl. Nix), `security`, `doctor`, … |
| **Gateway-API** | ✅ vollständig | REST, SSE, WS (`/api/ws/events`, `/api/ws` JSON-RPC 2.0), PTY, Audio, Local Models, MCP-OAuth, `/api/runs`, `/api/goals`, `/api/mcp/serve`, `/api/commands`, `/api/i18n`, `/dashboard`, `/api/dashboard/overview`, `/api/test-controller/*`, `/api/plugins/native/invoke`, 5-Format-Export (`?message_id=`) |
| **Tools** | ✅ 77 Tools / 59 Toolsets | Shell, Files, Git, 7 Web-Search-APIs + Scraper, Python-Kernel, CDP & Cloud Browser, Windows UIA / Linux Computer-Use, Kanban, Memory (+ Mem0/Honcho/ByteRover), Skills, Delegation, Email/SMS, Media/Platform + Pro-Plattform-Filterung & native Plugin-Hooks |
| **Desktop / GUI** | ✅ WebView2 / WebKitGTK | Single-Source-of-Truth (`crates/hermes-desktop/ui/`) via `rust_embed` im Gateway; **176-Key-DE/EN-i18n-Parität** (`🌐 DE/EN`); 5-Step-Setup-Wizard, 1M-Slider, Nachrichten-Zeitstempel, **MD/HTML/TXT/RTF/JSON-Einzel-&-Chat-Export** & Forking; XSS-/Iframe-Sandbox-/CSP-gehärtet |
| **TUI** | ✅ Ratatui | Chat-REPL, Session-Browser, Approvals, Clarify, Model-Picker, Null-Area-Schutz, Multi-Protokoll-Sprite-Renderer (Unicode/Kitty/iTerm2/Sixel) |
| **Plattformen** | ✅ 16 native Adapter | Telegram, Discord, Slack, Matrix, Signal, E-Mail, WhatsApp/Cloud, Teams, Google Chat, IRC, LINE, Mattermost, ntfy, BlueBubbles, SimpleX + opt. Python-Bridge |

## 3. Build & Verifikation

```powershell
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Vollständiger Release-Orchestrator (Windows Standard+TL inkl. Hot-Swap, Linux Docker Standard+TL+.deb, 7-Gate-Verify, Ed25519-Signierung)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-all.ps1 -Version patch

# Einzelne Plattform-Builds
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -Variant Standard  # Windows → .\bin\
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1 -Variant Standard    # Linux (.deb + Installer via Docker) → .\bin\linux\
```

## 4. Dokumentations-Karte

| Datei | Inhalt |
|---|---|
| [`README.md`](../README.md) | Projektübersicht, Plain-Language-Guide (EN/DE), Quick-Start & Build-Befehle |
| [`AGENTS.md`](../AGENTS.md) | Entwickler- & Agent-Leitfaden, Invarianten, Routing-Tabelle |
| [`SECURITY.md`](../SECURITY.md) | Sicherheitsgrenzen, Guardrails, Token-Gate, Prompt Guard 2 & Vault |
| [`docs/BUILD_SCRIPTS.md`](../docs/BUILD_SCRIPTS.md) | Build-, Hot-Swap-, Linux-Docker-, Verify- & Ed25519-Release-Skripte |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | Lizenzen, Drittanbieter-Bibliotheken, Piper TTS & Meta Llama 4 Community License |
| [`src/`](SUMMARY.md) | mdBook: Einleitung, Architektur, Implementierungsstand, Porting-Status, Betrieb |
| [`old_dont_use/README.md`](../old_dont_use/README.md) | Archivierte Upstream-Python-Doku & historische Audit-Protokolle |
