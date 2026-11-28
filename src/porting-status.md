# Portierung & Projektstatus

Zentrale Übersicht des Rust-Ports von Hermes Agent (`NousResearch/hermes-agent`).
Details zur Architektur: [`architecture.md`](architecture.md) · Modulinventar: [`implementation.md`](implementation.md) · Entwickler-Hub: [`AGENTS.md`](../AGENTS.md).

## 1. Aktueller Stand

**Rusty Hermes** ist ein vollständiges **17-Crate-Rust-Workspace** mit nativer WebView2-Desktop-App (`hermes-desktop`), Axum-HTTP/SSE/WS/JSON-RPC-Gateway (`hermes-gateway`), CLI (`hermes-cli`) und Ratatui-TUI (`hermes-tui`).

- **Modularisierte Kern-Crates:** `crates/hermes-agent/src/lib.rs` (ehemals 10.883 Zeilen) und `crates/hermes-gateway/src/lib.rs` (ehemals 7.653 Zeilen) sind in fokussierte Fachmodule bzw. das Verzeichnismodul `gateway_server/` + ausgelagerte `tests.rs` aufgeteilt — bei 100% API-Kompatibilität.
- **Desktop & Web-UI:** Einheitliches Command Center + 4-Button-Nav-Rail, modulare `ui/js/*.js`-Controller, Multi-Profile-Switching (`X-Hermes-Profile`), integrierte Profile/Persona/Verhalten-Verwaltung (`SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md`), editierbare Persona-Presets, Subagenten-Matrix, `🧩 Skill`-Badges & `/skill`, Hintergrund-Memory-Extraktor und ConPTY-Terminals.
- **Audio & Tools:** 71 registrierte Agent-Tools; lokales Faster-Whisper STT (inkl. PyAV >= 19 Kompatibilitäts-Shim) und Edge/Piper/Windows-TTS; portables Pfad-Discovery ohne hartcodierte Dev-Pfade.

## 2. Paritätsstatus je Oberfläche

| Oberfläche | Status | Anmerkung |
|---|---|---|
| **CLI** | ✅ 72 Commands | `model`, `tools`, `gateway`, `tui`, `kanban`, `pm`, `skills`, `memory`, `auth`, `doctor`, … |
| **Gateway-API** | ✅ vollständig | REST, SSE (`/api/sessions/{id}/chat/stream`), WS (`/api/ws/events`, `/api/ws` JSON-RPC 2.0), PTY, Audio, Local Models, MCP Catalog/OAuth |
| **Tools** | ✅ 71 Tools | Shell, Files, Git, Web, Python-Kernel, CDP-Browser, Kanban, Memory, Skills, Delegation, Desktop-UI, Media/Platform |
| **Desktop / GUI** | ✅ WebView2 + Web-UI | Single-Source-of-Truth (`crates/hermes-desktop/ui/`) via `rust_embed` im Gateway |
| **TUI** | ✅ Ratatui | Chat-REPL, Session-Browser, Approvals, Clarify, Model-Picker |
| **Plattformen** | ⚠️ teilweise | Telegram/Discord/Slack aktiv; WhatsApp-Engine als dokumentierte Seam |

## 3. Build & Verifikation

```powershell
cargo check --workspace --all-targets
cargo clippy --workspace -- -D warnings
cargo test --workspace
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Release-Builds
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1          # Windows → .\bin\
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1    # Linux (.deb) → .\bin\linux\
```

## 4. Dokumentations-Karte

| Datei | Inhalt |
|---|---|
| [`README.md`](../README.md) | Projektübersicht, Quick-Start & Build-Befehle |
| [`AGENTS.md`](../AGENTS.md) | Entwickler- & Agent-Leitfaden, Invarianten, Routing-Tabelle |
| [`SECURITY.md`](../SECURITY.md) | Sicherheitsgrenzen, Guardrails, Token-Gate & Vault |
| [`src/`](SUMMARY.md) | mdBook: Einleitung, Architektur, Implementierungsstand, Porting-Status, Betrieb |
| [`old_dont_use/README.md`](../old_dont_use/README.md) | Archivierte Upstream-Python-Doku & historische Audit-Protokolle |
