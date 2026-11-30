# Einleitung

**Rusty Hermes** ist der 100% native Rust-Port des [Hermes Agent](https://github.com/NousResearch/hermes-agent) (Upstream: Nous Research). Der Port ersetzt den Python-Kern durch ein Cargo-Workspace mit **17 Crates** und liefert alle Oberflächen nativ aus:

- **CLI** (`hermes-cli`): 81 Top-Level-Subcommands — interaktiver Chat, `run`, `discover`, `gateway`, `config`, `sessions`, `cron`, `mcp`, `skills`, `status`, `doctor`, `memory`, `tools`, `kanban`, `pm`, `plugins`, `acp`, `batch`, `eval`, `rl`, `claw`, `debug`.
- **Desktop-Host** (`hermes-desktop`): WebView-Shell (`tao`/`wry`, WebView2 unter Windows, WebKitGTK unter Linux) + eingebettete Web-UI (`ui/index.html` + 24 Module unter `ui/js/*.js` via `rust_embed`) + Gateway-API auf Port 8808.
- **Gateway** (`hermes-gateway`): Axum REST/SSE/WS + JSON-RPC-2.0-Server für Desktop, Web und Remote — Sessions, Chat-Streaming, ConPTY/POSIX-PTY-Terminals, MCP-Client & fail-closed MCP-Server, ACP-Server, Cron-Scheduler, Audio (Whisper/Piper/SAPI/Kokoro), Skills-Hub/Curator, Autonome Goals, Kanban-Supervisor, LM-Studio-Monitor, OpenClaw-Migration und Ed25519-signierter Staged Updater.
- **TUI** (`hermes-tui`): Ratatui-native Terminal-Oberfläche.

Das Repository enthält zusätzlich optionale Skills (`skills/`, `optional-skills/`), MCP-Pakete (`optional-mcps/`) und den vendored CPython unter `tools/` (für Code-Kernel & optionale Python-Bridges). Alle Laufzeitpfade lösen portabel über `RUSTY_HERMES_HOME`, `%LOCALAPPDATA%\rusty-hermes` / `~/.hermes`, `std::env::current_exe()` und das Arbeitsverzeichnis auf.

## Design-Ziele des Ports

1. **Native Performance & Portabilität** — keine Python-/Node-Laufzeit im Kern; reproduzierbare Windows- (`.\build.ps1`) und Linux-Docker-Builds (`.\build-linux.ps1`) ohne hartcodierte Entwicklerpfade.
2. **Parität & Erweiterbarkeit** — Verhalten orientiert sich am Upstream; Erweiterung über Skills, Toolsets (`toolset.*`), MCP-Server und Plugins.
3. **Klare Modularisierung** — große Crates (`hermes-agent`, `hermes-gateway`, `hermes-desktop/ui/js/`) sind in fokussierte Fachmodule aufgeteilt.
