# Einleitung

**Rusty Hermes** ist der 100% native Rust-Port des [Hermes Agent](https://github.com/NousResearch/hermes-agent) (Upstream: Nous Research). Der Port ersetzt den Python-Kern durch ein Cargo-Workspace mit **17 Crates** und liefert alle Oberflächen nativ aus:

- **CLI** (`hermes-cli`): 84 Top-Level-Subcommands — interaktiver Chat, `run`, `discover`, `gateway`, `dashboard`, `config`, `sessions`, `cron`, `mcp`, `skills`, `status`, `doctor`, `memory`, `tools`, `kanban`, `pm` (inkl. Resolver & Termux-Pools), `pets` (Sprite-Renderer), `plugins`, `acp`, `batch`, `eval`, `rl`, `alignment`, `test-controller` (inkl. `--live`), `soak`, `claw`, `debug` (local-first `debug share`).
- **Desktop-Host** (`hermes-desktop`): WebView-Shell (`tao`/`wry`, WebView2 unter Windows, WebKitGTK unter Linux, `"withGlobalTauri": false`, strikte CSP ohne `'unsafe-inline'`/`'unsafe-eval'` in `script-src`) + eingebettete Web-UI (`ui/index.html` + 26 Module unter `ui/js/*.js` inkl. `csp-events.js` & `backend-hub.js` via `rust_embed` mit `0` inline `on*=`-Attributen, 139-Key-DE/EN-i18n, sichtbaren Nachrichten-Zeitstempeln, MD/HTML/JSON-Chat-Export & Chat-Forking) + Gateway-API auf Port 8808 (Default-Loopback-Auth).
- **Gateway** (`hermes-gateway`): Axum REST/SSE/WS + JSON-RPC-2.0-Server für Desktop, Web-Dashboard (`/dashboard`, `/api/dashboard/overview`) und Remote — Sessions (inkl. Export & Forking), Chat-Streaming, ConPTY/POSIX-PTY-Terminals, dynamische `CommandRegistry` (`/api/commands`), MCP-Client & fail-closed MCP-Server, ACP-Server, Cron-Scheduler, Audio, Skills-Hub/Curator, Autonome Goals, Kanban-Supervisor, LM-Studio-Monitor, Test-Controller-API und Ed25519-/Nix-Updater.
- **TUI** (`hermes-tui`): Ratatui-native Terminal-Oberfläche inkl. `[HH:MM]`-Transkript-Zeitstempeln, `/fork`/`/export` und Multi-Protokoll-Sprite-Renderer (Unicode/Kitty/iTerm2/Sixel).

Das Repository enthält zusätzlich optionale Skills (`skills/`, `optional-skills/`), MCP-Pakete (`optional-mcps/`) und den vendored CPython unter `tools/` (für Code-Kernel & optionale Python-Bridges). Alle Laufzeitpfade lösen portabel über `RUSTY_HERMES_HOME`, `%LOCALAPPDATA%\rusty-hermes` / `~/.hermes`, `std::env::current_exe()` und das Arbeitsverzeichnis auf.

## Design-Ziele des Ports

1. **Native Performance & Portabilität** — keine Python-/Node-Laufzeit im Kern; reproduzierbare Windows- (`.\build.ps1`) und Linux-Docker-Builds (`.\build-linux.ps1`) ohne hartcodierte Entwicklerpfade.
2. **Parität & Erweiterbarkeit** — Verhalten orientiert sich am Upstream; Erweiterung über Skills, Toolsets (`toolset.*`), MCP-Server und Plugins.
3. **Klare Modularisierung** — große Crates (`hermes-agent`, `hermes-gateway`, `hermes-desktop/ui/js/`) sind in fokussierte Fachmodule aufgeteilt.
