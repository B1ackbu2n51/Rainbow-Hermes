# Einleitung

**Rainbow Hermes (Rusty Hermes) `v0.4.0`** ist eine eigenständige Clean-Room-**Rust-Kern**-Neuimplementierung, im GitHub-Stammbaum geforkt von [Nous Research's Hermes Agent](https://github.com/NousResearch/hermes-agent). Der Kern läuft als Cargo-Workspace mit **17 Rust-Crates** (ohne Electron und ohne zwingendes Python/Node.js für Chat, Gateway, CLI, TUI und native Tools), kombiniert mit einer **WebView-Desktop-UI (26 Vanilla-JS-Module + HTML/CSS unter strikter CSP)**, einer optionalen **Python-Plugin-Bridge (stdio JSON-RPC)** und optionalen Installer-Zusatzpaketen (Python 3.14, Node.js LTS, Faster-Whisper, Graphify, Wireshark, Ghidra):

- **CLI** (`rusty_hermes` / `hermes-cli`, kollisionsfrei zu Upstream Python-/Electron-`hermes`): 84 Top-Level-Subcommands — interaktiver Chat, `run`, `discover`, `gateway`, `dashboard`, `config`, `sessions`, `cron`, `mcp`, `skills`, `status`, `doctor`, `memory`, `tools`, `kanban`, `pm`, `pets`, `plugins`, `acp`, `batch`, `eval`, `rl`, `alignment`, `test-controller`, `soak`, `claw`, `security`, `debug`.
- **Desktop-Host** (`hermes-desktop`): WebView-Shell (`tao`/`wry`, WebView2 unter Windows, WebKitGTK unter Linux, `"withGlobalTauri": false`, strikte CSP ohne `'unsafe-inline'`/`'unsafe-eval'` in `script-src`) + eingebettete Web-UI (`ui/index.html` + 26 Module unter `ui/js/*.js` inkl. gehärtetem `csp-events.js`-AST-Interpreter, `DOMPurify ALLOW_DATA_ATTR: false`, `0` inline `on*=`-Attributen, sandboxed HTML-Artifact-Previews und `backend-hub.js`) + Gateway-API auf Port 8808 (Default-Loopback-Auth).
- **Gateway** (`hermes-gateway`): Axum REST/SSE/WS + JSON-RPC-2.0-Server für Desktop, Web-Dashboard (`/dashboard`) und Remote — atomares Single-Mutex-`TurnGate`, Sessions (inkl. Export & Forking), ConPTY/POSIX-PTY-Terminals, MCP-Client/-Server, ACP-Server, Cron-Scheduler, Audio, Skills-Hub, Goals, Kanban-Supervisor, LM-Monitor, `/api/security/sandbox-status` und Ed25519-/Nix-Updater.
- **TUI** (`hermes-tui`): Ratatui-native Terminal-Oberfläche inkl. `[HH:MM]`-Transkript-Zeitstempeln, `/fork`/`/export` und Multi-Protokoll-Sprite-Renderer.

Das Repository enthält zusätzlich optionale Skills (`skills/`, `optional-skills/`), MCP-Pakete (`optional-mcps/`) und den vendored CPython unter `tools/` (für Code-Kernel & optionale Python-Bridges). Alle Laufzeitpfade lösen portabel über `RUSTY_HERMES_HOME`, `%LOCALAPPDATA%\rusty-hermes` / `~/.hermes`, `std::env::current_exe()` und das Arbeitsverzeichnis auf.

## Design-Ziele des Ports

1. **Native Performance & Portabilität** — keine Python-/Node-Laufzeit im Kern; reproduzierbare Windows- (`.\build.ps1`) und Linux-Docker-Builds (`.\build-linux.ps1`) ohne hartcodierte Entwicklerpfade.
2. **Parität & Erweiterbarkeit** — Verhalten orientiert sich am Upstream; Erweiterung über Skills, Toolsets (`toolset.*`), MCP-Server und Plugins.
3. **Klare Modularisierung** — große Crates (`hermes-agent`, `hermes-gateway`, `hermes-desktop/ui/js/`) sind in fokussierte Fachmodule aufgeteilt.
