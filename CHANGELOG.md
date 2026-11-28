# Changelog

Alle wesentlichen Änderungen an **Rusty Hermes** werden in dieser Datei dokumentiert.
Das Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/de/1.1.0/) und nutzt [Semantic Versioning](https://semver.org/).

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
