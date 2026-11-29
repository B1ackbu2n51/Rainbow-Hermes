# AGENTS.md — Global Agent Mandates

## graphify (Token-Efficient Navigation & Impact Analysis)

This project and workspace supports Graphify knowledge graphs at `graphify-out/` with AST-extracted symbols, god nodes, community structure, and cross-file relationships.

### Exploring & Reading Code (Token Discipline)
- When `graphify-out/graph.json` exists, run `graphify query "<question>"` (or use graphify MCP tools `query_graph`, `get_node`, `shortest_path`, `god_nodes`) **before** running your first grep, search, or source-file read.
- **No Full-File Dumps:** Read raw files **only** for the specific line ranges (`offset`/`limit` or `sed -n`, ~30–60 lines) that the graph or an earlier read already located. Never read entire files >80 lines by default.
- Use `graphify path "<A>" "<B>"` / `shortest_path` for tracing call flows and cross-file relationships.
- Use `graphify explain "<concept>"` / `get_node` for focused symbol explanations instead of reading full implementations.
- Dirty `graphify-out/` files are expected after updates; dirty graph files are not a reason to skip graphify.
- If `graphify-out/wiki/index.md` exists, use it for broad navigation instead of raw source browsing.
- Read `graphify-out/GRAPH_REPORT.md` only for broad architecture review or when queries do not surface enough context.

### Mandatory Pre-Edit Dependency Check (Graphify-First)
- Before modifying any existing symbol (function, class, struct, trait, widget, config), inspect its inbound references via `get_node` / `graphify explain` and check whether it appears in `god_nodes`.
- **Protect God Nodes & Multi-Use Symbols:** If a symbol has **>1 caller** or is a `god_node`, **do NOT rewrite or alter its shared behavior** for a single use case. Prefer additive, locally scoped changes (wrapper, dedicated helper, or opt-in parameter with preserved defaults). Only edit shared logic if the change applies to *all* callers — and list all affected callers before editing.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no LLM cost).

## Global Code Modification Rules (Fallback Without Graphify)

- **Fallback Call-Site Check:** If `graphify-out/graph.json` does not exist in a workspace, locate all references via `rg -n` (or a read-only Sub-Agent) before editing any shared symbol, applying the same multi-use protection rule above.
- **Minimal-Diff Simplicity:** Keep changes as small, isolated, and simple as possible. Do not refactor adjacent unbroken code, do not reformat untouched lines, and avoid speculative abstractions.


## Dependency-Aktualität & CVE-Hygiene

- **Kein blindes Versions-Raten:** Verlasse dich bei Versionsnummern (Python, Node.js, Rust Crates, npm, PyPI, NuGet, Docker-Images, vendored JS) niemals nur auf Trainingswissen. Prüfe vor neuen Projekten, Installern oder Paket-Pins live die aktuell stabile bzw. Active-LTS-Version.
- **Kein automatisches Patchen (Immer hinweisen, abwägen & nachfragen):** Ändere oder aktualisiere bestehende Pakete, Runtimes oder Lockfiles **niemals ungefragt**. Wenn du veraltete Versionen oder CVEs findest (`npm audit`, `pip-audit`, `dotnet list package --vulnerable`, OSV.dev-Scan auf `Cargo.lock`):
  1. **Hinweisen:** Paket, Ist-/Zielversion, CVE-IDs und Schweregrad transparent benennen (echte CVEs von reinen `unmaintained`-Hinweisen trennen).
  2. **Konsequenzen abwägen:** Breaking Changes, Major-Bumps, API-/Wheel-/Runtime-Kompatibilität und Risiko bei Nicht-Update klar gegenüberstellen.
  3. **Nachfragen:** Vor jedem Patch ausdrücklich die Freigabe des Nutzers einholen.
- **Keine EOL-Runtimes / ungeprüfte Vendor-Dateien:** Keine End-of-Life-Versionen empfehlen; bei vendored Libraries (z. B. `purify.min.js`) Version und Integritäts-Hash prüfen.
- **Detail-Anleitung:** Lade bei Audits oder nach Freigabe für Updates den Skill `dependency-security-hygiene`.

## Host Environment (OS-spezifisch)

<!-- os:windows -->
- **Plattform:** Windows — `terminal_exec` nutzt PowerShell (UTF-8), das UI-Terminal läuft über ConPTY/Pipe (`PowerShell`, `CMD`, `PowerShell 7`).
- **Standardpfade:** Benutzer-State unter `%LOCALAPPDATA%\rusty-hermes\` (Profile unter `profiles\<name>\`), Binaries in `%LOCALAPPDATA%\rusty-hermes\bin\`.
<!-- /os:windows -->

<!-- os:linux -->
- **Plattform:** Linux — `terminal_exec` nutzt `bash -c` (UTF-8), das UI-Terminal läuft über POSIX PTY (`bash`, `zsh`, `sh`). Nutze POSIX-Pfade und Linux-Tools (`ls`, `grep`, `find`, `systemctl`, `ip`).
- **Standardpfade:** Benutzer-State unter `~/.hermes/` (oder `$RUSTY_HERMES_HOME`), CLI/Binaries unter `~/.local/bin/` oder `/usr/bin/`.
<!-- /os:linux -->
