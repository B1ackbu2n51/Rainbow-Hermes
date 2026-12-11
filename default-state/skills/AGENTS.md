# Rainbow Hermes Skills Directory — Authoring & Curation Guide

Applies to bundled skills in `default-state/skills/` (installed to `%LOCALAPPDATA%\rusty-hermes\skills\` on Windows and `~/.hermes/skills/` on Linux, or `$RUSTY_HERMES_HOME/skills/` when set).

## Structure & Frontmatter

Every skill lives in its own directory `<category>/<skill-name>/SKILL.md` (or `<skill-name>/SKILL.md`) without nested duplicate directories (never `<name>/<name>/SKILL.md`).

Required YAML frontmatter:
- `name`: Unique lowercase kebab-case identifier matching the `skill.<name>.enabled` config key.
- `description`: Concise summary of what the skill does and when to trigger it.
- `platforms`: Optional OS list (`[windows, linux]`, `[macos]`, etc.).

## Authoring Rules for Rainbow Hermes

1. **Use Native Rainbow Hermes Tool Names:** Reference the real Rust tools in backticks (`fs_read`, `fs_write`, `patch`, `search_files`, `terminal_exec`, `web_search`, `web_extract`, `browser_exec`, `delegate_task`, `markdown_doc_write`, `folder_memory`, `memory`, `skills_list`, `skill_view`).
2. **Respect Capability Priority (`1. Toolset > 2. Desktop-Plugin > 3. Skill`):** Do not enable skills by default in `default-state/capability-seed.json` if they duplicate an active native Toolset (e.g., `toolset.browser`, `toolset.computer_use`, `toolset.desktop_ui`) or depend on optional host binaries not yet installed (`ghidra`, `graphify`, `wireshark`).
3. **Cross-Platform & Profile-Safe Paths:** Never hardcode developer machine paths (`C:\Users\...`, `C:\AI\...`) or POSIX-only `/tmp/` assumptions when Windows is supported. Always respect `%LOCALAPPDATA%\rusty-hermes\`, `~/.hermes/`, and `$RUSTY_HERMES_HOME`.
4. **No Upstream Python/Electron Drift:** Rainbow Hermes uses SQLite `hermes.db` (not `config.yaml`/`.env`), native Tauri/WebView2/WebKitGTK Desktop (not Electron/Ink TUI), and `rusty_hermes` CLI.
5. **Standard vs. TL Build Isolation:** Private `skills/timeline-*` skills belong strictly to TL builds (`HERMES_BUILD_VARIANT=tl`) and must never be enabled or bundled in Standard releases.
6. **Keep Supporting Files Local:** Place helper scripts, references, and templates inside the skill's own directory (`scripts/`, `references/`, `templates/`) and reference them by accurate relative or canonical skill path.
