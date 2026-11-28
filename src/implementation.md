# Implementierungsstand

Dieses Kapitel dokumentiert den **verifizierten aktuellen Code- und Modulstand** des 17-Crate-Workspaces.

## Workspace-Überblick (17 Crates)

| Crate | Rolle | Wichtige Module (`src/`) |
|---|---|---|
| `hermes-types` | Gemeinsame Typen (`Role`, `Attachment`, JSON-RPC) | `lib.rs` |
| `hermes-state` | SQLite-WAL + FTS5, Multi-Profile-Isolation, DPAPI Vault, `spawn-ledger.json` | `lib.rs` (`StateDb`, `SwappedDb`), `ledger.rs` |
| `hermes-auth` | Credential-Pool, Cooldowns, Sanitizer, MCP-Token-Store | `store`, `model`, `pool`, `sanitize`, `mcp_tokens`, `home` |
| `hermes-providers` | Discovery (LM Studio/Ollama/vLLM) + OpenAI/Anthropic SSE + Schema-Sanitizer | `lib.rs`, `schema_sanitizer` |
| `hermes-skills` | Skill-Store, Hub-Quellen & Curator | `lib.rs`, `store`, `sources`, `curator`, `types` |
| `hermes-pm` | Paket- & Environment-Manager (`hermes pm`) | 19 Module (`lock`, `store`, `downloader`, `environments`, …) |
| `hermes-plugins` | Python-Bridge für Plugins (stdio-JSON-RPC) | `bridge`, `runtime`, `manifest`, `providers`, `platform_selection` |
| `hermes-tools` | 71 Tool-Implementierungen + Guardrails + Whisper/Piper Audio | `lib.rs`, `guardrails`, `toolsets`, `tool_schemas`, `browser*`, `kanban`, `audio` (inkl. PyAV-19-Shim), `tts`, `vision`, `code_kernel`, `session_search` |
| `hermes-agent` | Modularisierter Agent-Kern (`AgentLoop` + 11 Fachmodule) | `lib.rs`, `turn_loop`, `tool_dispatch`, `tool_schemas`, `prompt`, `turn_runtime`, `attachments`, `shell_session`, `skills_runtime`, `delegation_matrix`, `memory_extract`, `approval`, `compression`, `moa`, `delegation`, `tests` |
| `hermes-platforms` | Chat-Plattform-Runtimes (Telegram, Discord, Slack) | `telegram`, `discord`, `slack` |
| `hermes-gateway` | Modularisierter Axum REST/SSE/WS + JSON-RPC Server | `lib.rs`, `gateway_server/{mod,state,types,providers_api,skills_api,plugins_api,files_terminal_api,ws_control_api,chat_sessions_api,system_api,memory_api,remote_api,mcp_api,toolsets_connectors_api,artifacts_cron_api,lifecycle}.rs`, `rpc`, `api_parity`, `local_models/`, `mcp*`, `pty_api`, `audio_api`, `tests` |
| `hermes-cli` | CLI-Binary (`hermes`): 72 Subcommands | `main.rs`, `*_cli.rs` |
| `hermes-tui` | Ratatui-TUI | `app.rs`, `client.rs`, `render.rs` |
| `hermes-desktop` | Native `tao`/`wry` WebView2-Shell + modulare Web-UI | `main.rs`, `shell.rs`, `ui/index.html`, `ui/js/*.js`, `tests/ui_controllers_test.mjs` |
| `hermes-installer` | Windows/Linux Installer & Remote-Agent | `main.rs` |
| `hermes-dev-tools` | Dev-Lint/Audit/Skill-Validator | `main.rs` |
| `hermes-testkit` | Test-Harness (`GatewayRig`, `GoldenRun`, `MockProvider`) | `gateway_rig.rs`, `cli_golden.rs`, `mock_provider.rs` |

## Agent-Kern & Tool-Registry (71 Tools)

- **Turn-Loop (`turn_loop.rs`):** `AgentLoop::run_turn_with_overrides_and_attachments` lädt System-Prompt (`prompt.rs`: `SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md`, aktive Skills, Persona-Presets, Subagenten-Matrix), verwaltet `TurnGuard`, Kompression (`compression.rs`), Streaming-Deltas (`reasoning_delta`, `assistant_delta`, `tool_generating`, `tool_call`, `skill_loaded`, `session_usage`) und startet nach Turn-Ende optional den Hintergrund-Memory-Extraktor (`memory_extract.rs`).
- **71 registrierte Tools (`tool_schemas.rs` + `tool_dispatch.rs`):** Shell & Prozesse (`terminal_exec`, `process_manage`), Dateien & Git (`fs_list`, `fs_read`, `fs_write`, `search_files`, `patch`, `git_status`), Web & Code (`web_search`, `web_extract`, `execute_code`), Agent & Wissen (`clarify`, `delegate_task`, `todo_list`, `session_search`, `memory`, `skills_list`, `skill_view`, `desktop_project`, `manage_connections`), Media & Plattformen (`vision_analyze`, `image_generate`, `video_generate`, `xai_video_edit`, `xai_video_extend`, `text_to_speech`, `x_search`, `computer_use`, `discord`, `discord_admin`, `feishu_*`, `yb_*`, `send_message`, `react_to_message`), Desktop-UI (10 Tools), Browser (`browser_exec`, `browser_cdp`, `browser_dialog`, `browser_vault`) und Kanban (15 Tools).
- **Toolset-Gating:** Alle `toolset.*`-Toggles (inkl. `toolset.skills`, `toolset.memory`) sowie optionale Upstream-Toolset-Profile (`toolset` / `RUSTY_HERMES_TOOLSET`) filtern die pro Turn aktiven Schemas.

## Portabilität & Installationspfad-Unabhängigkeit

Alle Laufzeitpfade (Skills, Plugins, `optional-mcps`, lokale Whisper-Modelle, `SOUL.md`/`MEMORY.md`/`USER.md`/`AGENTS.md`, Python-Venv) lösen relativ zu `RUSTY_HERMES_HOME`, `%LOCALAPPDATA%\rusty-hermes` / `~/.hermes`, `std::env::current_exe()` und dem aktuellen Arbeitsverzeichnis auf — ohne hartcodierte Entwickler- oder Benutzerpfade.
