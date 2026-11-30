# Implementierungsstand

Dieses Kapitel dokumentiert den **verifizierten aktuellen Code- und Modulstand** des 17-Crate-Workspaces.

## Workspace-Überblick (17 Crates)

| Crate | Rolle | Wichtige Module (`src/`) |
|---|---|---|
| `hermes-types` | Gemeinsame Typen (`Role`, `Attachment`, JSON-RPC) | `lib.rs` |
| `hermes-state` | SQLite-WAL + FTS5/Vektoren, Multi-Profile-Isolation, DPAPI/AEAD Secrets, `spawn-ledger.json` | `lib.rs` (`StateDb`), `configs`, `secrets`, `swapped`, `fts`, `messages`, `goals`, `runs`, `ledger` |
| `hermes-auth` | Credential-Pool, Cooldowns, Sanitizer, MCP-Token-Store | `store`, `model`, `pool`, `sanitize`, `mcp_tokens`, `home` |
| `hermes-providers` | Discovery, 40 Provider, 6 Protokolle (Chat/Responses/Anthropic/Gemini/Bedrock/Vertex) | `lib.rs`, `protocols`, `catalog`, `discovery`, `schema_sanitizer` |
| `hermes-skills` | Skill-Store, Hub-Quellen (`skills.sh`, GitHub-Taps, ClawHub), `skills_guard` & Curator | `lib.rs`, `guard`, `store`, `sources`, `curator`, `types` |
| `hermes-pm` | Paket- & Environment-Manager (`hermes pm`) | `lock`, `store`, `downloader`, `environments`, … |
| `hermes-plugins` | Native Plugin-Auswahl & Python-Bridge (stdio JSON-RPC) | `bridge`, `runtime`, `manifest`, `providers`, `platform_selection`, `selection` |
| `hermes-tools` | 77 Tool-Implementierungen (59 Toolsets) + Guardrails + Landlock/Sandbox + Audio | `lib.rs`, `guardrails`, `sandbox`, `toolsets`, `tool_schemas`, `web`, `browser*`, `cloud_browser`, `remote_env`, `computer_use`, `kanban`, `audio`, `tts`, `vision`, `code_kernel`, `comms`, `image_generation`, `video_generation` |
| `hermes-agent` | Modularisierter Agent-Kern (`AgentLoop` + Fachmodule) | `lib.rs`, `turn_loop`, `tool_dispatch/`, `tool_schemas`, `prompt`, `turn_runtime`, `attachments`, `shell_session`, `skills_runtime`, `delegation*`, `memory_extract`, `approval`, `compression`, `moa`, `goals`, `loop_guard`, `eval_batch`, `rl_env`, `context_mentions`, `provider_health` |
| `hermes-platforms` | 16 native Chat-Plattform-Runtimes inkl. Allowlists & Webhook-Signaturprüfung | `telegram`, `discord`, `slack`, `matrix`, `signal`, `email`, `whatsapp`, `whatsapp_cloud`, `teams`, `google_chat`, `irc`, `line`, `mattermost`, `ntfy`, `bluebubbles`, `simplex` |
| `hermes-gateway` | Modularisierter Axum REST/SSE/WS + JSON-RPC + ACP + MCP Server | `lib.rs`, `gateway_server/*` (16 Module), `rpc/`, `acp_server`, `mcp_server`, `skills_hub`, `updater`, `runs_api`, `goals_api`, `kanban_supervisor`, `pairing`, `webhooks`, `local_models/`, `pty_api`, `audio_api`, `tests` |
| `hermes-cli` | CLI-Binary (`hermes`): 81 Top-Level-Subcommands | `main.rs`, `*_cli.rs`, `openclaw_migrate.rs` |
| `hermes-tui` | Ratatui-TUI | `app.rs`, `client.rs`, `render.rs`, `state.rs` |
| `hermes-desktop` | Native `tao`/`wry` WebView-Shell + modulare Web-UI (24 JS-Module) | `main.rs`, `shell.rs`, `ui/index.html`, `ui/js/*.js`, `tests/ui_controllers_test.mjs` |
| `hermes-installer` | Windows/Linux-Offline-Installer & Remote-Agent | `main.rs` |
| `hermes-dev-tools` | Workspace-Audit, Skill-Validator & Ed25519-Signierung (`sign-keygen`/`sign-file`) | `main.rs` |
| `hermes-testkit` | Test-Harness (`GatewayRig`, `GoldenRun`, `MockProvider`, `cli_golden`) | `gateway_rig.rs`, `cli_golden.rs`, `mock_provider.rs` |

## Agent-Kern & Tool-Registry (77 Tools / 59 Toolsets)

- **Turn-Loop (`turn_loop.rs`):** `AgentLoop::run_turn_with_overrides_and_attachments` lädt System-Prompt (`prompt.rs`: `SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md`, aktive Skills, Persona-Presets, Subagenten-Matrix), verwaltet `TurnGuard`, `LoopGuard`, Kompression (`compression.rs`), Streaming-Deltas (`reasoning_delta`, `assistant_delta`, `tool_generating`, `tool_call`, `skill_loaded`, `session_usage`) und startet nach Turn-Ende optional den Hintergrund-Memory-Extraktor (`memory_extract.rs`).
- **77 registrierte Tools in 59 Toolsets (`tool_schemas.rs` + `tool_dispatch/`):** 41 Core-Tools — darunter Shell & Prozesse (`terminal_exec`, `process_manage`), Dateien & Git (`fs_*`, `search_files`, `patch`, `git_status`), Web & Code (`web_search`, `web_extract`, `execute_code`), Agent & Wissen (`clarify`, `delegate_task`, `todo_list`, `session_search`, `memory`, `skills_list`, `skill_view`, `skill_manage`, `goal_manage`, `send_session_message`, `desktop_project`, `manage_connections`), Media & Comms (`vision_analyze`, `image_generate`, `video_generate`, `xai_video_*`, `text_to_speech`, `x_search`, `computer_use`, `email_send`, `email_read`, `sms_send`, `discord*`, `feishu_*`, `yb_*`, `send_message`, `react_to_message`), Desktop-UI (10 Tools), Browser (`browser_exec`, `browser_cdp`, `browser_dialog`, `browser_vault`) sowie Kanban (15 Tools).
- **Toolset-Gating:** Alle `toolset.*`-Toggles (inkl. `toolset.skills`, `toolset.memory`) sowie optionale Upstream-Toolset-Profile (`toolset` / `RUSTY_HERMES_TOOLSET`, z. B. `hermes-webhook`, `safe`, `full`) filtern die pro Turn aktiven Schemas.

## Portabilität & Installationspfad-Unabhängigkeit

Alle Laufzeitpfade (Skills, Plugins, `optional-mcps`, lokale Whisper-Modelle, `SOUL.md`/`MEMORY.md`/`USER.md`/`AGENTS.md`, Python-Venv) lösen relativ zu `RUSTY_HERMES_HOME`, `%LOCALAPPDATA%\rusty-hermes` / `~/.hermes`, `std::env::current_exe()` und dem aktuellen Arbeitsverzeichnis auf — ohne hartcodierte Entwickler- oder Benutzerpfade.
