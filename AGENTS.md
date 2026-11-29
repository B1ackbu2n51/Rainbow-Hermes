# Rusty Hermes - Development Guide

For AI coding assistants and developers working on `rusty-hermes`. This root file is the hub: workspace-wide invariants, crate layout, and the routing table. Read the target crate's `lib.rs` and submodules before editing. Kept <12k chars to load whole on every context window.

**Never give up on the right solution.**

## What Rusty Hermes Is

Native 100% Rust port of Hermes Agent running one shared core across CLI (`hermes-cli`), Axum HTTP/SSE/WS & JSON-RPC gateway (`hermes-gateway` + `hermes-platforms` for Telegram, Discord, Slack, Matrix, WhatsApp, Signal, Email, Mattermost, Home Assistant, Webhook), Ratatui TUI (`hermes-tui`), and native WebView desktop (`hermes-desktop`: WebView2 on Windows, WebKitGTK on Linux). Learns across sessions (`MEMORY.md`, `SOUL.md`, `USER.md`, `skills/`), delegates to async subagents (`delegate_task`), runs cron jobs, and drives OS-native shell (`PowerShell` on Windows, `bash` on Linux) / CDP browser. Extended through **plugins, MCP servers, and skills**, not core bloat.

Two invariants shape every design decision:

- **Per-conversation prompt caching is sacred.** Mutating past context, swapping toolsets, reloading memories or rebuilding the system prompt mid-conversation breaks the cached prefix and multiplies cost/latency on cloud APIs and local GGUF/KV-cache servers (LM Studio `:1234`, llama.cpp, Ollama `:11434`); the ONE exception is context compression (`maybe_compress_context` in `crates/hermes-agent/src/compression.rs`). Prompt-state changes defer to the next session unless explicitly requested.
- **The core is a narrow waist; capability lives at the edges.** Active `hermes-tools` schemas travel on every API call, so new *core* tools face a high bar. Put new capability in a CLI subcommand + skill (`skills/<name>/SKILL.md`), toolset-gated tool (`toolsets.*`), MCP server (`mcp_catalog.json`), or plugin (`hermes-plugins`).

## Contribution rubric

**Wanted:** real bug fixes (repro on `main`, exact file/line, whole class incl. sibling REST/JSON-RPC/SSE paths); edge integrations (adapters, providers, local discovery, UI controllers) wired into Settings/Capabilities; modular crate/JS refactors; extending shared helpers; behaviour tests (`cargo test` + `ui_controllers_test.mjs`) against isolated temp `StateDb::open_at(...)` / `RUSTY_HERMES_STATE_ROOT`.

**Rejected:** no-op hooks; env vars for non-secret config (`.env`/Vault is secrets only; behaviour belongs in SQLite `configs`); new core tools when `terminal_exec`/`fs_*` or a skill suffices; security "fixes" breaking the feature; opt-out telemetry; change-detector tests; `SETTINGS_SECTIONS` keys with no active Rust/JS consumer.

**Before calling it a bug,** check intent (`git log -p -S "<symbol>"`): profile isolation under `%LOCALAPPDATA%\rusty-hermes\profiles\<name>\` is deliberate, absences can be load-bearing, and every fix must cite the exact broken line.

**Security:** `GuardrailConfig` (`crates/hermes-tools/src/guardrails.rs`) and `approval.rs` (`crates/hermes-agent/src/approval.rs`) govern command/path/URL rules and approvals (`smart`/`auto`/`manual`) across main turns and subagents.

**Footprint ladder:** extend existing code → CLI + skill (`skills/`) → toolset-gated tool (`hermes-tools`) → plugin (`hermes-plugins`) → MCP server (`mcp_catalog.json`) → new core tool.

## Development Environment

<!-- os:windows -->
- **Canonical build & deploy commands** (Windows host, run from repo root after every Rust, UI, or asset change):
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1
  ```
  `build.ps1` compiles the release workspace via MinGW GCC (`x86_64-pc-windows-gnu`), snapshots `hermes-desktop.exe` and `hermes-cli.exe` into `crates/hermes-installer/payload/`, rebuilds `hermes-installer.exe` if payloads changed, and deploys binaries + `WebView2Loader.dll` + `SHA256SUMS.txt` to `.\bin\` and `%LOCALAPPDATA%\rusty-hermes\bin\`. `build-linux.ps1` builds the Linux release & `.deb` into `.\bin\linux\` via Docker. `crates/hermes-gateway/build.rs` watches `../hermes-desktop/ui` and stamps `GIT_SHA_SHORT`.
- **Isolated tests:** use `tempfile::tempdir()` + `StateDb::open_at(...)` or `RUSTY_HERMES_STATE_ROOT`; never mutate `%LOCALAPPDATA%\rusty-hermes\` or checked-in `default-state/*.db*`.
<!-- /os:windows -->
<!-- os:linux -->
- **Linux runtime & build:** `cargo build --release` / `cargo test --workspace` (uses `bash -c` for `terminal_exec` and POSIX PTY for the UI terminal).
- **Isolated tests:** use `tempfile::tempdir()` + `StateDb::open_at(...)` or `RUSTY_HERMES_STATE_ROOT`; never mutate `~/.hermes/` or checked-in `default-state/*.db*`.
<!-- /os:linux -->
- **Verification commands** (all must exit `0` before finishing):
  - `cargo check --workspace --all-targets`
  - `cargo clippy --workspace -- -D warnings`
  - `cargo test --workspace`
  - `node crates/hermes-desktop/tests/ui_controllers_test.mjs`

## Project Structure

Workspace layout (`Cargo.toml`):

```
Hermes_rust/
├── Cargo.toml, Cargo.lock     # Workspace deps & lockfile
├── build.ps1                  # MinGW release build, installer payload sync & .\bin\ deploy
├── crates/
│   ├── hermes-agent/          # lib.rs (AgentLoop facade), turn_loop.rs, tool_dispatch.rs, tool_schemas.rs, prompt.rs, turn_runtime.rs, attachments.rs, shell_session.rs, skills_runtime.rs, delegation_matrix.rs, memory_extract.rs, approval.rs, compression.rs, moa.rs, delegation.rs
│   ├── hermes-gateway/        # lib.rs (skill roots + module hub), gateway_server/ (Axum REST/WS handlers + state/types/lifecycle), rpc.rs, api_parity.rs, local_models/, bots_and_cron.rs, build.rs
│   ├── hermes-state/          # lib.rs (StateDb WAL+FTS5, TASK_PROFILE_DB), ledger.rs (spawn-ledger.json)
│   ├── hermes-tools/          # lib.rs (ToolExecutor), guardrails.rs, process_registry.rs, toolsets.rs, tool_schemas.rs, browser*.rs, code_kernel.rs, session_search.rs, vision.rs, audio.rs, tts.rs, kanban.rs
│   ├── hermes-providers/      # lib.rs (OpenAI/Anthropic/Local SSE), schema_sanitizer.rs
│   ├── hermes-platforms/      # lib.rs, discord.rs, slack.rs, telegram.rs
│   ├── hermes-plugins/        # lib.rs, manifest.rs, runtime.rs, providers.rs, bridge*.rs, platform_selection.rs
│   ├── hermes-skills/         # lib.rs, store.rs, sources.rs, curator.rs, types.rs
│   ├── hermes-auth/           # lib.rs, store.rs, pool.rs, mcp_tokens.rs, home.rs, sanitize.rs
│   ├── hermes-pm/             # lib.rs, lock.rs, packages.rs, environments.rs, build_env.rs, install.rs
│   ├── hermes-cli/, hermes-tui/ # CLI subcommands + REPL (*_cli.rs); Ratatui TUI (app.rs, client.rs, render.rs)
│   ├── hermes-desktop/        # src/{main,shell}.rs (WebView2), ui/{index.html,css/,js/*.js}, tests/ui_controllers_test.mjs
│   ├── hermes-installer/      # src/main.rs (Windows GUI/CLI installer + payload/)
│   └── hermes-dev-tools/, hermes-testkit/, hermes-types/ # Diagnostics CLI; E2E test rigs; shared wire types
├── skills/                    # Built-in & synced skills (hermes-rust-port, subagent-delegation)
└── default-state/             # Clean repo template state (never commit runtime DB dirt)
```

**User state:** `%LOCALAPPDATA%\rusty-hermes\` (`state.db` / `profiles/<name>/hermes.db`, `.env` Vault, `skills/`, `SOUL.md`, `MEMORY.md`, `USER.md`, `spawn-ledger.json`), resolved via `StateDb::state_root_dir()`, `StateDb::profiles_root()`, and `hermes_agent::primary_skills_dir()`.

### Crate + sibling module layout

Each crate exposes public entry points in `lib.rs` and splits domain logic into focused sibling modules (`hermes-gateway/src/{rpc,api_parity,...}.rs`, `hermes-tools/src/{guardrails,process_registry,...}.rs`, `hermes-desktop/ui/js/*.js`).

- **Find code by topic:** `rg -n "fn name" crates/<crate>/src/` (exclude `crates/graphify-out/`).
- **Keep crate deps acyclic:** `hermes-types` → `hermes-state`/`hermes-auth`/`hermes-providers`/`hermes-skills`/`hermes-tools` → `hermes-agent` → `hermes-gateway` → `hermes-cli`/`hermes-tui`/`hermes-desktop`.
- **Keep desktop UI modular:** extract pure logic & DOM controllers into `crates/hermes-desktop/ui/js/*.js` (`window.Hermes*` + `module.exports`) rather than bloating `index.html`.

## Rules that apply everywhere

- **No defensive clutter:** no dead feature flags, no silent error swallowing on real failures, and no unconsumed settings. Every key in `SETTINGS_SECTIONS` (`crates/hermes-desktop/ui/index.html`) must have an active Rust or JS consumer.
- **Never infer gateway process identity from argv substrings alone:** verify managed gateways using `spawn-ledger.json` (`crates/hermes-state/src/ledger.rs`, PID + port + identity) so unrelated local services are never killed.
- **Never hardcode `~/.hermes` or `%LOCALAPPDATA%\rusty-hermes`:** always call `StateDb::state_root_dir()`, `StateDb::profiles_root()`, `StateDb::profile_db_path(...)`, and `hermes_agent::primary_skills_dir()`.
- **One process serves many profiles (`TASK_PROFILE_DB`):** any `tokio::spawn`, `TurnJob`, `DelegationJob`, or background watcher outside the synchronous request stack MUST capture `hermes_state::current_scoped_profile_db().unwrap_or_else(|| Arc::clone(&db))` and wrap its future in `hermes_state::scope_profile_db(profile_db, async move { ... })`. Unscoped spawns silently leak into the default profile DB.
- **Per-session turn serialization (`TurnGate`):** every chat entrypoint (`/api/chat`, `/api/sessions/{id}/chat/stream`, JSON-RPC `chat.send`/`turn.start`) must acquire `state.turn_gate.acquire_session(&session_id).await` or `try_mark_running`. Concurrent follow-ups belong in `HermesQueuePanel` (`queue-panel.js`).
- **Cargo & JS discipline:** pin shared deps in root `Cargo.toml`; keep `Cargo.lock` synced; preserve dual-mode UMD + static-guard hooks tested by `node crates/hermes-desktop/tests/ui_controllers_test.mjs`.
- **Commits & cleanliness:** ignore runtime DBs (`default-state/*.db*`), `old_dont_use/`, `_junk_*/`, and `graphify-out/cache/`; run all tests + `.\build.ps1` before staging with `git add` and inspecting `git status --short`.

## Routing Table — working in X → read X

| Crate / Area | Primary Files | Covers |
|---|---|---|
| `crates/hermes-agent/` | `src/lib.rs`, `turn_loop.rs`, `tool_dispatch.rs`, `tool_schemas.rs`, `prompt.rs`, `turn_runtime.rs`, `memory_extract.rs`, `delegation_matrix.rs`, `approval.rs`, `compression.rs`, `moa.rs` | `AgentLoop`, turn loop, prompt builder, compression, `delegate_task`, Subagenten-Matrix, auto memory extractor, `SESSION_DELEGATIONS`, `SESSION_BG_JOBS` |
| `crates/hermes-gateway/` | `src/lib.rs`, `gateway_server/{mod,state,types,*_api,lifecycle}.rs`, `rpc.rs`, `api_parity.rs`, `local_models/`, `bots_and_cron.rs`, `build.rs` | Axum HTTP/SSE/WS, JSON-RPC 2.0, `TurnGate`, `spawn_bg_job_watcher`, subagent steer/tail/interrupt APIs, embedded UI build trigger |
| `crates/hermes-state/` | `src/lib.rs`, `ledger.rs` | `StateDb` SQLite WAL + FTS5, `TASK_PROFILE_DB` / `scope_profile_db`, profiles (`profiles_root()`), DPAPI `.env` Vault, `spawn-ledger.json` |
| `crates/hermes-tools/` | `src/lib.rs`, `guardrails.rs`, `process_registry.rs`, `toolsets.rs`, `tool_schemas.rs`, `browser*.rs` | Tool schemas & `ToolExecutor`, `GuardrailConfig`, `PROCESS_REGISTRY`, CDP browser, code kernel, vision/audio/TTS, session search |
| `crates/hermes-providers/` | `src/lib.rs`, `schema_sanitizer.rs` | OpenAI/Anthropic/Local SSE streaming, schema sanitization, token/usage accounting |
| `crates/hermes-platforms/` | `src/lib.rs`, `discord.rs`, `slack.rs`, `telegram.rs` | Messaging platform adapters & webhook/gateway bridges |
| `crates/hermes-plugins/` | `src/lib.rs`, `manifest.rs`, `runtime.rs`, `providers.rs`, `bridge*.rs` | Plugin manifests, hook runtime, provider plugins, platform plugin selection |
| `crates/hermes-skills/` | `src/lib.rs`, `store.rs`, `sources.rs`, `curator.rs` | Skill discovery, parsing, curator & Hub sync |
| `crates/hermes-desktop/` | `src/main.rs`, `ui/index.html`, `ui/css/app.css`, `ui/js/*.js`, `tests/ui_controllers_test.mjs` | Native `tao`/`wry` WebView2 shell, queue & subagent UI, `SETTINGS_SECTIONS`, Capabilities UI, controller test suite |
| `crates/hermes-cli/`, `crates/hermes-tui/` | `hermes-cli/src/{main,*_cli}.rs`, `hermes-tui/src/*.rs` | CLI subcommands, REPL, doctor/ops, Ratatui terminal UI |
| `crates/hermes-installer/` | `src/main.rs`, `payload/` | Self-contained Windows installer embedding `hermes-desktop.exe` + `hermes-cli.exe` |
| `skills/` | `skills/<name>/SKILL.md` | Built-in skills (`hermes-rust-port`, `subagent-delegation`, ...) |
