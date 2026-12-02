# Rusty Hermes - Development Guide

For AI coding assistants and developers working on `rusty-hermes`. This root file is the hub: workspace-wide invariants, crate layout, and the routing table. Read the target crate's `lib.rs` and submodules before editing. Kept <12k chars to load whole on every context window.

**Never give up on the right solution.**

## What Rusty Hermes Is

Native 100% Rust port of Hermes Agent running one shared core across CLI (`hermes-cli`, 84 subcommands), Axum HTTP/SSE/WS & JSON-RPC gateway (`hermes-gateway` + `hermes-platforms` with 16 native adapters), Ratatui TUI (`hermes-tui` + sprite renderer), and native WebView desktop (`hermes-desktop`: WebView2 on Windows, WebKitGTK on Linux, `withGlobalTauri: false`). Learns across sessions (`MEMORY.md`, `SOUL.md`, `USER.md`, `skills/`), delegates to async subagents (`delegate_task`), runs cron jobs, serves ACP/MCP, runs batch/eval/RL/soak/test-controller harnesses, migrates OpenClaw (`hermes claw`), and drives OS sandboxes (Win32 Job+RestrictedToken/WslBwrap, Linux Landlock/bwrap/Docker). Extended via **plugins, MCP servers, and skills**.

Two invariants shape every design decision:

- **Per-conversation prompt caching is sacred.** Mutating past context, swapping toolsets, reloading memories or rebuilding the system prompt mid-conversation breaks the cached prefix and multiplies cost/latency; only `maybe_compress_context` (`compression.rs`) compacts mid-run. Prompt-state changes defer to the next session unless explicitly requested.
- **The core is a narrow waist; capability lives at the edges.** Active `hermes-tools` schemas travel on every API call, so new *core* tools face a high bar. Put new capability in a CLI subcommand + skill (`skills/<name>/SKILL.md`), toolset-gated tool (`toolsets.*`), MCP server (`mcp_catalog.json`), or plugin (`hermes-plugins`).

## Contribution rubric

**Wanted:** real bug fixes (repro on `main`, exact file/line, whole class incl. REST/JSON-RPC/SSE paths); edge integrations wired into Settings/Capabilities; modular crate/JS refactors; extending shared helpers; behaviour tests (`cargo test` + `ui_controllers_test.mjs`) against isolated temp DBs.
**Rejected:** no-op hooks; env vars for non-secret config (`.env`/Vault = secrets only; config = SQLite `configs`); new core tools when `terminal_exec`/`fs_*` or a skill suffices; security "fixes" breaking features; telemetry; change-detector tests; dead `SETTINGS_SECTIONS` keys.
**Before calling it a bug,** check intent (`git log -p -S "<symbol>"`); profile isolation under `%LOCALAPPDATA%\rusty-hermes\profiles\<name>\` is deliberate.
**Security:** `GuardrailConfig` (`crates/hermes-tools/src/guardrails.rs`) and `approval.rs` govern command/path/URL rules and approvals (`smart`/`auto`/`manual`) across main turns and subagents.
**Footprint ladder:** extend existing code → CLI + skill → toolset-gated tool → plugin → MCP server → new core tool.

## Development Environment

<!-- os:windows -->
- **Canonical build & deploy** (Windows host, repo root): `powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Variant Standard` and `.\build-linux.ps1 -Variant Standard`. `build.ps1` compiles via MinGW (`x86_64-pc-windows-gnu`), syncs payload into `crates/hermes-installer/payload/`, rebuilds `hermes-installer.exe`, and deploys to `.\bin\` & `%LOCALAPPDATA%\Rusty_Hermes\bin\` with Ed25519-signed `SHA256SUMS.txt`. `build-linux.ps1` builds `.deb` + installer into `.\bin\linux\` via Docker.
- **Isolated tests:** use `tempfile::tempdir()` + `StateDb::open_at(...)` or `RUSTY_HERMES_STATE_ROOT`; never mutate `%LOCALAPPDATA%\rusty-hermes\` or `default-state/*.db*`.
<!-- /os:windows -->
<!-- os:linux -->
- **Linux runtime & tests:** `cargo build --release` / `cargo test --workspace`; use `tempfile::tempdir()` + `StateDb::open_at(...)`, never `~/.hermes/` or `default-state/*.db*`.
<!-- /os:linux -->
- **Verification** (exit `0`): `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (`5,602` tests, `0` macros), `hermes-dev-tools security-report`, `alignment_gate` + `adversarial_redteam_suite` + `soak_endurance_suite` + `critical_boundaries_audit` + `test-controller --verify-repro`, `node crates/hermes-desktop/tests/ui_controllers_test.mjs`.

## Project Structure

Workspace layout (`Cargo.toml`):

```
Hermes_rust/
├── Cargo.toml, Cargo.lock     # Workspace deps & lockfile
├── build.ps1                  # MinGW release build, installer payload sync & .\bin\ deploy
├── crates/
│   ├── hermes-agent/          # AgentLoop, turn_loop, untrusted_shield, prompt_guard (PG2 86M/22M), tool_dispatch/, prompt, approval, compression, moa, goals, loop_guard, alignment, test_controller, soak_harness, command_registry, native_plugins, eval_batch, rl_env
│   ├── hermes-gateway/        # Axum gateway_server/* (loopback auth), desktop_bridge, rpc/, acp_server, mcp_server, skills_hub, updater (+nix), i18n, dashboard_api, local_models/, bots_and_cron
│   ├── hermes-state/          # StateDb WAL+FTS5, TASK_PROFILE_DB, configs, secrets (DPAPI/AEAD), runtime_log, swapped, ledger
│   ├── hermes-tools/          # ToolExecutor, guardrails (+cred-store), sandbox (Landlock/Win32 Job+RestrictedToken/WslBwrap/bwrap/docker), toolsets (59), tool_call_parser, browser*, remote_env, computer_use, audio/vision, kanban
│   ├── hermes-providers/      # protocols (Chat/Responses/Anthropic/Gemini/Bedrock/Vertex), catalog (40), discovery, schema_sanitizer
│   ├── hermes-platforms/      # 16 native adapters (telegram, discord, slack, matrix, signal, email, whatsapp*, teams, gchat, irc, line, mattermost, ntfy, bb, simplex)
│   ├── hermes-plugins/, hermes-skills/, hermes-auth/, hermes-pm/  # native_plugins, skills_guard, resolver/termux
│   ├── hermes-cli/, hermes-tui/ # 83 CLI commands (*_cli, alignment, test-controller, openclaw_migrate); Ratatui TUI + sprite renderer
│   ├── hermes-desktop/        # tao/wry WebView, ui/ (index.html, 26 js/*.js incl. csp-events & backend-hub), ui_controllers_test.mjs
│   └── hermes-installer/, hermes-dev-tools/, hermes-testkit/, hermes-types/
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

- **No defensive clutter:** no dead flags, no silent error swallowing, no unconsumed settings; every `SETTINGS_SECTIONS` key (`index.html`) needs a Rust/JS consumer.
- **Never infer gateway process identity from argv alone:** verify via `spawn-ledger.json` (`crates/hermes-state/src/ledger.rs`, PID + port + identity).
- **Never hardcode `~/.hermes` or `%LOCALAPPDATA%\rusty-hermes`:** use `StateDb::state_root_dir()`, `profiles_root()`, `profile_db_path(...)`, `primary_skills_dir()`.
- **One process serves many profiles (`TASK_PROFILE_DB`):** any `tokio::spawn`, `TurnJob`, `DelegationJob`, or background watcher outside the synchronous request stack MUST capture `hermes_state::current_scoped_profile_db().unwrap_or_else(|| Arc::clone(&db))` and wrap its future in `hermes_state::scope_profile_db(profile_db, async move { ... })`. Unscoped spawns silently leak into the default profile DB.
- **Per-session turn serialization (`TurnGate`):** every chat entrypoint (`/api/chat`, `/api/sessions/{id}/chat/stream`, JSON-RPC `chat.send`/`turn.start`) must acquire `state.turn_gate.acquire_session(&session_id).await` or `try_mark_running`. Concurrent follow-ups belong in `HermesQueuePanel` (`queue-panel.js`).
- **Cargo & JS discipline:** pin shared deps in root `Cargo.toml`; keep `Cargo.lock` synced; preserve dual-mode UMD + static-guard hooks tested by `node crates/hermes-desktop/tests/ui_controllers_test.mjs`.
- **Commits & cleanliness:** ignore runtime DBs (`default-state/*.db*`), `old_dont_use/`, `_junk_*/`, and `graphify-out/cache/`; run all tests + `.\build.ps1` before staging with `git add` and inspecting `git status --short`.

## Routing Table — working in X → read X

| Crate / Area | Primary Files | Covers |
|---|---|---|
| `crates/hermes-agent/` | `src/lib.rs`, `turn_loop.rs`, `tool_dispatch/`, `tool_schemas.rs`, `prompt.rs`, `turn_runtime.rs`, `memory_extract.rs`, `delegation_matrix.rs`, `approval.rs`, `compression.rs`, `moa.rs`, `goals.rs`, `loop_guard.rs`, `eval_batch.rs`, `rl_env.rs` | `AgentLoop`, turn loop, prompt builder, compression, `delegate_task`, Subagenten-Matrix, auto memory extractor, Goals, `LoopGuard`, Batch/Eval/RL, `SESSION_DELEGATIONS`, `SESSION_BG_JOBS` |
| `crates/hermes-gateway/` | `src/lib.rs`, `gateway_server/{mod,state,types,*_api,lifecycle}.rs`, `rpc.rs`, `api_parity.rs`, `local_models/`, `bots_and_cron.rs`, `build.rs` | Axum HTTP/SSE/WS, JSON-RPC 2.0, `TurnGate`, `spawn_bg_job_watcher`, subagent steer/tail/interrupt APIs, embedded UI build trigger |
| `crates/hermes-state/` | `src/lib.rs`, `ledger.rs` | `StateDb` SQLite WAL + FTS5, `TASK_PROFILE_DB` / `scope_profile_db`, profiles (`profiles_root()`), DPAPI `.env` Vault, `spawn-ledger.json` |
| `crates/hermes-tools/` | `src/lib.rs`, `guardrails.rs`, `process_registry.rs`, `toolsets.rs`, `tool_schemas.rs`, `browser*.rs` | Tool schemas & `ToolExecutor`, `GuardrailConfig`, `PROCESS_REGISTRY`, CDP browser, code kernel, vision/audio/TTS, session search |
| `crates/hermes-providers/` | `src/lib.rs`, `schema_sanitizer.rs` | OpenAI/Anthropic/Local SSE streaming, schema sanitization, token/usage accounting |
| `crates/hermes-platforms/` | `src/lib.rs` + 16 adapters (`telegram`, `discord`, `slack`, `matrix`, `signal`, `email`, `whatsapp*`, `teams`, `google_chat`, `irc`, `line`, `mattermost`, `ntfy`, `bluebubbles`, `simplex`) | Native messaging platform adapters, canonical anti-spoofing allowlists, webhook signature gates |
| `crates/hermes-plugins/` | `src/lib.rs`, `manifest.rs`, `runtime.rs`, `providers.rs`, `bridge*.rs` | Plugin manifests, hook runtime, provider plugins, platform plugin selection |
| `crates/hermes-skills/` | `src/lib.rs`, `store.rs`, `sources.rs`, `curator.rs` | Skill discovery, parsing, curator & Hub sync |
| `crates/hermes-desktop/` | `src/{main,shell}.rs`, `ui/index.html`, `ui/js/*.js` (26 modules: `csp-events`, `backend-hub`, …), `tests/ui_controllers_test.mjs` | Native `tao`/`wry` shell, strict CSP (`0` inline `on*=`), Backend Hub, `SETTINGS_SECTIONS`, JS/XSS/CSP suites |
| `crates/hermes-cli/`, `crates/hermes-tui/` | `hermes-cli/src/{main,*_cli}.rs`, `hermes-tui/src/*.rs` | CLI subcommands, REPL, doctor/ops, Ratatui terminal UI |
| `crates/hermes-installer/` | `src/main.rs`, `payload/` | Self-contained Windows installer embedding `hermes-desktop.exe` + `hermes-cli.exe` |
| `skills/` | `skills/<name>/SKILL.md` | Built-in skills (`hermes-rust-port`, `subagent-delegation`, ...) |
