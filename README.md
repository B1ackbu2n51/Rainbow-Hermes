<p align="center">
  <img src="assets/banner.png" alt="Rainbow Hermes" width="100%">
</p>

# Rainbow Hermes (Rusty Hermes) ☤

<p align="center">
  <a href="#features">Features</a> |
  <a href="#quick-install">Quick Install</a> |
  <a href="#build-from-source--verify">Build &amp; Verify</a> |
  <a href="#documentation">Documentation</a> |
  <a href="#license--authors">License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-100%25%20Native-orange?style=for-the-badge&logo=rust" alt="Rust 100% Native">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.2.5-blue?style=for-the-badge" alt="Version v0.2.5"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20(x86__64)-lightgrey?style=for-the-badge" alt="Windows and Linux x86_64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://github.com/NousResearch/hermes-agent"><img src="https://img.shields.io/badge/Based%20on-Nous%20Research%20Hermes%20Agent-blueviolet?style=for-the-badge" alt="Based on Nous Research Hermes Agent"></a>
</p>

**Rainbow Hermes (Rusty Hermes)** is an independent, **100% native Rust** implementation and Desktop/CLI evolution of [Nous Research's Hermes Agent](https://github.com/NousResearch/hermes-agent), built as a 17-crate Cargo workspace (`0` Electron, `0` mandatory Python/Node.js in the core). It implements the closed learning loop, skill system, hybrid FTS5 + vector session recall, autonomous Goals & Kanban dispatching, live steering, and core tool/plugin workflows natively in Rust (while some niche subsystems such as cloud video generation and `seam-stub` connectors remain stubs or optional Python bridges).

Use any model you want — local **LM Studio (`:1234`)**, **Ollama (`:11434`)**, **vLLM (`:8000`)**, **Nous Portal**, OpenRouter, OpenAI, Anthropic, or any custom OpenAI-/Anthropic-compatible endpoint. Switch providers anytime with `hermes model` or directly in the Desktop UI — no code changes, no lock-in.

---

## Features

<table>
<tr><td><b>Native Desktop App &amp; Embedded Web UI</b></td><td>Native <code>tao</code>/<code>wry</code> shell (WebView2 on Windows, WebKitGTK on Linux) backed by an Axum HTTP/SSE/WS + JSON-RPC 2.0 gateway (<code>127.0.0.1:8808</code>) with graceful shutdown (<code>Ctrl+C</code>/<code>SIGTERM</code>). Includes 22 Theme Presets (8 Light + 14 Dark) synced live across all panels &amp; auxiliary windows, Split-View with independent chat composers per pane, interactive PTY terminals (ConPTY/POSIX PTY), and custom sitting-cat desktop companions (<i>Kira</i>, <i>Jule</i>, <i>Luna</i>, <i>Darcy</i>).</td></tr>
<tr><td><b>A real terminal &amp; CLI interface</b></td><td>Full TUI (<code>hermes-tui</code>) and CLI (<code>hermes</code> / <code>hermes-cli</code>) with multiline editing, slash-command &amp; <code>@</code>-mention autocomplete, conversation history, interrupt-and-redirect, and streaming tool output.</td></tr>
<tr><td><b>Local-first &amp; cloud inference</b></td><td>Auto-discovery for LM Studio, Ollama, and vLLM, live VRAM/GPU monitoring, true incremental token-level SSE streaming on <code>/v1/chat/completions</code>, Qwen schema fixes, circuit-breaker health tracking, and MoA (Mixture of Agents).</td></tr>
<tr><td><b>73 registered tools &amp; LoopGuard</b></td><td>PowerShell/shell execution (<code>terminal_exec</code>, <code>process_manage</code>), fuzzy patching &amp; filesystem ops (<code>fs_*</code>, <code>search_files</code>, <code>patch</code>), CDP headless browser (<code>browser_*</code>), Python code kernel (<code>execute_code</code>), FTS5 <code>session_search</code>, <code>memory</code>, <code>skills_list</code>/<code>skill_view</code>, <code>delegate_task</code> with Subagent Matrix, <code>send_session_message</code>, <code>goal_manage</code>, <code>clarify</code>, <code>kanban_*</code> (15 tools), and automatic escalating loop recovery (<code>LoopGuard</code>).</td></tr>
<tr><td><b>Live Steering &amp; Inter-Agent DMs</b></td><td>Soft &amp; immediate interrupt steering (<code>steer_turn_with_options</code>, <code>steer_applied</code> event) with multimodal attachments, cooperative <code>delegation.pause</code> / <code>delegation.resume</code>, and cross-session direct messages via <code>send_session_message</code> and persistent <code>session_inbox</code> (<code>/api/sessions/{id}/inbox</code>).</td></tr>
<tr><td><b>Autonomous Goals &amp; Kanban Engine</b></td><td>Long-running autonomous Goals (<code>/goal</code>, <code>goal_manage</code> agent tool, <code>/api/goals</code>, <code>DELETE /api/goals/{id}</code>, <code>POST /api/goals/{id}/complete</code>) with step/token/duration budgets (<code>paused_budget</code>), checkpoints, guardrailed <code>verify_command</code> gates, Command Center <b>Autonomous Goals</b> &amp; <b>Session-Inbox</b> panels, live <code>kanban_supervisor</code> dispatching (<code>kanban.auto_dispatch</code>) with worker PID tracking, result writeback, global ESTOP (<code>pause.active</code>), and time/event wakeups.</td></tr>
<tr><td><b>Closed learning loop &amp; multi-profile isolation</b></td><td>Isolated per-profile SQLite WAL databases with a 4-connection read pool &amp; versioned migrations (<code>RUSTY_HERMES_PROFILE</code>), hybrid memory search (FTS5 + vector embeddings with RRF), profile-scoped <code>SOUL.md</code>, <code>AGENTS.md</code>, <code>USER.md</code>, <code>MEMORY.md</code>, automatic background memory extraction (<code>memory.auto_extract</code>), portable skills compatible with <a href="https://agentskills.io">agentskills.io</a>, and optional Graphify knowledge-graph MCP.</td></tr>
<tr><td><b>Local audio &amp; messaging gateway</b></td><td>Built-in Faster-Whisper local STT (including PyAV &ge; 19 compatibility shim), Edge / Piper / Kokoro HTTP / Windows SAPI / Cloud TTS, plus concurrent per-session messaging adapters (<code>BotRunner</code>) with live DM steering, unified 15-min TTL CLI + SQLite platform pairing with 1-click UI approve/revoke (<code>/api/platforms/pairings/revoke</code>), interactive Telegram inline approval buttons (<code>✅</code> / <code>🔁</code> / <code>⛔</code> via <code>callback_query</code>), Slack <code>v0:{ts}:{body}</code> replay protection, strict Discord username allowlists, <code>&lt;platform&gt;:&lt;chat_id&gt;</code> Cron delivery, delivery retry worker, and a stdio JSON-RPC Python plugin bridge.</td></tr>
<tr><td><b>OS-Kernel Sandboxing &amp; Zero-Trust Security</b></td><td>OS-kernel process isolation (Windows Job Objects, Unix process groups + <code>RLIMIT_AS</code>, active Linux Landlock LSM via <code>pre_exec</code> across foreground, background <code>ProcessRegistry</code>, <code>execute_code</code>, <code>terminal_exec</code> &amp; RPC <code>shell.exec</code>, plus hardened <code>bwrap</code> <code>--unshare-all</code>/<code>--tmpfs /home</code>/<code>/root</code> and <code>docker</code>/<code>podman</code> <code>--cap-drop=ALL</code>/<code>no-new-privileges</code>/<code>--user=65534:65534</code>), default at-rest secret encryption (Windows DPAPI &amp; Linux/macOS ChaCha20-Poly1305 AEAD backed by OS keyring / isolated <code>0o600</code> external keystore + encrypted <code>.env</code> at rest + About diagnostics &amp; 1-click encrypt), fail-closed Ed25519-signed staged updater (<code>SHA256SUMS.txt</code> + <code>SHA256SUMS.txt.sig</code> + explicit <code>POST /api/update/launch</code> confirmation), expanded secret-path &amp; redirect-aware SSRF guardrails, strict CSP + Markdown remote-media exfiltration blocking, OOB prompt-injection envelope sanitization, Zero-Trust desktop <code>HttpOnly; SameSite=Strict</code> cookie auth + CSRF <code>Origin</code>/<code>Sec-Fetch-Site</code> checks, Unix PTY <code>Arc&lt;OwnedFd&gt;</code> + <code>SIGKILL</code> escalation, interactive <code>smart</code>/<code>auto</code>/<code>manual</code> approval gates, and CI <code>cargo audit</code>.</td></tr>
</table>

---

## Quick Install

Prebuilt self-contained offline installers and packages are distributed via **GitHub Releases** (with `SHA256SUMS.txt` and Ed25519 `SHA256SUMS.txt.sig` signatures).

### Windows (`x86_64`)

1. Download **`hermes-installer-v0.2.5.exe`** from the latest Release.
2. Run the installer (GUI or CLI `--dir <path> --cli`). It installs `hermes-desktop.exe` (`rusty-hermes-desktop.exe`), `hermes.exe` (`hermes-cli.exe`), `WebView2Loader.dll`, default skills/plugins, and optionally sets up Python 3.14, Node.js, Faster-Whisper, and Graphify under `%LOCALAPPDATA%\rusty-hermes`.

### Linux (`x86_64`)

**Option A — Self-contained offline installer:**
```bash
chmod +x hermes-installer-linux-x86_64-v0.2.5
./hermes-installer-linux-x86_64-v0.2.5
```

**Option B — Debian / Ubuntu `.deb` package:**
```bash
sudo apt install ./rusty-hermes_0.2.5_amd64.deb
```

> **Safe Upgrades:** Re-running the installer updates binaries, bundled plugins, skills, and MCP templates while **preserving** your existing `hermes.db`, profile databases (`profiles/*/hermes.db`), `profiles.json`, `SOUL.md`, and `AGENTS.md`.

### Troubleshooting

#### Built-in Updater (`hermes update` / Desktop `Über → Updates`)

Rainbow Hermes checks [GitHub Releases (`B1ackbu2n51/Rainbow-Hermes`)](https://github.com/B1ackbu2n51/Rainbow-Hermes/releases) or fast-forward Git checkouts (`auto` / `github` / `git` channels). GitHub downloads verify **fail-closed** against `SHA256SUMS.txt` **and** its Ed25519 signature `SHA256SUMS.txt.sig` using the embedded release public key (`R8ZLdDhT5UAf7ojpB3Aazecx55CnujRA58vJamu6Z/k=`), stage the verified installer in memory (`0o600` non-executable on Unix), and **never** auto-execute it until explicitly confirmed (`POST /api/update/launch` or the UI confirmation button, with TOCTOU SHA-256 re-check).

#### Verify Release Checksums (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig`)

```powershell
# Windows (PowerShell)
Get-FileHash .\hermes-installer-v0.2.5.exe -Algorithm SHA256
```

```bash
# Linux
sha256sum -c SHA256SUMS.txt
```

> **Windows SmartScreen / Antivirus Notice:** Release binaries are Authenticode-unsigned, while `SHA256SUMS.txt` manifests are cryptographically signed with Ed25519 (`SHA256SUMS.txt.sig`). If Windows SmartScreen or Defender prompts on first launch, verify the SHA-256 hash against `SHA256SUMS.txt` first.

---

## Getting Started

```bash
hermes-desktop      # Launch the Rainbow Hermes Desktop UI
hermes              # Interactive CLI / TUI — start a conversation
hermes model        # Choose your LLM provider and model
hermes tools        # Configure enabled tools & toolsets
hermes config set   # Set individual config values
hermes config get   # Print individual config values
hermes gateway      # Start the local/messaging gateway
hermes update       # Check & stage signed GitHub Release or fast-forward Git updates
hermes doctor       # Diagnose environment, DB, and provider issues
```

### Desktop, CLI & Messaging Quick Reference

| Action | Desktop / CLI | Messaging Platforms |
| --- | --- | --- |
| Start chatting | `hermes-desktop` or `hermes` | Configure gateway &amp; message your bot (pair via code) |
| Fresh conversation | `/new` or `/reset` (or Split-View `+`) | `/new` or `/reset` |
| Change model | Model selector or `/model [provider:model]` | `/model [provider:model]` |
| Switch profile / persona | Profile switcher or `/personality [name]` | `/personality [name]` |
| Autonomous Goal | `/goal <objective>`, `goal_manage`, or `/api/goals` | `/goal <objective>` |
| Live-steer active run | `/steer`, `/steer!`, or Composer `Steer`/`Interrupt` | Send DM while busy (`!` / `/steer! ` to interrupt) |
| Retry or undo last turn | `/retry`, `/undo` | `/retry`, `/undo` |
| Compress context / usage | `/compress`, `/usage` | `/compress`, `/usage` |
| Browse & invoke skills | `/skills` or `/<skill-name>` | `/<skill-name>` |
| Interrupt active run | `Stop` button or `Ctrl+C` | `/stop` or `/abort` |

---

## Build from Source & Verify

Requires **Rust** (Edition 2024 toolchain), **Node.js** (for UI tests), and on Windows **MinGW-w64** (`x86_64-pc-windows-gnu`) or on Linux `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libssl-dev`, `liblzma-dev`.

```powershell
# Type-check & lint (zero warnings; add --target x86_64-pc-windows-gnu on Windows)
cargo check --workspace --all-targets
cargo clippy --workspace -- -D warnings

# Run Rust & UI test suites
cargo test --workspace
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Optional: generate or configure an Ed25519 release signing key (stored outside the repo)
cargo run --release -p hermes-dev-tools -- sign-keygen
$env:HERMES_SIGNING_KEY = "C:\path\to\ed25519-release.key"

# Windows Release Build (Standard or -Variant Both -> .\bin\hermes-installer-v0.2.5.exe + SHA256SUMS.txt[.sig])
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Variant Standard
# Optional: -Variant TL or -Variant Both (includes local-tl/ or ..\Hermes_releases\local-tl if present)

# Linux Release Build via Docker (outputs to .\bin\linux\ + SHA256SUMS.txt[.sig])
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1 -Variant Standard
```

---

## Documentation

| Document | Description |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Developer & AI assistant architecture, invariants, and crate overview |
| [`SECURITY.md`](SECURITY.md) | Guardrails, approval gates, gateway token gate, AEAD/DPAPI vault & vulnerability reporting |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history and release notes (`v0.2.5` / `v0.2.4` / `v0.2.2` / `v0.2.1` / `v0.2.0` / `v0.1.0`) |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Bundled frontend libs, native DLLs, Rust crate license audit & external runtimes |
| [`src/introduction.md`](src/introduction.md) & [`src/architecture.md`](src/architecture.md) | Rust workspace architecture & design (mdBook under `src/`) |
| [`src/porting-status.md`](src/porting-status.md) & [`src/implementation.md`](src/implementation.md) | Crate/module reference and parity status |
| [Upstream Docs](https://hermes-agent.nousresearch.com/docs/) | Original Nous Research Hermes Agent documentation |

---

## License & Authors

- **License:** [MIT License](LICENSE) — Copyright (c) 2025 Nous Research, Copyright (c) 2026 B1ackbu2n51.
- **Authors & Contributors:** `B1ackbu2n51`, `Qwen 3.8 27B`, `Google Gemini`, `Nous Research`, `Hermes Rust Contributors`.
- **Upstream Attribution:** Based on [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) (MIT).
- **Third-Party Runtimes & Libraries:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
