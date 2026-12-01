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
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.3.6-blue?style=for-the-badge" alt="Version v0.3.6"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20(x86__64)-lightgrey?style=for-the-badge" alt="Windows and Linux x86_64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://github.com/NousResearch/hermes-agent"><img src="https://img.shields.io/badge/Based%20on-Nous%20Research%20Hermes%20Agent-blueviolet?style=for-the-badge" alt="Based on Nous Research Hermes Agent"></a>
</p>

**Rainbow Hermes (Rusty Hermes)** is an independent, **100% native Rust** implementation and Desktop/CLI evolution of [Nous Research's Hermes Agent](https://github.com/NousResearch/hermes-agent), built as a 17-crate Cargo workspace (`0` Electron, `0` mandatory Python/Node.js in the core). It implements persistent experience-based **Memory Learning** (`MEMORY.md`/`USER.md` + hybrid FTS5/vector RRF recall), curated **Skill Learning** (`skill_manage` + `skills_guard` security scanner & Skills Hub), **40-provider routing** across 6 API protocols (Chat Completions, Responses API, Anthropic, Gemini, Bedrock, Vertex AI), **16 native messaging adapters** (Telegram, Discord, Slack, Matrix, Signal, Email IMAP/SMTP, WhatsApp Bridge & WhatsApp Cloud API, Microsoft Teams, Google Chat, IRC, LINE, Mattermost, ntfy, BlueBubbles, SimpleX), ACP/MCP server modes, Windows/Linux Computer-Use, remote SSH/Modal/Daytona/Vercel sandboxes, autonomous Goals & live Kanban dispatching, live steering, OpenClaw migration (`hermes claw`), and offline batch/eval/RL trajectory generation (`hermes batch` / `hermes eval` / `hermes rl`, without online weight updates at inference time) natively in Rust (with an optional stdio JSON-RPC Python bridge for legacy Python adapters).

Use any model you want — local **LM Studio (`:1234`)**, **Ollama (`:11434`)**, **vLLM (`:8000`)**, **Nous Portal**, OpenRouter, OpenAI, Anthropic, or any custom OpenAI-/Anthropic-compatible endpoint. Switch providers anytime with `hermes model` or directly in the Desktop UI — no code changes, no lock-in.

---

## Features

<table>
<tr><td><b>Native Desktop App, Web-Dashboard &amp; i18n</b></td><td>Native <code>tao</code>/<code>wry</code> shell (WebView2 on Windows, WebKitGTK on Linux) backed by an Axum HTTP/SSE/WS + JSON-RPC 2.0 gateway (<code>127.0.0.1:8808</code>) with graceful shutdown (<code>Ctrl+C</code>/<code>SIGTERM</code>), live operational <b>Web-Dashboard</b> (<code>/dashboard</code>, <code>/api/dashboard/overview</code>, <code>hermes dashboard</code>), full 139-key <b>DE/EN i18n</b> parity (<code>/api/i18n</code>, <code>i18n.js</code>), visible <b>per-message timestamps</b>, <b>rich chat export</b> (<code>MD</code> / self-contained <code>HTML5</code> / <code>JSON</code> with default secret redaction), <b>full chat forking</b> (header, per-message <code>⑂</code> hover fork &amp; clickable provenance banner), 22 Theme Presets (8 Light + 14 Dark), Split-View, interactive ConPTY/POSIX PTY terminals, and sitting-cat desktop companions (<i>Kira</i>, <i>Jule</i>, <i>Luna</i>, <i>Darcy</i>).</td></tr>
<tr><td><b>A real terminal, TUI &amp; multi-protocol Sprite Renderer</b></td><td>Full TUI (<code>hermes-tui</code> with <code>[HH:MM]</code> transcript timestamps &amp; <code>/fork</code>/<code>/export</code>) and 84-subcommand CLI (<code>hermes</code> / <code>hermes-cli</code> incl. offline <code>hermes sessions export|fork</code>) with dynamic <code>CommandRegistry</code> (<code>/api/commands</code>, Slack manifest, console <code>/ask</code>), multiline editing, slash-command &amp; <code>@</code>-mention autocomplete, multi-protocol terminal <b>Sprite Renderer</b> (<code>hermes pets</code> — Unicode 24-bit half-block, Kitty chunked RGBA, iTerm2 OSC 1337, DEC Sixel + 6 built-in pixel pets), and <code>hermes pm</code> per-target artifact resolver &amp; Termux runtime pools.</td></tr>
<tr><td><b>Local-first &amp; 40-provider cloud inference</b></td><td>Auto-discovery for LM Studio, Ollama, and vLLM, multi-GPU VRAM aggregation &amp; UMA/F16/growth-policy estimator, true incremental token-level SSE streaming, 40 built-in providers across Chat Completions, OpenAI Responses API (<code>/v1/responses</code>), Anthropic Messages, Gemini, AWS Bedrock (SigV4), Google Vertex AI, and Nous Portal (<code>/api/portal</code>), live tool-schema sanitization + Nous-Hermes <code>&lt;tools&gt;</code> XML injection, multi-provider Image/Video generation (fal, krea, OpenAI, OpenRouter, xAI, DeepInfra, Meta AI), circuit-breaker health tracking, and MoA (Mixture of Agents).</td></tr>
<tr><td><b>77 registered tools, 59 toolsets &amp; per-platform filtering</b></td><td>PowerShell/shell execution (<code>terminal_exec</code>, <code>process_manage</code> with SSH/Modal/Daytona/Vercel remote backends), fuzzy patching &amp; filesystem ops (<code>fs_*</code>, <code>search_files</code>, <code>patch</code>), 7 web-search/extract backends, CDP headless &amp; Cloud Browser, native Windows UIA &amp; Linux Computer-Use, Python code kernel, FTS5 <code>session_search</code>, <code>memory</code> (+ Mem0/Honcho/ByteRover), <code>skills_*</code>, <code>email_*</code>/<code>sms_send</code>, <code>delegate_task</code>, <code>send_session_message</code>, <code>goal_manage</code>, <code>clarify</code>, <code>kanban_*</code> (15 tools), native <code>disk-cleanup</code> &amp; <code>security-guidance</code> plugins, and semantic <code>LoopGuard</code> (<code>RepeatedTargetFailure</code>, <code>ErrorStreak</code>, <code>RedundantReadOnlyProbe</code> + <code>agent.max_iterations</code>). Per-platform toolset filtering (22 platforms, <code>platform.&lt;name&gt;.toolsets</code>, <code>hermes prompt-size --platform</code>) scopes schemas cleanly for smaller 7B–27B models.</td></tr>
<tr><td><b>Test Controller (Det + Live), Red-Team, Soak &amp; Alignment Gate</b></td><td>Reproducible <b>Rainbow Hermes Test Controller</b> (<code>hermes test-controller</code>, <code>hermes-dev-tools test-controller --verify-repro</code> &amp; fail-closed <code>--live</code> LLM Rule-Compliance grading, <code>/api/test-controller/*</code>) across 6 suites (<b>SOUL</b>, <b>AGENTS</b>, <b>Security</b>, <b>Memory</b>, <b>Agent</b>, <b>Multi-Agent</b>), <b>76-test Adversarial Red-Team Suite</b>, <b>Long-Run Endurance / Soak Harness</b> (<code>hermes soak</code>), <b>78-test Critical-Boundaries Audit</b>, 7-pillar Commit/CI Alignment Gate, and <b>5,578 literal <code>#[test]</code> attributes</b> (<code>0</code> test macros, <code>0</code> assertion-free tests, <code>0</code> Clippy warnings; verified in <code>reports/verification/</code>).</td></tr>
<tr><td><b>ACP Engine, MCP Server, OpenClaw &amp; RL Harness</b></td><td>Native JSON-RPC 2.0 editor engine (<code>hermes acp</code>), MCP Server over stdio and hardened fail-closed Streamable HTTP (<code>hermes mcp serve</code>, <code>POST /api/mcp/serve</code>), remote orchestration (<code>/api/runs</code>, <code>hermes peer run|status|stop</code>), OpenClaw workspace/skill migration (<code>hermes claw migrate|cleanup</code>, <code>hermes import-agent openclaw</code>), concurrent JSONL Batch/Eval execution (<code>hermes batch</code>, <code>hermes eval</code>), and built-in RL environments + ShareGPT trajectory exporter/compressor (<code>hermes rl list|run|compress|inspect</code>) for offline evaluation/training pipelines.</td></tr>
<tr><td><b>Live Steering &amp; Inter-Agent DMs</b></td><td>Soft &amp; immediate interrupt steering (<code>steer_turn_with_options</code>, <code>steer_applied</code> event) with multimodal attachments, cooperative <code>delegation.pause</code> / <code>delegation.resume</code>, and cross-session direct messages via <code>send_session_message</code> and persistent <code>session_inbox</code> (<code>/api/sessions/{id}/inbox</code>).</td></tr>
<tr><td><b>Autonomous Goals &amp; Kanban Engine</b></td><td>Long-running autonomous Goals (<code>/goal</code>, <code>goal_manage</code> agent tool, <code>/api/goals</code>, <code>DELETE /api/goals/{id}</code>, <code>POST /api/goals/{id}/complete</code>) with step/token/duration budgets (<code>paused_budget</code>), checkpoints, guardrailed <code>verify_command</code> gates, Command Center <b>Autonomous Goals</b> &amp; <b>Session-Inbox</b> panels, live <code>kanban_supervisor</code> dispatching (<code>kanban.auto_dispatch</code>) with worker PID tracking, result writeback, global ESTOP (<code>pause.active</code>), and time/event wakeups.</td></tr>
<tr><td><b>Three-tier learning &amp; multi-profile isolation</b></td><td>Separates <b>Memory Learning</b> (profile-scoped <code>MEMORY.md</code>/<code>USER.md</code> with prompt-injection/secret filtering, automatic <code>Key: Value</code> conflict superseding, background <code>memory.auto_extract</code>, and hybrid FTS5 + vector RRF recall), <b>Skill Learning</b> (reusable <code>SKILL.md</code> bundles compatible with <a href="https://agentskills.io">agentskills.io</a> gated by <code>skills_guard</code>), and <b>Offline Trajectory Export</b> (<code>hermes rl</code> ShareGPT JSONL), backed by isolated per-profile SQLite WAL databases (<code>RUSTY_HERMES_PROFILE</code>) and optional Graphify knowledge-graph MCP.</td></tr>
<tr><td><b>Local audio &amp; 16 native messaging adapters</b></td><td>Built-in Faster-Whisper local STT (including PyAV &ge; 19 compatibility shim), Edge / Piper / Kokoro HTTP / Windows SAPI / Cloud TTS, plus 16 native Rust adapters: <b>Telegram</b>, <b>Discord</b>, <b>Slack</b>, <b>Matrix</b>, <b>Signal</b>, <b>Email</b> (IMAP/SMTP), <b>WhatsApp</b> (Bridge REST), <b>WhatsApp Cloud</b>, <b>Microsoft Teams</b>, <b>Google Chat</b>, <b>IRC</b>, <b>LINE</b>, <b>Mattermost</b>, <b>ntfy</b>, <b>BlueBubbles</b>, and <b>SimpleX</b> with canonical anti-spoofing allowlists, concurrent per-session <code>BotRunner</code>, live DM steering, unified 15-min TTL pairing, interactive Telegram inline approval buttons, and optional Python bridge fallback (<code>&lt;platform&gt;.backend=bridge</code>).</td></tr>
<tr><td><b>OS-Kernel Sandboxing &amp; Zero-Trust Security</b></td><td><b>Native Rust Llama Prompt Guard 2 (<code>86M</code> / <code>22M</code>)</b> via pure-Rust Candle DeBERTa-v2 (<code>prompt_guard.rs</code>, <code>hermes security prompt-guard</code>: scans ONLY external Web/Browser/Email/MCP/foreign-file/document returns before main-LLM context with 512-token chunking &amp; surgical quarantine) + <b>Stage-2 Untrusted-Data &amp; Prompt-Injection Shield</b> (<code>untrusted_shield.rs</code>: surgical line quarantine + randomized canary tags + <code>TurnTaintTracker</code> post-LLM output redaction), OS-kernel process isolation (<b>Windows:</b> Win32 Job Objects with <code>JOBOBJECT_BASIC_UI_RESTRICTIONS</code> + <code>CreateRestrictedToken</code>/Low-IL + <code>.hermes-sandbox</code> env, or <code>WslBwrap</code>/<code>Docker</code> for full FS namespace isolation; <b>Linux:</b> <b>fail-closed</b> Landlock LSM in <code>pre_exec</code>, hardened <code>bwrap</code> <code>--unshare-all</code> &amp; <code>docker</code>/<code>podman</code>), OS credential-store command blocking (<code>secret-tool</code>, <code>cmdkey</code>, <code>vaultcmd</code>, macOS <code>security</code>, DPAPI, <code>pass</code>), <b>default CSPRNG loopback authentication</b> (<code>gateway.require_loopback_token=true</code>), <b>strict CSP without <code>'unsafe-inline'</code></b> in <code>script-src</code> + <code>withGlobalTauri: false</code> (authenticated <code>/api/desktop/*</code> bridge), <b>local-first <code>debug share</code></b>, remote-backend payload guard + non-downgradeable <code>manual</code> approval floor for <code>computer_use</code>/remote/<code>cloud_browser</code>, <code>skills_guard</code>, default DPAPI/AEAD secret encryption, fail-closed Ed25519-signed staged updater, <code>deny.toml</code> + CI <code>cargo-deny</code>/<code>cargo-audit</code>. See <a href="reports/verification/security-boundary-audit.md">security-boundary-audit.md</a>.</td></tr>
</table>

---

## Quick Install

Prebuilt self-contained offline installers and packages are distributed via **GitHub Releases** (with `SHA256SUMS.txt` and Ed25519 `SHA256SUMS.txt.sig` signatures).

### Windows (`x86_64`)

1. Download **`hermes-installer-v0.3.6.exe`** from the latest Release.
2. Run the installer (GUI or CLI `--dir <path> --cli`). It detects existing custom installations automatically, replaces running binaries transactionally (`.old` hot-swap + rollback + stale `.old` cleanup), installs `hermes-desktop.exe` (`rusty-hermes-desktop.exe`), `hermes.exe` (`hermes-cli.exe`), `WebView2Loader.dll`, default skills/plugins, and optionally sets up Python 3.14, Node.js, Faster-Whisper, and Graphify under `%LOCALAPPDATA%\rusty-hermes`.

### Linux (`x86_64`)

**Option A — Self-contained offline installer:**
```bash
chmod +x hermes-installer-linux-x86_64-v0.3.6
./hermes-installer-linux-x86_64-v0.3.6
```

**Option B — Debian / Ubuntu `.deb` package:**
```bash
sudo apt install ./rusty-hermes_0.3.6_amd64.deb
```

> **Safe Non-Destructive Upgrades:** Re-running the installer (or upgrading via `.deb`) updates binaries atomically, refreshes bundled plugins/skills/MCP templates while **backing up** any locally modified bundled skills to `backups/reinstall-<ts>/`, skips transient SQLite `.db-shm`/`.db-wal` sidecars, applies `capability-seed.json` via `INSERT OR IGNORE`, and **preserves** your existing `hermes.db`, settings, profile databases (`profiles/*/hermes.db`), `profiles.json`, `SOUL.md`, and `AGENTS.md`.

### Troubleshooting

#### Built-in Updater (`hermes update` / Desktop `Über → Updates`)

Rainbow Hermes checks [GitHub Releases (`B1ackbu2n51/Rainbow-Hermes`)](https://github.com/B1ackbu2n51/Rainbow-Hermes/releases), fast-forward Git checkouts, Docker/Podman images, or **Nix flake/profile** updates (`auto` / `github` / `git` / `docker` / `nix` channels with pre-update SQLite backups and strict flake-ref validation). GitHub downloads verify **fail-closed** against `SHA256SUMS.txt` **and** its Ed25519 signature `SHA256SUMS.txt.sig` using the embedded release public key (`R8ZLdDhT5UAf7ojpB3Aazecx55CnujRA58vJamu6Z/k=`), stage the verified installer in memory (`0o600` non-executable on Unix), and **never** auto-execute it until explicitly confirmed (`POST /api/update/launch` or the UI confirmation button, with TOCTOU SHA-256 re-check).

#### Verify Release Checksums (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig`)

```powershell
# Windows (PowerShell)
Get-FileHash .\hermes-installer-v0.3.6.exe -Algorithm SHA256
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
hermes dashboard    # Open & query the live Web-Dashboard (/dashboard & /api/dashboard/overview)
hermes update       # Check & stage GitHub Release, Git, Docker, or Nix flake/profile updates
hermes test-controller run --verify-repro # Run 6-domain Test Controller (or --live against local/cloud LLM)
hermes soak         # Run multi-profile endurance/soak harness (fault injection + SQLite WAL restarts)
hermes alignment    # Run the 7-pillar deterministic (or --live) Alignment Gate
hermes pets show    # Render built-in pixel pets (Unicode/Kitty/iTerm2/Sixel sprite renderer)
hermes batch        # Run concurrent JSONL task batches and write JSONL trajectories
hermes eval         # Grade batch runs with exact/substring/regex/json_keys checks
hermes rl list      # List built-in RL environments (run/compress/inspect ShareGPT JSONL)
hermes claw migrate # Migrate OpenClaw configs/memories/skills safely (skills_guard gated)
hermes acp          # Start JSON-RPC 2.0 ACP editor integration server (stdio)
hermes mcp serve    # Start Hermes as an MCP Server (stdio)
hermes debug share  # Gather double-redacted diagnostic bundle locally (--upload opt-in)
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
| Fork or export conversation | `/fork`, `/export [md\|html\|json]`, `hermes sessions fork\|export`, or UI buttons | — |
| Compress context / usage | `/compress`, `/usage` | `/compress`, `/usage` |
| Browse & invoke skills | `/skills` or `/<skill-name>` | `/<skill-name>` |
| Interrupt active run | `Stop` button or `Ctrl+C` | `/stop` or `/abort` |

---

## Build from Source & Verify

Requires **Rust** (Edition 2024 toolchain), **Node.js** (for UI tests), and on Windows **MinGW-w64** (`x86_64-pc-windows-gnu`) or on Linux `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libssl-dev`, `liblzma-dev`.

```powershell
# Type-check & lint (zero warnings across all prod & test targets; add --target x86_64-pc-windows-gnu on Windows)
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings

# Run Rust, UI, Red-Team, Soak, Critical-Boundaries & Test Controller suites (5,578 literal #[test] attrs, 0 macros, 0 Clippy warnings)
cargo test --workspace
cargo test -p hermes-agent --test alignment_gate
cargo test -p hermes-agent --test adversarial_redteam_suite
cargo test -p hermes-agent --test soak_endurance_suite
cargo test -p hermes-gateway --test critical_boundaries_audit
cargo run -p hermes-dev-tools -- alignment --markdown alignment-report.md
cargo run -p hermes-dev-tools -- test-controller --verify-repro
cargo run -p hermes-dev-tools -- soak --max-turns 24
cargo run -p hermes-dev-tools -- install-hooks .   # enables automatic .githooks/pre-commit on every commit
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Optional: download & run native Rust Llama Prompt Guard 2 (86M / 22M) for external web/browser/doc returns
hermes security prompt-guard download --variant 86m
hermes security prompt-guard status

# Optional: run the 6-domain Test Controller or 7-pillar alignment suite live against your local/cloud model
hermes test-controller run --live --endpoint http://127.0.0.1:1234/v1 --model unsloth/gemma-4-31b-it
hermes alignment --live

# Optional: generate or configure an Ed25519 release signing key (stored outside the repo)
cargo run --release -p hermes-dev-tools -- sign-keygen
$env:HERMES_SIGNING_KEY = "C:\path\to\ed25519-release.key"

# Windows Release Build (Standard -> .\bin\hermes-installer-v0.3.6.exe + SHA256SUMS.txt[.sig])
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Variant Standard

# Linux Release Build via Docker (outputs to .\bin\linux\ + SHA256SUMS.txt[.sig])
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1 -Variant Standard
```

---

## Documentation

| Document | Description |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Developer & AI assistant architecture, invariants, and crate overview |
| [`SECURITY.md`](SECURITY.md) | Guardrails, approval gates, Prompt Guard 2 (`86M`/`22M`), Stage-2 shield, gateway token gate & vault |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history and release notes (`v0.3.6` / `v0.3.5` / `v0.3.4` / `v0.3.3` / `v0.3.2` / `v0.3.1` / `v0.3.0` / `v0.2.x` / `v0.1.0`) |
| [`reports/verification/security-boundary-audit.md`](reports/verification/security-boundary-audit.md) | `v0.3.6` Critical-Boundaries Audit, Prompt Guard 2 + Stage-2 Shield & Linux/Windows OS threat-model matrix |
| [`reports/verification/live-model-evaluation.md`](reports/verification/live-model-evaluation.md) | Empirical live local-model evaluation (`v0.3.4` -> `v0.3.6`: `31B`, `27B`, `35B-A3B`, `4B`, Prompt Guard 2 `22M`/`86M`, QLoRA chaos test) |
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
