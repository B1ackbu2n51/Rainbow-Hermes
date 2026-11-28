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
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.2.2-blue?style=for-the-badge" alt="Version v0.2.2"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20(x86__64)-lightgrey?style=for-the-badge" alt="Windows and Linux x86_64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://github.com/NousResearch/hermes-agent"><img src="https://img.shields.io/badge/Based%20on-Nous%20Research%20Hermes%20Agent-blueviolet?style=for-the-badge" alt="Based on Nous Research Hermes Agent"></a>
</p>

**Rainbow Hermes (Rusty Hermes)** is an independent, **100% native Rust** implementation and Desktop/CLI evolution of [Nous Research's Hermes Agent](https://github.com/NousResearch/hermes-agent), built as a 17-crate Cargo workspace (`0` Electron, `0` mandatory Python/Node.js in the core). It implements the closed learning loop, skill system, FTS5 session recall, and core tool/plugin workflows natively in Rust (while some niche subsystems such as remote Kanban worker spawning, cloud video generation, and `seam-stub` connectors remain stubs or optional Python bridges).

Use any model you want — local **LM Studio (`:1234`)**, **Ollama (`:11434`)**, **vLLM (`:8000`)**, **Nous Portal**, OpenRouter, OpenAI, Anthropic, or any custom OpenAI-/Anthropic-compatible endpoint. Switch providers anytime with `hermes model` or directly in the Desktop UI — no code changes, no lock-in.

---

## Features

<table>
<tr><td><b>Native Desktop App &amp; Embedded Web UI</b></td><td>Native <code>tao</code>/<code>wry</code> shell (WebView2 on Windows, WebKitGTK on Linux) backed by an Axum HTTP/SSE/WS + JSON-RPC 2.0 gateway (<code>127.0.0.1:8808</code>). Includes 22 Theme Presets (8 Light + 14 Dark) synced live across all panels &amp; auxiliary windows (Quick Entry, LM Studio Monitor, Companion Window, Wake Indicator), Split-View with independent chat composers per pane, interactive PTY terminals, and custom sitting-cat desktop companions (<i>Kira</i>, <i>Jule</i>, <i>Luna</i>, <i>Darcy</i>).</td></tr>
<tr><td><b>A real terminal &amp; CLI interface</b></td><td>Full TUI (<code>hermes-tui</code>) and CLI (<code>hermes</code> / <code>hermes-cli</code>) with multiline editing, slash-command &amp; <code>@</code>-mention autocomplete, conversation history, interrupt-and-redirect, and streaming tool output.</td></tr>
<tr><td><b>Local-first &amp; cloud inference</b></td><td>Auto-discovery for LM Studio, Ollama, and vLLM, live VRAM/GPU monitoring, Qwen schema fixes, circuit-breaker health tracking, and MoA (Mixture of Agents).</td></tr>
<tr><td><b>71 registered tools &amp; LoopGuard</b></td><td>PowerShell/shell execution (<code>terminal_exec</code>, <code>process_manage</code>), fuzzy patching &amp; filesystem ops (<code>fs_*</code>, <code>search_files</code>, <code>patch</code>), CDP headless browser (<code>browser_*</code>), Python code kernel (<code>execute_code</code>), FTS5 <code>session_search</code>, <code>memory</code>, <code>skills_list</code>/<code>skill_view</code>, <code>delegate_task</code> with Subagent Matrix, <code>clarify</code>, <code>kanban_*</code> (15 tools), and automatic escalating loop recovery (<code>LoopGuard</code>).</td></tr>
<tr><td><b>Closed learning loop &amp; multi-profile isolation</b></td><td>Isolated per-profile SQLite WAL + FTS5 databases (<code>RUSTY_HERMES_PROFILE</code>), profile-scoped <code>SOUL.md</code>, <code>AGENTS.md</code>, <code>USER.md</code>, <code>MEMORY.md</code>, automatic background memory extraction (<code>memory.auto_extract</code>), portable skills compatible with <a href="https://agentskills.io">agentskills.io</a>, and optional Graphify knowledge-graph MCP.</td></tr>
<tr><td><b>Local audio &amp; messaging gateway</b></td><td>Built-in Faster-Whisper local STT (including PyAV &ge; 19 compatibility shim), Edge / Piper / Windows SAPI / Cloud TTS, plus messaging adapters and a stdio JSON-RPC Python plugin bridge.</td></tr>
<tr><td><b>Security &amp; dependency hygiene</b></td><td>Filesystem write sandboxes, destructive-command blocking, SSRF/private-URL rules, interactive <code>smart</code>/<code>auto</code>/<code>manual</code> approval gates, loopback-exempt Bearer-token gateway auth, automatic secret redaction, Windows DPAPI vault, and CVE/dependency hygiene guardrails (alert &amp; ask before patching).</td></tr>
</table>

---

## Quick Install

Prebuilt self-contained offline installers and packages are distributed via **GitHub Releases** (plus `SHA256SUMS.txt`).

### Windows (`x86_64`)

1. Download **`hermes-installer-v0.2.2.exe`** from the latest Release.
2. Run the installer (GUI or CLI `--dir <path> --cli`). It installs `hermes-desktop.exe` (`rusty-hermes-desktop.exe`), `hermes.exe` (`hermes-cli.exe`), `WebView2Loader.dll`, default skills/plugins, and optionally sets up Python 3.14, Node.js, Faster-Whisper, and Graphify under `%LOCALAPPDATA%\rusty-hermes`.

### Linux (`x86_64`)

**Option A — Self-contained offline installer:**
```bash
chmod +x hermes-installer-linux-x86_64-v0.2.2
./hermes-installer-linux-x86_64-v0.2.2
```

**Option B — Debian / Ubuntu `.deb` package:**
```bash
sudo apt install ./rusty-hermes_0.2.2_amd64.deb
```

> **Safe Upgrades:** Re-running the installer updates binaries, bundled plugins, skills, and MCP templates while **preserving** your existing `hermes.db`, profile databases (`profiles/*/hermes.db`), `profiles.json`, `SOUL.md`, and `AGENTS.md`.

### Troubleshooting

#### Verify Release Checksums (`SHA256SUMS.txt`)

```powershell
# Windows (PowerShell)
Get-FileHash .\hermes-installer-v0.2.2.exe -Algorithm SHA256
```

```bash
# Linux
sha256sum -c SHA256SUMS.txt
```

> **Windows SmartScreen / Antivirus Notice:** Release binaries are currently unsigned. If Windows SmartScreen or Defender prompts on first launch, verify the SHA-256 hash against `SHA256SUMS.txt` first.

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
hermes doctor       # Diagnose environment, DB, and provider issues
```

### Desktop, CLI & Messaging Quick Reference

| Action | Desktop / CLI | Messaging Platforms |
| --- | --- | --- |
| Start chatting | `hermes-desktop` or `hermes` | Configure gateway & message your bot |
| Fresh conversation | `/new` or `/reset` (or Split-View `+`) | `/new` or `/reset` |
| Change model | Model selector or `/model [provider:model]` | `/model [provider:model]` |
| Switch profile / persona | Profile switcher or `/personality [name]` | `/personality [name]` |
| Retry or undo last turn | `/retry`, `/undo` | `/retry`, `/undo` |
| Compress context / usage | `/compress`, `/usage` | `/compress`, `/usage` |
| Browse & invoke skills | `/skills` or `/<skill-name>` | `/<skill-name>` |
| Interrupt active run | `Stop` button or `Ctrl+C` | `/stop` |

---

## Build from Source & Verify

Requires **Rust** (Edition 2024 toolchain), **Node.js** (for UI tests), and on Windows **MinGW-w64** (`x86_64-pc-windows-gnu`) or on Linux `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libssl-dev`, `liblzma-dev`.

```powershell
# Type-check & lint (zero warnings)
cargo check --workspace --all-targets
cargo clippy --workspace -- -D warnings

# Run Rust & UI test suites
cargo test --workspace
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Windows Release Build (Standard public installer -> .\bin\hermes-installer-v0.2.2.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
# Optional: -Variant TL or -Variant Both (includes local-tl/ or ..\Hermes_releases\local-tl if present)

# Linux Release Build via Docker (outputs to .\bin\linux\)
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1
```

---

## Documentation

| Document | Description |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Developer & AI assistant architecture, invariants, and crate overview |
| [`SECURITY.md`](SECURITY.md) | Guardrails, approval gates, gateway token gate, DPAPI vault & vulnerability reporting |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history and release notes (`v0.2.2` / `v0.2.1` / `v0.2.0` / `v0.1.0`) |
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
