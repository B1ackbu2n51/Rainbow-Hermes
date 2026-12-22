<p align="center">
  <img src="assets/banner.png" alt="Rainbow Hermes" width="100%">
</p>

# Rainbow Hermes (Rusty Hermes) ☤

<p align="center">
  <a href="#in-plain-language-no-tech-jargon">Plain-Language Guide</a> |
  <a href="#features">Features</a> |
  <a href="#quick-install">Quick Install</a> |
  <a href="#what-the-installer-ships">Installer Scope</a> |
  <a href="#build-from-source--verify">Build &amp; Verify</a> |
  <a href="#documentation">Documentation</a> |
  <a href="#license--authors">License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Core-Rust%20%2B%20WebView%20UI-orange?style=for-the-badge&logo=rust" alt="Rust Core + WebView UI">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.6.4-blue?style=for-the-badge" alt="Version v0.6.4"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20(x86__64)-lightgrey?style=for-the-badge" alt="Windows and Linux x86_64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License: MIT"></a>
  <a href="https://github.com/NousResearch/hermes-agent"><img src="https://img.shields.io/badge/Forked%20from-Nous%20Research%20Hermes%20Agent-blueviolet?style=for-the-badge" alt="Forked from Nous Research Hermes Agent"></a>
</p>

**Rainbow Hermes (Rusty Hermes)** is a **fork and Rust rewrite** of [Nous Research's Hermes Agent](https://github.com/NousResearch/hermes-agent) — preserving core architecture, skills, workflows, and features from the original while adding native Rust components, desktop tooling, and original extensions. Its runtime core is a **17-crate Rust Cargo workspace** (`0` Electron and `0` mandatory Python/Node.js required for core chat, gateway, CLI, TUI, and native tools), paired with a **WebView desktop UI (vanilla-JS modules + HTML/CSS under strict CSP)**, an optional **stdio JSON-RPC Python plugin bridge**, and optional installer add-ons (Python 3.14, Node.js LTS, Faster-Whisper STT, Graphify MCP, Wireshark, Ghidra).

It implements persistent **Memory Learning** (`MEMORY.md`/`USER.md` with atomic locking, canonical `Key: Value` conflict superseding, lexical/paraphrase dedup, taint-gated quality-scored auto-extraction, and active-filtered hybrid FTS5/vector RRF recall), curated **Skill Learning** (`skill_manage` + `skills_guard` & Skills Hub), **40-provider routing** across 6 API protocols (Chat Completions, Responses API, Anthropic, Gemini, Bedrock, Vertex AI), **16 native messaging adapters** (Telegram, Discord, Slack, Matrix, Signal, Email IMAP/SMTP, WhatsApp Bridge & WhatsApp Cloud API, Microsoft Teams, Google Chat, IRC, LINE, Mattermost, ntfy, BlueBubbles, SimpleX), **pure-Rust Llama Prompt Guard 2 (`86M`/`22M`, `fail_closed` opt-in & error-hardened) + Stage-2 Untrusted-Data Shield**, ACP/MCP server modes, Windows/Linux Computer-Use, remote SSH/Modal/Daytona/Vercel sandboxes, autonomous Goals & live Kanban dispatching, live steering, OpenClaw migration (`rusty_hermes claw`), and offline batch/eval/RL trajectory generation (`rusty_hermes batch|eval|rl`).

Use any model you want — local **LM Studio (`:1234`)**, **Ollama (`:11434`)**, **vLLM (`:8000`)**, **managed local GGUF models**, **Nous Portal**, OpenRouter, OpenAI, Anthropic, or any custom OpenAI-/Anthropic-compatible endpoint. Switch providers anytime with `rusty_hermes model` or directly in the Desktop UI — no code changes, no lock-in.

> **Philosophy — Humanist Values & a Healthy Dose of *German Paranoia*:** While some post-trained US models and cloud-first agent stacks come pre-seasoned with Silicon Valley *"American values"* (looking at you with a wink, Nous Labs model post-training — huge respect for the MIT-licensed upstream agent, though!), **Rainbow Hermes** is built around **humanist values**, strict **user sovereignty**, and a healthy dose of ***German Paranoia*** regarding **Datenschutz (privacy) and security**: zero silent telemetry, auto-update pings disabled by default, local-first double-redacted diagnostics, honest OS-kernel sandbox boundaries (with loud warnings where Windows doesn't isolate filesystems), CLI-locked security toggles that a prompt or compromised WebView can never soften, and full model freedom so *you* decide which local or open weights run on your machine.

---

## In Plain Language (No Tech Jargon)

Not a programmer or AI researcher? Here is what **Rainbow Hermes** actually is and why you might like it:

- **Your private AI assistant — living on *your* computer:** Instead of locking your notes, files, and conversations into one big tech company's website, Rainbow Hermes is a fast desktop app for Windows and Linux that runs right on your PC.
- **You pick the brain — no subscription trap:** You can run **100% free, private AI models directly on your own computer** (so your words never even leave your room), or connect any cloud AI service you already use (like OpenAI, Anthropic Claude, Google Gemini, and dozens more) and switch anytime with two clicks.
- **Actually helps with everyday work:** Beyond chatting, Rainbow Hermes can search and summarize your documents, look things up on the web, analyze or test files, scripts, and images you drag right into the chat (safely read-only inside the sandbox), run background helpers neatly nested under your main chat, draft texts and **export single answers or whole chats** as Word-compatible documents (`.rtf`), web pages (`.html`), plain text (`.txt`), or Markdown, listen to your microphone and read answers out loud, remember your preferences across conversations, and even reply to you on **Telegram, Signal, WhatsApp, Discord, Slack, or Email**. Oh — and if you like, an interactive little desktop cat sits in the corner of your screen to keep you company.
- **Built with humanist values & *German Paranoia* about privacy:**
  - **No spying, no phone-home:** Rainbow Hermes does not track you, does not send hidden usage statistics, and never quietly uploads your data.
  - **Safety glass around risky actions:** Before touching important files or running actions on your real PC, it asks your permission first and puts untrusted web pages behind an extra safety shield so hidden tricks on websites cannot hijack your assistant.
  - **Honest security, no hype:** When a safety feature has limits (for example on Windows without extra isolation), the app tells you plainly instead of pretending everything is magic.
- **Easy to start — no coding needed:** Download the single installer from [Releases](https://github.com/B1ackbu2n51/Rainbow-Hermes/releases), double-click it, and follow the friendly **3-step DPI-aware setup wizard** (**Easy Mode** by default with a calm chat-first layout and no open console; switch to **Developer Mode** anytime with one click, available in German and English).

<details>
<summary><strong>🇩🇪 Auf Deutsch — einfach erklärt (ohne Fachchinesisch)</strong></summary>

Du bist kein Entwickler und kein KI-Spezialist? Kein Problem — kurz gesagt ist **Rainbow Hermes** das hier:

- **Dein eigener, privater KI-Assistent auf deinem Computer:** Statt deine Texte, Dateien und Fragen bei einem einzelnen Cloud-Konzern abzuladen, läuft Rainbow Hermes als schnelles Programm direkt auf deinem Windows- oder Linux-PC.
- **Du wählst das „Gehirn“ selbst — kein Abo-Zwang:** Du kannst **komplett kostenlose, lokale KI-Modelle direkt auf deinem eigenen Rechner** nutzen (dann verlässt kein einziges Wort dein Zimmer) — oder jeden Cloud-Anbieter verbinden, dem du vertraust, und jederzeit mit zwei Klicks wechseln.
- **Hilft wirklich im Alltag:** Rainbow Hermes kann nicht nur chatten, sondern auch deine Dateien durchsuchen, im Web recherchieren, per Drag-and-Drop in den Chat gezogene Dateien, Skripte und Bilder sicher schreibgeschützt in der Sandbox prüfen oder testen, Unteraufgaben übersichtlich einklappbar direkt unter dem Hauptchat bündeln, Texte schreiben und **einzelne Antworten oder ganze Chats** direkt für Word (`.rtf`), als Webseite (`.html`), Textdatei (`.txt`) oder Markdown speichern. Es hört auf Wunsch per Mikrofon zu, liest Antworten vor, merkt sich deine Vorlieben über mehrere Gespräche hinweg und ist sogar über **Telegram, Signal, WhatsApp, Discord, Slack oder E-Mail** erreichbar. Wer mag, kann sich außerdem eine kleine interaktive Desktop-Katze in die Ecke holen.
- **Humanistische Werte & eine gesunde Portion *German Paranoia* beim Datenschutz:**
  - **Kein Ausspionieren:** Keine versteckte Telemetrie, kein heimliches „Nach-Hause-Telefonieren“, keine automatischen Hintergrund-Pings.
  - **Du behältst immer das letzte Wort:** Bevor das Programm echte Änderungen auf deinem PC vornimmt, fragt es um Erlaubnis — und prüft fremde Webseiten extra, damit versteckte Tricks aus dem Internet deinen Assistenten nicht austricksen können.
  - **Ehrlich statt Marketing-Blabla:** Wo Schutzgrenzen liegen (z. B. unter Windows ohne zusätzliche Abschottung), sagt dir das Programm das offen ins Gesicht.
- **Einfach loslegen — ganz ohne Programmierkenntnisse:** Einfach den Installer aus den [Releases](https://github.com/B1ackbu2n51/Rainbow-Hermes/releases) herunterladen, starten und dem übersichtlichen **3-Schritte-Setup-Assistenten** folgen (startet im aufgeräumten **Easy-Modus** ohne Konsole; **Developer-Modus** jederzeit per 1-Klick umschaltbar, auf Deutsch und Englisch).

</details>

---

## Features

<table>
<tr><td><b>Strict-CSP Native Desktop App, Multi-Workspace, Setup Wizard &amp; Backend Hub</b></td><td>Native <code>tao</code>/<code>wry</code> shell (WebView2 on Windows, WebKitGTK on Linux, <code>withGlobalTauri: false</code>) backed by an Axum HTTP/SSE/WS + JSON-RPC 2.0 gateway (<code>127.0.0.1:8808</code>) under <b>strict CSP without <code>'unsafe-inline'</code> or <code>'unsafe-eval'</code></b> (28 vanilla-JS modules, hardened <code>csp-events.js</code> AST interpreter with DoS/gadget guardrails + <code>DOMPurify ALLOW_DATA_ATTR: false</code>, <b>0</b> inline <code>on*=</code> attributes). Includes **Easy Mode vs. Developer Mode** (`ui.experience_mode`, 3-step beginner quickstart vs. 5-step full onboarding wizard, calm default layout without open console, clean `clean-baseline-v2` defaults enforcing `1. Toolset > 2. Desktop-Plugin > 3. Skill` with **TimeLine ERP** strictly limited to TL builds), an **interactive Security &amp; Setup Onboarding Wizard** (live cross-process SQLite config sync via <code>PRAGMA data_version</code> &amp; CLI-hardening indicators), <b>Multi-Workspace management (<code>terminal.workspace_dirs</code>) &amp; Per-Chat Workspace assignment (<code>sessions.cwd</code>, Option A isolation)</b> with <b>Read-Only sandbox default (<code>permissions.sandbox_workspace_readonly=true</code>)</b>, per-folder <code>🔒 RO</code> / <code>✏️ RW</code> toggles (<code>terminal.sandbox_writable_dirs</code>), optional <b>Always-Mount (<code>/shared</code>, <code>off|ro|rw</code>)</b>, native OS folder picker &amp; <code>/cwd</code> command, <b>collapsible nested subagent trees in the sidebar</b> &amp; inline main-chat subagent approvals, <b>continuously resizable slim persistent chatbar</b> (<code>28 px</code> floor, automatic <code>.is-slim</code> layout, <code>localStorage</code> persistence &amp; double-click reset), <b>Screenrecord → Skill-Learn</b> (<code>🎥</code> zero-ffmpeg canvas RGB-MAD keyframe sampler up to <b>40 keyframes</b> / 24 MiB, always-visible <code>📷 Foto</code> snapshot, drag-&amp;-drop/paste image import, auto-scroll strip with <code>NEU</code> badge, optional Mic STT + <code>POST /api/skills/learn-from-recording</code> + fail-closed <code>skills_guard</code> review modal), <b>nested Skill Groups &amp; Sub-Skills</b> (<code>kind</code>/<code>group</code>/<code>includes</code>, <code>skill_manage(action="create_group")</code>, atomic <code>POST /api/skills/toggle-group</code>, collapsible group tree UI), <b>bidirectional Langflow Workflow-Bridge</b> (Connectors UI + downloadable <code>rainbow_hermes_component.py</code> + <code>POST /api/integrations/langflow/trigger</code>), <b>isolated persistent session sandbox (<code>/sandbox</code> / <code>$HERMES_SANDBOX_DIR</code> + subagent <code>/parent-sandbox:ro</code>)</b> &amp; <b>isolated read-only chat attachment sandbox (<code>/attachments</code> / <code>$HERMES_ATTACHMENTS_DIR</code>)</b> with automatic session/profile cleanup, <b>Sandbox → Preview, Download, Artifacts &amp; Project Promote bridge</b> (dedicated <code>🧪 Sandbox-Dateien</code> tab via <code>GET /api/artifacts/sandbox-files</code>, persistent <code>🧪 /sandbox</code> Side-Preview drawer, <code>POST .../to-artifact</code>, <code>POST .../promote</code>, <code>POST .../delete</code>, <code>GET .../download</code>, non-hijacking subagent preview artifacts), <b>interactive Live Sandbox Backend Status &amp; Diagnostics</b> (<code>GET /api/security/sandbox-status?refresh=1</code> probing Docker/Podman/WSL2/bwrap/OS with fix hints &amp; 1-click recheck), <b>strict per-session prompt freezing with KV-cache-safe <code>[RUNTIME-UPDATE]</code> deltas</b> (<code>session_runtime_state</code>/<code>session_runtime_deltas</code> preserved across forks &amp; reset on rewind), <b>Skills Catalog status &amp; sort filters</b> + multi-skill auto-preload (<code>0–8</code> skills), direct <b>Custom Endpoints &amp; Local/LAN/Tailscale Discovery</b> (optional lazy-loaded Local GGUF Model Manager), <b>live inference context-window sync</b> (LM Studio, Ollama <code>/api/ps</code>+<code>/api/show</code>, llama.cpp <code>/props</code>, vLLM <code>max_model_len</code> dynamically capping sliders/presets &amp; <code>model.auto_context_window</code>), <b>built-in LM Studio Monitor v2.1.0</b> (Command Center + standalone window: 3-stream <code>lms log stream</code> with live multi-slot Prefill-<code>%</code>, TTFT-calibrated KV-Cache Speedup &amp; pure input-token tracking, Thinking/Reasoning token metrics &amp; strict allowlisted <code>reasoning_effort</code> benchmarks up to 65,536 tokens, PDH GPU top-process/engine breakdown, <code>/api/v1/models</code> <code>MTP</code>/<code>MoE</code>/<code>Parallel</code>/<code>TTL</code> chips &amp; <code>1M</code> context display, HiDPI theme-aware charts with cold-prefill baseline &amp; log-X prompt scatter), sandboxed opaque-origin HTML/Canvas/Voxel/Mermaid previews (<code>POST /api/artifacts/preview-stage</code>, <code>connect-src 'none'</code>, exact-host/path CSP, and offline bundled <b>Three.js r187</b>, <b>Mermaid 12.4.1</b> &amp; <b>p5.js 2.4.0</b> served via 128-bit boot-nonce <code>/api/artifacts/preview-libs/{nonce}/{file}</code>), <b>Two-Stage Session Leases (1–720 min / 12 h, RAM-only: Stage 1 <code>workspace</code> RW-only vs. Stage 2 <code>full_host</code> Live-PC)</b> &amp; 1-shot <code>live_host</code> requests + <b>Two-Zone Approval (<code>security.sandbox_approval_mode</code>)</b>, <b>5-format single-message &amp; chat export</b> (<code>md</code>/<code>html</code>/<code>txt</code>/<code>rtf</code>/<code>json</code>, defaulting to clean answers without thinking + conditional <code>🧠 Thinking einschließen</code> toggle) + shared-KV-prefix forking, self-healing FTS5 search rebuild, <b>428-key DE/EN i18n</b>, 22 refined dark/light themes, Split-View, ConPTY/POSIX PTY terminals (with Chat-CWD sync, interactive `🐳 Sandbox-Shell`, `📎 To Chat` snippet capture, Zero-Trust `#pty-cli-stage-bar` CLI preview, and read-only `🤖 Agent-Live` stream), built-in `web` subagent default rule, dynamic context-aware `Terminal-Backend` settings, and interactive sitting-cat companions.</td></tr>
<tr><td><b>A real terminal, TUI &amp; multi-protocol Sprite Renderer</b></td><td>Full TUI (<code>hermes-tui</code> with <code>[HH:MM]</code> transcript timestamps &amp; <code>/fork</code>/<code>/export</code>) and 86-subcommand CLI (<code>rusty_hermes</code> / <code>hermes-cli</code> — collision-free with upstream Python/Electron <code>hermes</code>; incl. offline <code>rusty_hermes sessions export|fork</code>, <code>rusty_hermes sandbox status|build-image|test</code>, and <code>rusty_hermes security prompt-guard</code>) with dynamic <code>CommandRegistry</code> (<code>/api/commands</code>, Slack manifest, console <code>/ask</code>), multiline editing, slash-command &amp; <code>@</code>-mention autocomplete, multi-protocol terminal <b>Sprite Renderer</b> (<code>rusty_hermes pets</code> — Unicode 24-bit half-block, Kitty chunked RGBA, iTerm2 OSC 1337, DEC Sixel + 6 built-in pixel pets), and <code>rusty_hermes pm</code> per-target artifact resolver &amp; Termux runtime pools.</td></tr>
<tr><td><b>Local-first &amp; 40-provider cloud inference</b></td><td>Auto-discovery for LM Studio, Ollama, and vLLM, built-in <b>Local GGUF Model Manager &amp; HuggingFace Search</b> (<code>/api/local-models/*</code>), multi-GPU VRAM aggregation &amp; UMA/F16/growth-policy estimator, true incremental token-level SSE streaming, 40 built-in providers across Chat Completions, OpenAI Responses API (<code>/v1/responses</code>), Anthropic Messages, Gemini, AWS Bedrock (SigV4), Google Vertex AI, Provider OAuth (Device-Code &amp; Auth-Code+PKCE), and Nous Portal (<code>/api/portal</code>), live tool-schema sanitization + Nous-Hermes <code>&lt;tools&gt;</code> XML injection, multi-provider Image/Video generation, circuit-breaker health tracking, and MoA (Mixture of Agents).</td></tr>
<tr><td><b>81 registered tools, 59 static toolsets &amp; per-platform filtering</b></td><td>PowerShell/shell execution (<code>terminal_exec</code>, <code>process_manage</code> with SSH/Modal/Daytona/Vercel remote backends), fuzzy patching &amp; filesystem ops (<code>fs_*</code>, <code>search_files</code>, <code>patch</code>), 7 web-search/extract backends, CDP headless &amp; Cloud Browser, native Windows UIA &amp; Linux Computer-Use, Python code kernel, FTS5 <code>session_search</code>, <code>memory</code> (+ Mem0/Honcho/ByteRover), <b><code>markdown_docs</code></b> (<code>markdown_doc_write</code> for plans/analyses/handoff/debug logs + <code>folder_memory</code> for per-folder <code>FOLDER_MEMORY.md</code> auto-injected at Turn 1), <b><code>langflow</code></b> opt-in bidirectional workflow bridge (<code>langflow_list_flows</code>, <code>langflow_run</code> with fail-closed allowlist &amp; DNS-pinned SSRF protection), <code>skills_*</code> (incl. nested groups via <code>create_group</code>), <code>email_*</code>/<code>sms_send</code>, <code>delegate_task</code>, <code>send_session_message</code>, <code>goal_manage</code>, <code>clarify</code>, <code>kanban_*</code> (15 tools), native <code>disk-cleanup</code> &amp; <code>security-guidance</code> plugins, and semantic <code>LoopGuard</code> (<code>RepeatedTargetFailure</code>, <code>ErrorStreak</code>, <code>RedundantReadOnlyProbe</code>, QLoRA <code>DegenerateOutputRepetition</code> + intra-batch read-only deduplication + <code>agent.max_iterations</code>). Per-platform toolset filtering (22 platforms, <code>platform.&lt;name&gt;.toolsets</code> in CLI &amp; Desktop UI) scopes schemas cleanly for 4B–27B models.</td></tr>
<tr><td><b>Test Controller, Security Regression, Fuzz/Differential &amp; Reliability</b></td><td>Reproducible <b>Automated Security Regression Report</b> (<code>hermes-dev-tools security-report</code>, schema <code>1.2</code> with commit-bound Git/toolchain provenance → JSON + Markdown single-source-of-truth counts, <code>unsafe</code> inventory &amp; CI gates) + <code>scripts/verify-release-v0.4.0.ps1</code>, <b>Rainbow Hermes Test Controller</b> (<code>rusty_hermes test-controller</code>, <code>--verify-repro</code>, fail-closed <code>--live</code> LLM grading), <b>77-test Adversarial Red-Team Suite</b>, <b>14-test Memory (Q1–Q6) &amp; Multi-Agent (R1–R7) Reliability Suite</b>, <b>20-test Fuzz, Differential, Evasion &amp; Novel Red-Team Suite</b>, <b>100–1,000-Turn Multi-Profile &amp; Live-Model Soak Harness</b>, <b>86-test Critical-Boundaries Audit</b>, 7-pillar Commit/CI Alignment Gate, <b>External &amp; Harness Audit Reports (<code>v0.5.7</code>–<code>v0.5.11</code>)</b> &amp; <b><code>unsafe</code> Audit Report</b>, and <b>5,922 literal <code>#[test]</code> attributes</b> (<code>0</code> test macros, <code>0</code> Clippy warnings).</td></tr>
<tr><td><b>ACP Engine, MCP Server, OpenClaw &amp; RL Harness</b></td><td>Native JSON-RPC 2.0 editor engine (<code>rusty_hermes acp</code>, strict <code>acp*</code> session isolation), MCP Server over stdio and hardened fail-closed Streamable HTTP (<code>rusty_hermes mcp serve</code>, <code>POST /api/mcp/serve</code>, DB toolset intersection &amp; redacted resources), remote orchestration (<code>/api/runs</code>, <code>/api/jobs</code>, <code>rusty_hermes peer run|status|stop</code>), OpenClaw workspace/skill migration (<code>rusty_hermes claw migrate|cleanup</code>, <code>rusty_hermes import-agent openclaw</code>), concurrent JSONL Batch/Eval execution (<code>rusty_hermes batch|eval</code>), and built-in RL environments + ShareGPT trajectory exporter/compressor (<code>rusty_hermes rl</code>).</td></tr>
<tr><td><b>Live Steering, Subagent Inheritance, Autonomous Goals &amp; Kanban Engine</b></td><td>Soft &amp; immediate interrupt steering (<code>steer_turn_with_options</code>, teardown inbox drain so live steers are never dropped) with multimodal attachments, single-mutex atomic <code>TurnGate</code>, <b>Monotonic Subagent Inheritance Matrix</b> (<code>workspace_scope</code>, <code>sandbox_policy</code> with 1&times;-per-session interactive prompt default or explicit Matrix lock, <code>approval_policy</code>, collapsible sidebar subagent tree &amp; inline main-chat approvals), cooperative <code>delegation.pause</code>/<code>resume</code> + parent-abort propagation &amp; per-root tree spawn caps, cross-session direct messages via <code>send_session_message</code> &amp; <code>session_inbox</code>, long-running autonomous Goals (<code>/goal</code>, <code>goal_manage</code>, <code>/api/goals</code>) with step/token/duration budgets &amp; guardrailed <code>verify_command</code> gates, and live <code>kanban_supervisor</code> dispatching with SQLite <code>busy_timeout</code>, unique idempotency keys, atomic rollback &amp; global ESTOP.</td></tr>
<tr><td><b>Three-tier learning &amp; multi-profile isolation</b></td><td>Separates <b>Memory Learning</b> (profile-scoped <code>MEMORY.md</code>/<code>USER.md</code> with per-path mutex + atomic writes, canonical <code>Key: Value</code> superseding, lexical/paraphrase Jaccard dedup, expiry pruning, taint-gated quality-scored <code>memory.auto_extract</code>, and active-filtered hybrid FTS5 + vector RRF recall), <b>Skill Learning</b> (reusable <code>SKILL.md</code> bundles compatible with <a href="https://agentskills.io">agentskills.io</a> gated by <code>skills_guard</code>), and <b>Offline Trajectory Export</b> (<code>rusty_hermes rl</code> ShareGPT JSONL), backed by isolated per-profile SQLite WAL databases (<code>TASK_PROFILE_DB</code> / <code>RUSTY_HERMES_PROFILE</code>) and optional Graphify knowledge-graph MCP.</td></tr>
<tr><td><b>Local audio &amp; 16 native messaging adapters</b></td><td>Built-in Faster-Whisper local STT (including PyAV &ge; 19 shim), Edge / bundled offline Piper / Kokoro HTTP / Windows SAPI / Cloud TTS, plus 16 native Rust adapters: <b>Telegram</b>, <b>Discord</b>, <b>Slack</b>, <b>Matrix</b>, <b>Signal</b>, <b>Email</b> (IMAP/SMTP), <b>WhatsApp</b> (Bridge REST), <b>WhatsApp Cloud</b>, <b>Microsoft Teams</b>, <b>Google Chat</b>, <b>IRC</b>, <b>LINE</b>, <b>Mattermost</b>, <b>ntfy</b>, <b>BlueBubbles</b>, and <b>SimpleX</b> with canonical anti-spoofing allowlists, live DM steering, unified 15-min TTL pairing, hot-reload &amp; delivery monitor in UI, and optional Python bridge fallback.</td></tr>
<tr><td><b>OS-Kernel Sandboxing, Session Sandbox, Attachment Sandbox, Root Process Tree &amp; Zero-Trust Security</b></td><td><b>Native Rust Llama Prompt Guard 2 (<code>86M</code> / <code>22M</code>)</b> via Candle DeBERTa-v2 (<code>prompt_guard.rs</code>; defaults: <code>enabled=auto</code>, <code>fail_closed=false</code> opt-in, <code>scan_workspace_code=false</code>; when <code>fail_closed=true</code>, missing weights, corrupt loads, inference errors, and <code>spawn_blocking</code> panics fail closed!) + <b>Stage-2 Untrusted-Data Shield</b> (<code>security.untrusted_stage2=true</code> default: surgical line quarantine + randomized canary tags + <code>TurnTaintTracker</code> output redaction), OS-kernel process isolation &amp; unified <b>Root Process Tree</b> (<b>Linux:</b> <code>PR_SET_CHILD_SUBREAPER</code>, <code>PR_SET_DUMPABLE=0</code>, minimal Landlock LSM with private <code>0700</code> temp dir + <code>ACCESS_FS_RO_NOEXEC</code> for <code>/attachments</code> &amp; <code>/parent-sandbox</code> + per-folder RO/RW workspace rules + 15-insn <code>seccomp-bpf</code> <code>AF_INET</code>/<code>AF_INET6</code>/<code>AF_PACKET</code>/<code>AF_VSOCK</code> + <code>io_uring</code> block, least-privilege <code>bwrap --unshare-all</code> preferred by <code>auto</code> without root <code>/</code> bind, &amp; <code>docker</code>/<code>podman</code> with embedded hardened <a href="Dockerfile.sandbox">Dockerfile.sandbox</a> <code>hermes-sandbox:dev</code>/<code>minimal</code>; <b>Windows:</b> Nested Root Job Object <code>KILL_ON_JOB_CLOSE | BREAKAWAY_OK</code> on <code>hermes-desktop</code> for atomic child/grandchild cleanup + zero-race <code>CREATE_SUSPENDED</code> Win32 Job Objects &amp; <code>CreateRestrictedToken</code> across spawn paths, <i>without</i> filesystem/network namespace isolation under the same user SID — surfaced with explicit warnings &amp; plugin isolation-tier badges in UI/CLI; use <code>wsl_bwrap</code> or <code>docker</code> for true namespace isolation against sensitive host data), <b>isolated persistent session sandbox</b> (<code>&lt;hermes_data&gt;/sandboxes/&lt;profile_sha256&gt;/&lt;session_sha256&gt;/</code> outside <code>scratch/</code>, RW <code>/sandbox</code> + RO subagent <code>/parent-sandbox</code>, dangling-symlink &amp; <code>O_NOFOLLOW</code> defense) &amp; <b>isolated read-only chat attachment &amp; skills sandboxes</b> (<code>/attachments:ro</code> / <code>$HERMES_ATTACHMENTS_DIR</code> &amp; <code>/skills:ro</code> / <code>$HERMES_SKILLS_DIR</code>, fail-closed ancestor overlap &amp; host-only guardrail checks, sanitized container <code>TZ</code> + <code>tzdata</code>), <b>Read-Only workspace default in Sandbox</b> with per-folder RW opt-in, optional <code>/shared</code> Always-Mount (<code>off|ro|rw</code>), <b>Two-Stage Session Leases (Stage 1 <code>workspace</code> RW-only keeping container/network isolation vs. Stage 2 <code>full_host</code> Live-PC, 1–720 min / 12 h, RAM-only, external sessions blocked)</b> + <b>Two-Zone Approval (<code>security.sandbox_approval_mode</code>, disabled under <code>strict</code>)</b>, OS credential-store blocking, <b>default atomic <code>0600</code> CSPRNG loopback auth + per-IP Auth &amp; Pairing rate-limiting (HTTP 429)</b> + explicit opt-in <code>trusted_proxy_header</code>, <b>strict CSP without <code>'unsafe-inline'</code></b> + <code>withGlobalTauri: false</code> + CLI-locked security/sandbox keys, unified DNS-pinning SSRF facade, closed-allowlist <code>TrustedBuiltin</code> plugins, handle-pinned MCP SHA-256 verification, <b>local-first <code>debug share</code></b>, non-downgradeable <code>manual</code> approval floor, <code>skills_guard</code>, DPAPI-wrapped Windows <code>master.key</code> / PBKDF2-HMAC-SHA256 / AEAD-encrypted MCP OAuth tokens, fail-closed Ed25519-signed staged updater, and <code>deny.toml</code> + CI <code>cargo-deny</code>/<code>cargo-audit</code>. See <a href="SECURITY.md">SECURITY.md</a> &amp; <a href="reports/verification/security-boundary-audit.md">security-boundary-audit.md</a>.</td></tr>
</table>

---

## Quick Install

Prebuilt self-contained offline installers and packages are distributed via **GitHub Releases** (with `SHA256SUMS.txt` and Ed25519 `SHA256SUMS.txt.sig` signatures).

### Windows (`x86_64`)

1. Download **`hermes-installer-v0.6.4.exe`** from the latest Release.
2. Run the installer (modern DPI-aware **3-Step Win32 GUI Wizard**, or headless CLI `--dir <path> --cli --experience-mode easy|developer --security-profile strict --allow-live-lease --sandbox-backend wsl_bwrap --with-prompt-guard --prompt-guard-fail-closed`; for Docker/Podman add `--sandbox-backend docker --build-sandbox-image` to build and activate `hermes-sandbox:dev` automatically). It detects existing custom installations automatically, replaces running binaries transactionally (`.old` hot-swap + rollback + stale `.old` cleanup), installs by default into `%LOCALAPPDATA%\Rusty_Hermes\bin` (keeping user data/DB in `%LOCALAPPDATA%\rusty-hermes`), creates Desktop & Start-Menu shortcuts, provisions `hermes-uninstaller.exe` + registers **Windows "Apps & Features"** uninstall (`hermes-installer --uninstall [--purge-data]`), includes a **Guided Experience Mode, Security Profile & Sandbox Backend Selector** right before first launch (*Easy* vs. *Developer*, *Standard*, *Strict + Live-PC-Lease*, *Strict / Zero-Trust* + *Auto / WSL2 bwrap / Docker / OS* with concise impact explanations, automatic WSL2 `bubblewrap` setup, and optional `hermes-sandbox:dev` container image build), and offers checkboxes/flags for optional extras including **Llama Prompt Guard 2 (`86M`, Meta Llama 4 Community License)**, Python `3.14.11` (SHA-256 & PSF Authenticode verified), Node.js LTS `v26.15.0` (SHA-256 & OpenJS Authenticode verified), Faster-Whisper STT, Graphify, Wireshark, and Ghidra (automatically enabling Ghidra/Graphify/Wireshark plugins/skills only when detected or installed).

### Linux (`x86_64`)

**Option A — Self-contained offline installer:**
```bash
chmod +x hermes-installer-linux-x86_64-v0.6.4
./hermes-installer-linux-x86_64-v0.6.4            # interactive CLI (guided Experience Mode, Security Profile & Sandbox Setup, Prompt Guard 2 & optional tools)
# or unattended with Experience Mode, Security Profile, Prompt Guard 2 (86m | 22m | both) & Sandbox Hardening:
./hermes-installer-linux-x86_64-v0.6.4 --dir ~/.local/bin --experience-mode easy --security-profile strict --allow-live-lease --sandbox-backend auto --with-prompt-guard --prompt-guard-variant 86m --prompt-guard-fail-closed
```

**Option B — Debian / Ubuntu `.deb` package:**
```bash
sudo apt install ./rusty-hermes_0.6.4_amd64.deb
```

### What the Installer Ships

| Category | Components | Offline / Delivery Behavior |
| --- | --- | --- |
| **100% Offline Embedded Core** | `hermes-desktop[.exe]` (`rusty-hermes-desktop[.exe]`), `rusty_hermes[.exe]` (`hermes-cli[.exe]` — CLI, TUI, Gateway, ACP, MCP, Candle Prompt Guard 2 engine; collision-free with upstream Python/Electron `hermes`), `hermes-uninstaller[.exe]` (+ Windows Apps &amp; Features, `rusty-hermes://` protocol &amp; Start-Menu entry), `WebView2Loader.dll` &amp; `liblzma-5.dll` (Windows), default skills/plugins/MCP templates, `capability-seed.json`, `SOUL.md`, `AGENTS.md` | **Embedded directly inside the single installer binary.** Works 100% offline with zero network calls; installs to `%LOCALAPPDATA%\Rusty_Hermes\bin` (Windows) / `~/.local/bin` (Linux); upgrades and default uninstall preserve `hermes.db`, profiles, models, and custom `SOUL.md`/`AGENTS.md` (optional `--purge-data` deletes state). |
| **Optional Setup Downloads** *(GUI checkboxes / `--with-*` CLI flags)* | **Llama Prompt Guard 2 (`86M` ~1.06 GB / `22M` ~270 MB Safetensors, Meta Llama 4 Community License)** (`--with-prompt-guard`, `--prompt-guard-variant 86m\|22m\|both`), Python 3.14 (`--with-python`), Node.js LTS (`--with-node`), Faster-Whisper STT + Edge/Piper offline German TTS (`de_DE-thorsten-medium.onnx`, CC0-1.0, SHA-256 verified) venv (`--with-voice`), Graphify MCP (`--with-graphify`), Wireshark/tshark (`--with-wireshark`), Ghidra SRE (`--with-ghidra`) | Auto-detected if already installed (never re-downloaded). Downloads fail-soft when offline and can be installed anytime later in **Desktop Settings** (e.g. `🛡️ Sicherheit → Prompt Guard 2 & Shield`) or via CLI. |
| **External Runtime Prerequisites** | **Windows:** Microsoft Edge WebView2 Runtime (preinstalled on Windows 10/11; automatic standalone browser `--app` fallback if absent). **Linux:** WebKitGTK 4.1 + GTK 3 (declared in `.deb` `Depends`). **LLM Inference:** Local LM Studio / Ollama / vLLM / GGUF runtime or a cloud provider API key / OAuth login. | Not bundled inside the core installer binary; configure local or cloud models anytime via `rusty_hermes model` or **Settings → Modell / Anbieter**. |

> **Safe Non-Destructive Upgrades & Strict Privacy Exclusion:** Re-running the installer (or upgrading via `.deb`) updates binaries atomically, refreshes bundled plugins/skills/MCP templates while **backing up** any locally modified bundled skills to `backups/reinstall-<ts>/`, skips transient SQLite `.db-shm`/`.db-wal` sidecars, applies `capability-seed.json` via `INSERT OR IGNORE`, and **preserves** your existing `hermes.db`, settings, profile databases (`profiles/*/hermes.db`), `profiles.json`, `SOUL.md`, and `AGENTS.md`. Personal runtime memory files (`MEMORY.md`, `USER.md`, `MEMORY_ARCHIVE.md`, `FOLDER_MEMORY.md`) are **strictly excluded** from Git, Windows/Linux installers, and `.deb` packages.

### Troubleshooting

#### Built-in Updater (`rusty_hermes update` / Desktop `Über → Updates`)

Rainbow Hermes checks [GitHub Releases (`B1ackbu2n51/Rainbow-Hermes`)](https://github.com/B1ackbu2n51/Rainbow-Hermes/releases), fast-forward Git checkouts, Docker/Podman images, or **Nix flake/profile** updates (`auto` / `github` / `git` / `docker` / `nix` channels with pre-update SQLite backups and strict flake-ref validation). GitHub downloads verify **fail-closed** against `SHA256SUMS.txt` **and** its Ed25519 signature `SHA256SUMS.txt.sig` using the embedded release public key (`R8ZLdDhT5UAf7ojpB3Aazecx55CnujRA58vJamu6Z/k=`), stage the verified installer in memory (`0o600` non-executable on Unix), and **never** auto-execute it until explicitly confirmed (`POST /api/update/launch` or the UI confirmation button, with TOCTOU SHA-256 re-check).

#### Verify Release Checksums (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig`)

```powershell
# Windows (PowerShell)
Get-FileHash .\hermes-installer-v0.6.4.exe -Algorithm SHA256
```

```bash
# Linux
sha256sum -c SHA256SUMS.txt
```

> **Windows SmartScreen / Antivirus Notice:** Release binaries are Authenticode-unsigned, while `SHA256SUMS.txt` manifests are cryptographically signed with Ed25519 (`SHA256SUMS.txt.sig`). If Windows SmartScreen or Defender prompts on first launch, verify the SHA-256 hash against `SHA256SUMS.txt` first.

---

## Getting Started

```bash
hermes-desktop              # Launch the Rainbow Hermes Desktop UI
rusty_hermes                # Interactive CLI / TUI — start a conversation (collision-free with Python `hermes`)
rusty_hermes model          # Choose your LLM provider and model
rusty_hermes tools          # Configure enabled tools & toolsets
rusty_hermes config set     # Set individual config values
rusty_hermes config get     # Print individual config values
rusty_hermes gateway        # Start the local/messaging gateway
rusty_hermes dashboard      # Open & query the live Web-Dashboard (/dashboard & /api/dashboard/overview)
rusty_hermes update         # Check & stage GitHub Release, Git, Docker, or Nix flake/profile updates
rusty_hermes security audit # Supply-chain audit + honest OS/Windows sandbox isolation check
rusty_hermes security prompt-guard status   # Check / download / test Llama Prompt Guard 2 (86M/22M)
rusty_hermes sandbox status                 # Inspect active sandbox backend, image & container readiness
rusty_hermes sandbox build-image --activate # Build & activate embedded Dockerfile.sandbox (hermes-sandbox:dev|minimal)
rusty_hermes sandbox test                   # Run hardened offline read-only smoke test on sandbox image
rusty_hermes test-controller run --verify-repro # Run 6-domain Test Controller (or --live against local/cloud LLM)
rusty_hermes soak           # Run multi-profile endurance/soak harness (fault injection + SQLite WAL restarts)
rusty_hermes alignment      # Run the 7-pillar deterministic (or --live) Alignment Gate
rusty_hermes pets show      # Render built-in pixel pets (Unicode/Kitty/iTerm2/Sixel sprite renderer)
rusty_hermes batch          # Run concurrent JSONL task batches and write JSONL trajectories
rusty_hermes eval           # Grade batch runs with exact/substring/regex/json_keys checks
rusty_hermes rl list        # List built-in RL environments (run/compress/inspect ShareGPT JSONL)
rusty_hermes claw migrate   # Migrate OpenClaw configs/memories/skills safely (skills_guard gated)
rusty_hermes acp            # Start JSON-RPC 2.0 ACP editor integration server (stdio)
rusty_hermes mcp serve      # Start Hermes as an MCP Server (stdio)
rusty_hermes debug share    # Gather double-redacted diagnostic bundle locally (--upload opt-in)
rusty_hermes doctor         # Diagnose environment, DB, OS sandbox warnings, and provider issues
```

### Desktop, CLI & Messaging Quick Reference

| Action | Desktop / CLI | Messaging Platforms |
| --- | --- | --- |
| Start chatting | `hermes-desktop` or `rusty_hermes` | Configure gateway &amp; message your bot (pair via code) |
| Fresh conversation | `/new` or `/reset` (or Split-View `+`) | `/new` or `/reset` |
| Change model / endpoints | Model selector, **Settings → Modell → Benutzerdefinierte Endpunkte & Lokale Server**, or `/model` | `/model [provider:model]` |
| Provider OAuth / Portal | **Settings → Anbieter → OAuth-Logins & Nous Portal** | — |
| Prompt Guard 2 &amp; Shield | **Settings → Sicherheit → Prompt Guard 2 & Shield** or `rusty_hermes security prompt-guard` | Automatic on external web/browser/doc tool returns |
| Sandbox Container Image | `rusty_hermes sandbox build-image --activate` / `status` / `test` (or installer `--build-sandbox-image`) | Applies automatically to `docker`/`podman` sandbox tools |
| Chat Attachments &amp; Skills in Sandbox | Drag files/scripts/images into chat → read-only at `/attachments` (`$HERMES_ATTACHMENTS_DIR`, `📦` badge); skills mounted read-only at `/skills` (`$HERMES_SKILLS_DIR`) | Platform attachments staged read-only per session |
| Session Sandbox, Preview &amp; Promote | Persistent `/sandbox` (`$HERMES_SANDBOX_DIR`) + **🧪 Sandbox-Dateien** drawer (preview, download, audited **📂 Projekt** promote); workspaces RO by default (`🔒 RO` / `✏️ RW` toggle) + optional `/shared` Always-Mount | Isolated per-session `/sandbox` without host mutation |
| Two-Stage Session Lease | Composer **Live-PC** menu or `/live [15]` (**Stage 1 `workspace`**: configured folders RW, isolation kept) / `/live full [15]` (**Stage 2 `full_host`**: full Live-PC) / `/live off` / `/live 1shot` | Blocked fail-closed (`403`) for external sessions |
| Subagent Tree &amp; Matrix | Collapsible subagents in sidebar + **Command Center → Agents** (`workspace_scope`, `sandbox_policy`, `approval_policy`) | Inline approvals &amp; monotonic policy inheritance |
| Git Review &amp; Worktrees | Click `🌿` statusbar pill or Side-Tool **Git Review** tab | — |
| LM Studio Monitor v2.1.0 | **Command Center → ⚡ LM Monitor** or **🪟 Eigenes Fenster** (live Prefill-`%`, KV-Cache Speedup, Thinking tokens, GPU engines, multi-backend benchmarks) | — |
| Test Controller / Runs / Ops | **Command Center → 🧪 Qualität & System** or `rusty_hermes test-controller` | — |
| Switch profile / persona | Profile switcher or `/personality [name]` | `/personality [name]` |
| Autonomous Goal | `/goal <objective>`, `goal_manage`, or `/api/goals` | `/goal <objective>` |
| Live-steer active run | `/steer`, `/steer!`, or Composer `Steer`/`Interrupt` | Send DM while busy (`!` / `/steer! ` to interrupt) |
| Fork or export conversation | `/fork`, `/export [md\|html\|txt\|rtf\|json]`, `rusty_hermes sessions fork\|export`, or UI/message export menus | — |
| Compress context / usage | `/compress`, `/usage` | `/compress`, `/usage` |
| Browse, group &amp; learn skills | `/skills`, `/<skill-name>`, **Skill Groups** tree (`kind`/`group`/`includes`), or **`🎥` Screenrecord → Skill-Learn** | `/<skill-name>` |
| Langflow Workflow-Bridge | **Fähigkeiten → Connectors & Accounts** (`rainbow_hermes_component.py` + `POST /api/integrations/langflow/trigger`) &amp; opt-in `langflow` toolset | Inbound `langflow:` sessions isolated like external platforms |
| Interrupt active run | `Stop` button or `Ctrl+C` | `/stop` or `/abort` |

---

## Build from Source & Verify

Requires **Rust** (Edition 2024 toolchain), **Node.js** (for UI tests), and on Windows **MinGW-w64** (`x86_64-pc-windows-gnu`) or on Linux `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libssl-dev`, `liblzma-dev`.

```powershell
# Type-check & lint (zero warnings across all prod & test targets; add --target x86_64-pc-windows-gnu on Windows)
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings

# Run Rust, UI, Security Regression Report, Memory/Multi-Agent, Fuzz/Differential/Red-Team, Soak, Critical-Boundaries & Test Controller suites (5,922 literal #[test] attrs, 0 macros, 0 Clippy warnings)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-release-v0.4.0.ps1
# or run individual gates:
cargo test --workspace
cargo run -p hermes-dev-tools -- security-report --json reports/verification/security-regression-latest.json --markdown reports/verification/security-regression-latest.md
cargo test -p hermes-agent --test memory_and_multiagent_reliability_suite --test security_fuzz_differential_redteam_suite --test adversarial_redteam_suite --test alignment_gate --test soak_endurance_suite
cargo test -p hermes-gateway --test critical_boundaries_audit
cargo run -p hermes-dev-tools -- alignment --markdown alignment-report.md
cargo run -p hermes-dev-tools -- test-controller --verify-repro
cargo run -p hermes-dev-tools -- soak --max-turns 120 --profiles 3 --concurrency 3 --restart-every 12
cargo run -p hermes-dev-tools -- install-hooks .   # enables automatic .githooks/pre-commit on every commit
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# Optional: download & run native Rust Llama Prompt Guard 2 (86M / 22M, Meta Llama 4 Community License)
# Primary: meta-llama/Llama-Prompt-Guard-2-{22M,86M} (with HF_TOKEN); Fallback mirror: gravitee-io/Llama-Prompt-Guard-2-{22M,86M}-onnx
rusty_hermes security prompt-guard download --variant 86m
rusty_hermes security prompt-guard status

# Optional: run the 6-domain Test Controller, Alignment, or Multi-Profile Soak live against your local/cloud model
rusty_hermes test-controller run --live --endpoint http://127.0.0.1:1234/v1 --model unsloth/gemma-4-31b-it
rusty_hermes soak --live --endpoint http://127.0.0.1:1234/v1 --model unsloth/gemma-4-31b-it --max-turns 30 --profiles 2
rusty_hermes alignment --live

# Optional: generate or configure an Ed25519 release signing key (stored outside the repo)
cargo run --release -p hermes-dev-tools -- sign-keygen
$env:HERMES_SIGNING_KEY = "C:\path\to\ed25519-release.key"

# Complete Release Orchestrator (Windows Standard+TL, Linux Docker Standard+TL+.deb, 7-gate verify & Ed25519 sign — see docs/BUILD_SCRIPTS.md)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-all.ps1 -Version patch

# Or individual Windows / Linux Release Builds:
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -Variant Standard
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-linux.ps1 -Variant Standard
```

---

## Documentation

| Document | Description |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Developer &amp; AI assistant architecture, invariants, and crate overview |
| [`SECURITY.md`](SECURITY.md) | Guardrails, honest Windows/Linux sandbox matrix, exact Prompt Guard 2 &amp; Stage-2 defaults, CSP (`csp-events.js`), gateway auth &amp; vault |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history and release notes (`v0.6.4` down to `v0.1.0`) |
| [`docs/BUILD_SCRIPTS.md`](docs/BUILD_SCRIPTS.md) | Complete reference for `build-all.ps1`, `build.ps1`, `build-linux.ps1`, `bump-version.ps1`, variants, signing &amp; troubleshooting |
| [`Dockerfile.sandbox`](Dockerfile.sandbox) | Embedded hardened Alpine sandbox container image (`hermes-sandbox:dev` &amp; `minimal`, built via `rusty_hermes sandbox build-image --activate`) |
| [`reports/verification/security-regression-latest.md`](reports/verification/security-regression-latest.md) | Automated Security Regression (schema `1.2`, commit-bound provenance), `unsafe` Inventory &amp; Unified Test Counts (JSON + Markdown) |
| [`reports/rainbow_hermes_security_audit_v058.html`](reports/rainbow_hermes_security_audit_v058.html) &amp; [`reports/`](reports/) | Archived external Red-Team &amp; internal Harness security audits (`v0.4.4`–`v0.5.8`, remediated in `v0.5.8`–`v0.5.11`) |
| [`reports/verification/unsafe-audit-v0.4.0.md`](reports/verification/unsafe-audit-v0.4.0.md) | `v0.4.0` `unsafe` Audit Inventory, 6 Fixed UB/Soundness Findings &amp; Remaining FFI Audit Scope |
| [`reports/verification/external-audit-scope.md`](reports/verification/external-audit-scope.md) | External Security Audit Readiness Scope &amp; One-Command Reproducible Proofs (`scripts/verify-release-v0.4.0.ps1`) |
| [`reports/verification/security-boundary-audit.md`](reports/verification/security-boundary-audit.md) | Critical-Boundaries Audit, strict CSP UI, Prompt Guard 2 + Stage-2 Shield &amp; honest Linux/Windows OS threat-model matrix |
| [`reports/verification/live-model-evaluation.md`](reports/verification/live-model-evaluation.md) | Empirical live local-model evaluation (`v0.3.4` -> `v0.3.6`: `31B`, `27B`, `35B-A3B`, `4B`, Prompt Guard 2 `22M`/`86M`, QLoRA chaos test) |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Bundled frontend libs, native DLLs, **Prompt Guard 2 (Meta Llama 4 Community License &amp; HF/Mirror sources)**, Rust crate license audit &amp; runtimes |
| [`src/introduction.md`](src/introduction.md) &amp; [`src/architecture.md`](src/architecture.md) | Rust workspace architecture &amp; design (mdBook under `src/`) |
| [`src/porting-status.md`](src/porting-status.md) &amp; [`src/implementation.md`](src/implementation.md) | Crate/module reference and parity status |
| [Upstream Docs](https://hermes-agent.nousresearch.com/docs/) | Original Nous Research Hermes Agent documentation |

---

## License & Authors

- **License:** [MIT License](LICENSE) — Copyright (c) 2025 Nous Research, Copyright (c) 2026 B1ackbu2n51.
- **Authors & Contributors:** `B1ackbu2n51`, `Qwen 3.8 27B`, `Google Gemini`, `Nous Research`, `Hermes Rust Contributors`.
- **Upstream Attribution:** Based on [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) (MIT).
- **Third-Party Runtimes & Libraries:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
