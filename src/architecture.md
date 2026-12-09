# Architektur

## Crates (17 Crates, Abhängigkeitsrichtung: unten → oben)

| Crate | Verantwortung |
|---|---|
| `hermes-types` | Gemeinsame Typen: `Role`, `Attachment`, JSON-RPC-Envelopes |
| `hermes-auth` | Credential-Pool & Secret-Store (`AuthStore`, `PooledCredential`, Sanitizer) |
| `hermes-state` | SQLite-Layer (WAL + 4 Read-Connections, FTS5 + Vektor-Embeddings mit RRF, Multi-Profile-Isolation `TASK_PROFILE_DB`, DPAPI-geschützter `master.key` / PBKDF2-HMAC-SHA256 / ChaCha20-Poly1305 AEAD Secrets, Per-Session `sessions.cwd` & `parent_session_id`, `spawn-ledger.json`) |
| `hermes-providers` | Inferenz-Anbindung für **40 Provider**: OpenAI Chat Completions & Responses API, Anthropic Messages, Gemini / Vertex AI, AWS Bedrock SigV4, LM Studio, Ollama, vLLM, Custom-Endpoints, lokale Discovery |
| `hermes-skills` | Skill-Discovery, Store, Hub-Quellen (`skills.sh`, GitHub-Taps, ClawHub), statischer Risiko-Scanner (`skills_guard`) & Curator |
| `hermes-pm` | Paketverwaltung (`lock`/`install`/`resolver`/`termux`/`environments`/`downloader`) für `rusty_hermes pm` |
| `hermes-plugins` | Native Plugins (`disk-cleanup`, `security-guidance`), `PluginSelection` & Python-Bridge (`BridgeClient`, stdio JSON-RPC) |
| `hermes-tools` | **77 registrierte Tools in 59 Toolsets** (inkl. Pro-Plattform-Filterung & Nous-Hermes-Parser): Shell/Process-Registry + eingebettetes `Dockerfile.sandbox` (`hermes-sandbox:dev`/`minimal`), isolierte Session-Sandbox (`/sandbox:rw`, `/parent-sandbox:ro`), Per-Ordner-RO/RW-Workspaces + optionales `/shared`, isolierte RO-Chat-Anhänge (`/attachments` / `$HERMES_ATTACHMENTS_DIR`), SSH/Modal/Daytona/Vercel, File-Ops (`O_NOFOLLOW`), 7 Web-APIs + DNS-gepinnter Scraper, Code-Kernel, CDP & Cloud Browser, Windows UIA & Linux Computer-Use, Kanban (15), Audio, Vision, TTS, Image/Video-Gen, Comms |
| `hermes-agent` | Modularisierter Agent-Kern (`AgentLoop`, `turn_loop`, `untrusted_shield` Stage-2, `prompt_guard` Llama Prompt Guard 2 `86M`/`22M`, `tool_dispatch/`, `tool_schemas`, `prompt`, `turn_runtime`, `attachments`, `skills_runtime`, monotone `delegation_matrix` + 1×-Session-Abfrage, `memory_extract`, `approval`, `compression`, `moa`, `goals`, semantischer `loop_guard` + QLoRA-Babble-Schutz, `alignment`, `test_controller`, `command_registry`, `native_plugins`, `eval_batch`, `rl_env`) |
| `hermes-platforms` | **16 native Chat-Plattform-Runtimes** (Telegram, Discord, Slack, Matrix, Signal, E-Mail, WhatsApp/Cloud, Teams, Google Chat, IRC, LINE, Mattermost, ntfy, BlueBubbles, SimpleX) |
| `hermes-gateway` | Modularisierter Axum-Server (`gateway_server/*` 16 Module: REST/SSE/WS, `token_gate` 5 Auth-Modi, MCP-Server/-Client, ACP, Cron, Remote, Goals, Kanban, LM-Monitor, PTY, Audio, `i18n`, `dashboard_api`, Ed25519-/Nix-Updater) + `rpc/` + `api_parity` |
| `hermes-tui` / `hermes-cli` / `hermes-desktop` / `hermes-installer` / `hermes-dev-tools` | Endbenutzer-Binaries (TUI + Sprite-Renderer, 86-Subcommand CLI inkl. `sandbox`, OpenClaw/Batch/Eval/RL/Alignment/Test-Controller, WebView-Desktop mit Root-Prozessbaum & 27 JS-Modulen, Windows/Linux-Offline-Installer mit Security-Profil- & Sandbox-Setup, Dev-Audit, Test-Controller & Ed25519-Signierung) |
| `hermes-testkit` | Test-Harness: `GatewayRig` / `GoldenRun` / `MockProvider` / `cli_golden` (test-only) |

## Datenfluss (Chat-Turn)

```
UI (WebView / Browser) ──HTTP/SSE/WS──▶ Axum-Router (GatewayServer::create_router)
                                               │  token_gate (5 Auth-Modi, Host/Origin/CSRF-Prüfung)
                                               ▼
                                        TurnGate + AgentLoop::run_turn_with_overrides_and_attachments
                                               │  Tools via hermes-tools (77 Schemas / 59 Toolsets, Guardrails, Approvals)
                                               ▼
                                        InferenceProvider ──▶ LM Studio / Ollama / 40 Provider (Chat, Responses, Anthropic, Gemini, Bedrock, Vertex)
                                               │
                                               ▼
                                        StateDb (SQLite WAL: sessions, messages+reasoning, FTS5+Vectors, encrypted configs, profiles)
```

## Zustandsverwaltung

- **Default-Profil:** `%LOCALAPPDATA%\rusty-hermes\hermes.db` (Windows) bzw. `~/.hermes/hermes.db` (oder `RUSTY_HERMES_HOME`); isolierte Session-Sandboxes (`<state_root>/sandboxes/<profile_sha256>/<session_sha256>/`, RW) und schreibgeschützte Chat-Anhänge (`<state_root>/attachments/<profile_sha256>/<session_sha256>/`, RO) liegen getrennt von `scratch/` und werden beim Löschen von Session oder Profil über alle REST-, RPC- und CLI-Pfade automatisch entfernt.
- **Profile:** `RUSTY_HERMES_PROFILE=<name>` bzw. Header `X-Hermes-Profile` → isolierte DB unter `profiles\<name>\hermes.db` inkl. eigener `SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md`.
- **Migrations & Verschlüsselung:** idempotente Schema-Migrationen + FTS5-Rebuild; sensible Keys & MCP-OAuth-Tokens automatisch via Windows DPAPI (`master.key` DPAPI-geschützt) bzw. ChaCha20-Poly1305 AEAD (`OS Keyring` / `0o600` Keystore, PBKDF2-HMAC-SHA256) geschützt.

## Sicherheit

- Sowohl CLI-Gateway als auch Desktop-Host binden standardmäßig auf `127.0.0.1:8808` (`0.0.0.0` nur explizit via `--host`, `HERMES_BIND_HOST`, `gateway.host` oder `gateway.allow_lan=true`). `profile_scope_middleware` läuft vor `token_gate`, sodass profil-spezifische Tokens und MCP-Server-Policies pro Zielprofil greifen. `ensure_loopback_gateway_token` provisioniert automatisch ein atomar mit `0o600` geschriebenes 256-Bit-CSPRNG-Token (`gateway.token`, `gateway.require_loopback_token=true`, `<state_root>/loopback.token`), sodass auch Loopback-API-Routen standardmäßig Fail-Closed (`401`) authentifiziert sind (Desktop via `/api/auth/bootstrap`, CLI/TUI automatisch via `Authorization: Bearer`). Strikte CSP ohne `'unsafe-inline'` in `script-src` (`/dashboard.js`) + `"withGlobalTauri": false` (`/api/desktop/*` Bridge).
- Gestufte Ausführungs-Isolation je Plattform/Backend + einheitliche **Root-Prozessstruktur** (`attach_process_tree_root`: Windows Nested Root Job Object `KILL_ON_JOB_CLOSE | BREAKAWAY_OK`, Linux `PR_SET_CHILD_SUBREAPER`) (**Linux**: `PR_SET_DUMPABLE=0`, Landlock LSM in `pre_exec` mit privatem `0o700`-Temp-Dir + `ACCESS_FS_RO_NOEXEC` für `/attachments` & `/parent-sandbox` + Per-Ordner-RO/RW-Regeln + 15-insn `seccomp-bpf` Socket-/`io_uring`-Sperre, `bwrap --unshare-all`, `docker`/`podman` mit eingebettetem [`Dockerfile.sandbox`](../Dockerfile.sandbox); **Windows**: Standardmodus `os` bietet zero-race `CREATE_SUSPENDED` Win32 Job Objects + `CreateRestrictedToken` + `.hermes-sandbox`-Env, jedoch **keine** echte Dateisystem-/Netzwerk-Namespace-Isolation unter derselben Benutzer-SID — explizit über `/api/security/sandbox-status`, CLI & UI ausgewiesen; für isolierte Shell-Ausführung bitte `wsl_bwrap` oder `docker` nutzen). Isolierte Session-Sandbox (`/sandbox:rw`, `/parent-sandbox:ro`, Dangling-Symlink- & `O_NOFOLLOW`-Schutz), standardmäßig schreibgeschützte Projekt-/Arbeitsverzeichnisse (`permissions.sandbox_workspace_readonly=true`) mit Per-Ordner-RW-Opt-in & optionalem `/shared` Immer-Mount, isolierte schreibgeschützte Chat-Anhänge (`/attachments:ro` / `$HERMES_ATTACHMENTS_DIR`) mit Fail-Closed-Ancestor-Guards, **2-Stufen-Session-Leases (Stufe 1 `workspace` nur Ordner RW vs. Stufe 2 `full_host` Live-PC, 1–720 min / 12 h, RAM-only)** + **2-Zonen-Freigabemodus (`security.sandbox_approval_mode`, im `strict`-Profil deaktiviert)**, monotone Subagenten-Vererbungsmatrix (`workspace_scope`/`sandbox_policy`/`approval_policy`), OS-Credential-Store-Sperre, Remote-Payload-Guard + nicht herabstufbarer `"manual"`-Floor, Per-IP-Auth-/Pairing-Rate-Limiting (`HTTP 429`), vereinheitlichte DNS-gepinnte SSRF-Fassade, Closed-Allowlist `TrustedBuiltin`-Plugins, Handle-gepinnte MCP-SHA-256-Prüfung, F3-gehärtete `DEFAULT_BLOCKED_PATHS` (Opt-out nur via `HERMES_ALLOW_DISABLE_DEFAULT_BLOCKED_PATHS=1`), `skills_guard`, Memory-Integritäts- & Qualitäts-Pipeline (Q1–Q6), gehärteter `csp-events.js`-AST-Interpreter (`0` inline `on*=` + `DOMPurify ALLOW_DATA_ATTR: false`), `deny.toml`, `unsafe`-Audit sowie fail-closed **Ed25519-signierter Staged Updater**. Siehe [`SECURITY.md`](../SECURITY.md), [`reports/verification/unsafe-audit-v0.4.0.md`](../reports/verification/unsafe-audit-v0.4.0.md) & [`reports/verification/security-boundary-audit.md`](../reports/verification/security-boundary-audit.md).
