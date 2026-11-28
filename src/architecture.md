# Architektur

## Crates (17 Crates, Abhängigkeitsrichtung: unten → oben)

| Crate | Verantwortung |
|---|---|
| `hermes-types` | Gemeinsame Typen: `Role`, `Attachment`, JSON-RPC-Envelopes |
| `hermes-auth` | Credential-Pool & Secret-Store (`AuthStore`, `PooledCredential`, Sanitizer) |
| `hermes-state` | SQLite-Layer (WAL, FTS5-Volltextsuche, Multi-Profile-Isolation `TASK_PROFILE_DB`, `spawn-ledger.json`) |
| `hermes-providers` | Inferenz-Anbindung: LM Studio (`127.0.0.1:1234/v1`), Ollama, vLLM, Cloud/Custom-Endpoints, lokale Discovery |
| `hermes-skills` | Skill-Discovery, Store, Hub-Quellen & Curator |
| `hermes-pm` | Paketverwaltung (`lock`/`install`/`environments`/`downloader`) für `hermes pm` |
| `hermes-plugins` | Python-Bridge für Plugins (`BridgeClient`, stdio-JSON-RPC) |
| `hermes-tools` | 71 Tool-Implementierungen: Terminal-Exec, File-Ops, Web, Code-Kernel, CDP-Browser, Kanban, Audio (Whisper/Piper), Vision, TTS |
| `hermes-agent` | Modularisierter Agent-Kern (`AgentLoop`, `turn_loop`, `tool_dispatch`, `tool_schemas`, `prompt`, `turn_runtime`, `skills_runtime`, `delegation_matrix`, `memory_extract`, `approval`, `compression`, `moa`) |
| `hermes-platforms` | Chat-Plattform-Runtimes (Telegram, Discord, Slack) |
| `hermes-gateway` | Modularisierter Axum-Server (`gateway_server/*`: REST/SSE/WS, `token_gate`, MCP, Cron, Remote, LM-Monitor, PTY, Audio) + `rpc.rs` + `api_parity.rs` |
| `hermes-tui` / `hermes-cli` / `hermes-desktop` / `hermes-installer` / `hermes-dev-tools` | Endbenutzer-Binaries (TUI, CLI, WebView2-Desktop, Offline-Installer, Dev-Tools) |
| `hermes-testkit` | Test-Harness: `GatewayRig` / `GoldenRun` / `MockProvider` (test-only) |

## Datenfluss (Chat-Turn)

```
UI (WebView2 / Browser) ──HTTP/SSE/WS──▶ Axum-Router (GatewayServer::create_router)
                                               │  token_gate (Loopback-exempt, sonst Bearer/?token=)
                                               ▼
                                        TurnGate + AgentLoop::run_turn_with_overrides_and_attachments
                                               │  Tools via hermes-tools (71 Schemas, Guardrails, Approvals)
                                               ▼
                                        InferenceProvider ──▶ LM Studio / Ollama / Custom / Cloud
                                               │
                                               ▼
                                        StateDb (SQLite: sessions, messages+reasoning, FTS5, configs, profiles)
```

## Zustandsverwaltung

- **Default-Profil:** `%LOCALAPPDATA%\rusty-hermes\hermes.db` (Windows) bzw. `~/.hermes/hermes.db` (oder `RUSTY_HERMES_HOME`).
- **Profile:** `RUSTY_HERMES_PROFILE=<name>` bzw. Header `X-Hermes-Profile` → isolierte DB unter `profiles\<name>\hermes.db` inkl. eigener `SOUL.md`, `AGENTS.md`, `USER.md`, `MEMORY.md`.
- **Migrations:** idempotente `ALTER TABLE`-Statements + FTS5-Rebuild — Legacy-DBs migrieren beim Öffnen.

## Sicherheit

- Gateway bindet lokal auf `127.0.0.1` (CLI) bzw. `0.0.0.0` (Desktop, für LAN/VPN).
- Ohne gesetztes `HERMES_GATEWAY_TOKEN` wird bei Non-Loopback-Bind ein zufälliges Session-Token generiert. Loopback-Clients bleiben ausgenommen; Remote-Geräte senden `?token=` oder Bearer (konstant-time geprüft).
- Remote-Support nutzt Einmal-Tokens mit Consent und 30-Minuten-TTL.
