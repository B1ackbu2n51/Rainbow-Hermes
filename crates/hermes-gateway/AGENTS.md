# `crates/hermes-gateway/` — HTTP/SSE/WS Server & JSON-RPC Parity

Axum server hosting REST APIs, SSE chat streaming, WebSocket `/api/ws/events`, JSON-RPC 2.0 (`/api/ws`), and the embedded WebUI.

## Key Modules
- `src/lib.rs`: Crate facade, module declarations, `skill_root_candidates`, `find_skill_dir_in_roots`, and `pub use` re-exports.
- `src/gateway_server/mod.rs`: `GatewayServer` struct, `create_router`, and `gateway_server::*` re-exports.
- `src/gateway_server/state.rs`: `AppState`, `PlatformState`, `token_gate`, `profile_scope_middleware`.
- `src/gateway_server/types.rs`: Request/Query/Payload DTOs and `emit_bus_json`.
- `src/gateway_server/{providers_api,skills_api,plugins_api,files_terminal_api,ws_control_api,chat_sessions_api,system_api,memory_api,remote_api,mcp_api,toolsets_connectors_api,artifacts_cron_api,lifecycle}.rs`: Domain-specific `impl GatewayServer` route handlers (incl. `GET /api/sessions/{id}/attachments`, attachment cleanup on session/profile delete, `GET /api/security/sandbox-status`, 5-format exports) & server lifecycle.
- `src/rpc/`: `TurnGate`, `RpcHub`, `spawn_bg_job_watcher` (watches `SESSION_BG_JOBS` & `SESSION_DELEGATIONS`), `subagent.*`, `vault.*`.
- `src/mcp_security.rs` & `src/desktop_bridge.rs`: Handle-pinned MCP command/SHA-256 verification, stdio/HTTP SSRF & sandbox controls, and `/api/desktop/*` bridge.
- `src/api_parity.rs`: `/api/sessions/{id}/chat/stream` SSE pump + cumulative token reporting.
- `src/updater.rs`: Fail-closed Ed25519-signed GitHub Release, Git, Docker & Nix update channels (`updates.non_interactive_local_changes`: `stash` vs `discard`).
- `src/web_ui.rs` & `build.rs`: Embeds `../hermes-desktop/ui/` via `rust_embed` and watches it for rebuilds.
- `src/tests.rs`: Unit tests for `hermes-gateway`.

## Invariants
- **Per-session turn serialization:** All chat entry points must acquire `state.turn_gate.acquire_session(&session_id)` or `try_mark_running`.
- **Background watchers:** Any `tokio::spawn` touching DB/agent state must capture `current_scoped_profile_db()` and wrap in `scope_profile_db(...)`.
- **Tests:** Run `cargo test -p hermes-gateway --lib` and `cargo test -p hermes-gateway --test api_parity_routes`.
