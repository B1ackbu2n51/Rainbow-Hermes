# `crates/hermes-agent/` — Agent Core & Subagent Supervisor

Core ReAct loop, system prompt builder, context compression, approvals, and background delegation.

## Key Modules
- `src/lib.rs`: Crate facade, `AgentLoop` struct & endpoint resolution, `TurnOutput`, `RunToolSelection`, and `pub use` re-exports.
- `src/turn_runtime.rs`: Clarify/Event hooks, `McpToolBridge`, `TurnHandle`/`TurnGuard`, abort/steer, `oneshot_completion`, `compress_session_manual`.
- `src/prompt.rs`: `get_system_prompt`, `get_system_prompt_with_overrides`, `resolve_personality_instruction`.
- `src/tool_schemas.rs`: `get_tools_schema`, `select_run_tools`.
- `src/turn_loop.rs`: `run_turn*` ReAct loop, streaming, tool batching, and auto-title generation.
- `src/tool_dispatch/`: `execute_tool_guarded`, approval gates, guardrails, live-host lease / 1-shot enforcement, and tool routing.
- `src/shell_session.rs`: Persistent session shell CWD/env tracking (incl. fail-closed `/attachments` ancestor-overlap guard) and Docker/SSH isolation builders.
- `src/attachments.rs`: Isolated read-only attachment staging into `<hermes_data>/attachments/<profile_sha256>/<session_sha256>/` (`stage_session_attachment_bytes`), multimodal history formatting, `<think>` parsing, and title cleanup.
- `src/skills_runtime.rs`: Active skill discovery, description extraction, and prompt injection.
- `src/delegation_matrix.rs`: `DelegationMatrixRule` parsing, matching, profile override loading, and monotonic inheritance (`workspace_scope`, `sandbox_policy` + 1×-per-session prompt default, `approval_policy`).
- `src/prompt_guard.rs` & `src/untrusted_shield.rs`: Pure-Rust Llama Prompt Guard 2 (`86M`/`22M`) + Stage-2 untrusted-data shield & `TurnTaintTracker`.
- `src/memory_extract.rs`: Background long-term memory extractor and JSON parser (`parse_memory_extraction_json`).
- `src/delegation.rs`: `DELEGATION_QUEUE`, `start_delegation_supervisor`, `run_delegation_job`, `SESSION_DELEGATIONS` tracking.
- `src/compression.rs`: `CompressionConfig`, `plan_compression`, token-budgeted compaction (`context.engine`: `compressor` vs `default`).
- `src/approval.rs`: Risk classification, pattern memory, interactive approval channels (`smart`/`auto`/`manual`).
- `src/moa.rs`: Mixture-of-Agents parallel advisor queries.
- `src/tests.rs`: Unit tests for `hermes-agent`.

## Invariants
- **Prompt cache preservation:** Never mutate earlier messages or rebuild the system prompt mid-turn (only `compression.rs` may compact history).
- **Multi-profile DB scoping:** `DelegationJob` captures `hermes_state::current_scoped_profile_db()` and runs inside `hermes_state::scope_profile_db(...)`.
- **Single-byte / UTF-8 safety:** Always slice previews via `AgentLoop::safe_preview` (char-boundary safe).
- **Tests:** Run `cargo test -p hermes-agent --lib` after any edit here.
