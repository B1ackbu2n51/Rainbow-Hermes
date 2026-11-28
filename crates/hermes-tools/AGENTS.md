# `crates/hermes-tools/` — Tool Schemas, Guardrails & Execution

Built-in model tool schemas and local runtime implementations.

## Key Modules
- `src/lib.rs`: `ToolExecutor`, command runner, `clip_tool_output`, `execute_code`.
- `src/guardrails.rs`: `GuardrailConfig::from_configs` (command allowlists, blocked paths, `sandbox_mode`, secret redaction, LAN/localhost/private URL rules incl. `browser.auto_local_for_private_urls`).
- `src/toolsets.rs` & `src/tool_schemas.rs`: Toolset gating (`toolset.*`) and JSON schemas.
- `src/process_registry.rs`: `PROCESS_REGISTRY` background shell job lifecycle.
- `src/browser*.rs`, `src/vision.rs`, `src/audio.rs`, `src/tts.rs`: CDP headless Chrome, local Faster-Whisper STT (incl. PyAV >= 19 compat shim) & Piper/Edge/Windows SAPI TTS (`hermes_state_roots()` portable path discovery).
- `src/lib.rs` (`run_memory_tool`, `DEFAULT_MEMORY_CHAR_LIMIT`): Profile-scoped `MEMORY.md` / `USER.md` updates.

## Invariants
- **Narrow core waist:** Prefer toolset-gated tools, CLI + skills, or MCP servers over adding permanent core tools.
- **Guardrail parity:** Never bypass `GuardrailConfig::check_url`, `write_allowed`, or `destructive_block_reason`.
- **Tests:** Run `cargo test -p hermes-tools --lib`.
