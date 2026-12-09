# `crates/hermes-tools/` — Tool Schemas, Guardrails & Execution

Built-in model tool schemas and local runtime implementations.

## Key Modules
- `src/lib.rs`: `ToolExecutor`, command runner, `clip_tool_output`, `execute_code`.
- `src/guardrails.rs`: `GuardrailConfig::from_configs` (F3-hardened `blocked_paths`, command allowlists, `sandbox_mode`, secret redaction, unified DNS-pinning SSRF facade `resolve_and_validate_outbound_url`, LAN/localhost/private URL rules incl. `browser.auto_local_for_private_urls`).
- `src/sandbox.rs`: Embedded `Dockerfile.sandbox` (`hermes-sandbox:dev`/`minimal`), OS/container sandboxing (Linux `PR_SET_CHILD_SUBREAPER` + `PR_SET_DUMPABLE=0` + `PreparedLandlock::from_limits -> Result<Option<Self>, String>` + `ACCESS_FS_RO_NOEXEC` + 15-insn `seccomp-bpf` + `bwrap`; Windows Nested Root Job Object + zero-race `CREATE_SUSPENDED` Job/RestrictedToken + `wsl_bwrap`; Docker/Podman), isolated read-only session attachments (`/attachments:ro`, `stage_session_attachment_bytes`, `cleanup_session_attachments`, `path_overlaps_any_attachments_root`).
- `src/code_kernel.rs`: Isolated Python `execute_code` runner (`prepare_strict_code_sandbox_dir`, `$HERMES_ATTACHMENTS_DIR`, Windows manual-floor & strict `subprocess` gate).
- `src/toolsets.rs` & `src/tool_schemas.rs`: Toolset gating (`toolset.*`) and JSON schemas.
- `src/process_registry.rs`: `PROCESS_REGISTRY` background shell job lifecycle.
- `src/browser*.rs`, `src/vision.rs`, `src/audio.rs`, `src/tts.rs`: CDP headless Chrome, local Faster-Whisper STT (incl. PyAV >= 19 compat shim) & Piper/Edge/Windows SAPI TTS (`hermes_state_roots()` portable path discovery).
- `src/lib.rs` (`run_memory_tool`, `DEFAULT_MEMORY_CHAR_LIMIT`): Profile-scoped `MEMORY.md` / `USER.md` updates.

## Invariants
- **Narrow core waist:** Prefer toolset-gated tools, CLI + skills, or MCP servers over adding permanent core tools.
- **Guardrail parity:** Never bypass `GuardrailConfig::check_url`, `write_allowed`, or `destructive_block_reason`.
- **Tests:** Run `cargo test -p hermes-tools --lib`.
