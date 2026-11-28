---
name: hermes-rust-port
description: Use for building, testing, maintaining, and preparing git commits in the Hermes→Rust port at <hermes-rust-repo>.
---

# Hermes → Rust Port (<hermes-rust-repo>)

Porting the Python project `<hermes-python-repo>` into a Rust workspace at `<hermes-rust-repo>`. Phased parity work; the original is the behavior reference — compare against it, don't guess.

## Mandatory Build & Sync Workflow (`.\build.ps1`)
Whenever Rust code, embedded Desktop UI (`crates/hermes-desktop/ui/`), or assets change, you MUST run the full release build & deploy pipeline from `<hermes-rust-repo>`:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```
What `.\build.ps1` does automatically:
1. `hermes-gateway/build.rs` watches `../hermes-desktop/ui` (`cargo:rerun-if-changed`).
2. Compiles `cargo build --workspace --target x86_64-pc-windows-gnu --release`.
3. Syncs `hermes-desktop.exe` and `hermes-cli.exe` into `crates/hermes-installer/payload/` and rebuilds `hermes-installer` (`[POST-SYNC]`) whenever payload binaries change.
4. Copies all binaries + `WebView2Loader.dll` + `SHA256SUMS.txt` into both `<hermes-rust-repo>\bin` and `%LOCALAPPDATA%\rusty-hermes\bin`.

## Standing conventions
- **Additive / minimal-invasive only.** No big-bang rewrites; never disable or change working features. New tools/features are config-gated via existing `toolset.*` or config settings so UI toggles work.
- User works in German; code, identifiers and commands stay English/technical.
- **Document progress alongside the work**: append milestone entries (with exact test counts and verified file paths) to `<hermes-rust-repo>\GATEWAY_ATTACH_PROGRESS.md` (and `<hermes-port-progress.md>` when working on cross-repo parity).
- Test data must be clearly marked (`TESTPROBE_` prefix) and actually removed from the real DB after verification — not just stated as "will remove".

## Architecture Invariants (<hermes-rust-repo>)
- **Multi-profile isolation (`TASK_PROFILE_DB`)**: Any `tokio::spawn`, `TurnJob`, `DelegationJob`, or background watcher must capture `hermes_state::current_scoped_profile_db()` and execute inside `hermes_state::scope_profile_db(db, ...)`. Never open an unscoped default DB in background workers.
- **Per-session turn serialization**: Both `/api/sessions/{id}/chat/stream` (`api_parity.rs`) and `/api/chat` (`lib.rs`) acquire the session via `state.turn_gate.acquire_session(&session_id).await` so concurrent turns cannot interleave in SQLite.
- **Message Queue & Subagent Lifecycle**: `HermesQueue` (`ui/js/queue-panel.js`) preserves attachments across enqueue/edit/drain; uncollected subagents and background `terminal_exec` jobs trigger automatic follow-up turns via `finish_turn_and_drain` -> `spawn_bg_job_watcher`.

## Acceptance gate (all required before claiming work done)
1. Frontend controller & static guard tests: `node crates/hermes-desktop/tests/ui_controllers_test.mjs` → `all assertions passed`
2. Targeted Rust tests (fast feedback): `cargo test -p hermes-agent --lib`, `cargo test -p hermes-gateway --lib`, `cargo test -p hermes-gateway --test api_parity_routes`
3. Workspace checks when touching shared crates: `cargo check --workspace --all-targets` & `cargo clippy --workspace --all-targets`
4. Full release build: `powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1` → exit `0` with `[OK]` for all binaries in `bin/` and `%LOCALAPPDATA%\rusty-hermes\bin\`
5. UI static checks: verify referenced element IDs and config keys exist; run settings audit if modifying `SETTINGS_SECTIONS`.
6. **Live verification against the running system** — code inspection alone is NOT "passed": gateway REST/WS at `127.0.0.1:8808` / `:8809`, LM Studio at `127.0.0.1:1234/v1`. Run tests/binary and report observed values.

## Commit Preparation Workflow (Hermes Convention)
1. **Never commit transient artifacts**: `.gitignore` must exclude `_audit/`, `_junk_*/`, `graphify-out/cache/`, `graphify-out/.graphify_*`, `default-state/profiles/*/hermes.db*`, `default-state/state.db*`.
2. **Clean runtime DB noise**: revert accidental test-run mutations in tracked `default-state/` SQLite files (`git checkout -- default-state/state.db default-state/profiles`) unless intentionally updating defaults.
3. **Rebuild after final edits**: run `.\build.ps1` after all tests pass so `bin/*.exe` and `bin/SHA256SUMS.txt` match HEAD.
4. **Stage & inspect**: run `git add -A` (after `.gitignore` check), then verify with `git status --short` and `git diff --cached --stat` before committing with a clear Conventional Commit message (`feat(...)`, `fix(...)`).

## Workflow
1. Read the relevant Rust crate(s) **and** the original Python counterpart before changing anything.
2. Schema changes: idempotent `ALTER TABLE` (`let _ = conn.execute(...)`) so legacy DBs migrate on open; when adding a column, keep SELECT column lists and row-index reads in sync (shift every index after the insertion point).
3. Adding a field to a widely-constructed type: grep all construction sites first, distinguish struct literals from function signatures (`-> Message {`) and same-suffix types (`PlatformMessage` vs `Message`); patch the literals; then let `cargo check --all-targets` catch misses (tests in the same crate often construct the type too).
4. Verify empirically before reporting: run the binary / curl the live API / query the real DB.

## Pitfalls
- `cargo test --workspace` exceeds the 600 s foreground cap → run as a background process with notify_on_complete; don't poll in a loop.
- Piping cargo output through grep/tail hides the exit code — judge success by failure indicators in the output, not the pipeline's exit status.
- Windows host: terminal is git-bash; native tools need `<drive>:/` forward-slash paths; avoid nested `$(...)` command substitution (split into separate calls or a temp script).

## References
- `references/reasoning-cot-pipeline.md` — end-to-end thinking/CoT persistence + visualization pattern, max_tokens budget pitfall for thinking models.
- `references/tui-gateway-scope.md` — original `tui_gateway` subsystem breakdown (~38k lines) and Rust port effort estimates.
