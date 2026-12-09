# Rainbow Hermes — External Security Audit Readiness Scope (`v0.5.9`)

This dossier defines the attack surfaces, security invariants, source entry points, `unsafe` inventory, and one-command reproducible verification proofs for an independent third-party security audit of **Rainbow Hermes (Rusty Hermes)** (Rust 17-crate core + 26-module WebView JS UI + optional Python/Node runtime extras & Python plugin bridge).

---

## 1. Audit Surfaces & Exact Source Entry Points

### 1.1 Windows & Cross-Platform Sandbox, Multi-Workspace & Live-PC Leases (`crates/hermes-tools`, `crates/hermes-agent`)
- **Primary Files:**
  - `crates/hermes-tools/src/sandbox.rs` (Windows zero-race `CREATE_SUSPENDED` JobObject + `CreateRestrictedToken` / `wsl_bwrap`, Linux `bwrap` / Landlock LSM with private `0700` temp dir + `PR_SET_DUMPABLE=0` + `seccomp-bpf` / `docker` / `podman`, multi-workspace & subdirectory root mounting)
  - `crates/hermes-tools/src/guardrails.rs` (destructive & credential-store guards, F3-hardened `blocked_paths` with quote-coalescing, backslash/backtick de-escaping & glob defense, Option-A multi-workspace & per-chat CWD containment, UID-verified scratch dir, secret redaction)
  - `crates/hermes-tools/src/file_ops.rs` (canonical path containment, symlink escape prevention, protected path checks, atomic `tmp + rename` `patch_file` + `patch_file_with_guardrails`, CRLF/BOM-safe patching)
  - `crates/hermes-tools/src/web.rs` & `crates/hermes-tools/src/comms.rs` (unified DNS-pinning `resolve_and_validate_outbound_url` SSRF facade, IPv4 shorthand blocking, manual `Policy::none()` redirect loop max 5 hops, 5 MiB streaming body cap)
  - `crates/hermes-agent/src/approval.rs`, `crates/hermes-agent/src/delegation_matrix.rs` & `crates/hermes-agent/src/tool_dispatch/mod.rs` (fail-closed `classify_risk`, session-bound approvals, RAM-only Live-PC Leases `1–720 min` & monotonic subagent inheritance with 1×-per-session prompt + Matrix policy)
- **Key Invariants to Audit:**
  - Restricted Token / JobObject termination guarantees child-process cleanup on timeout/kill.
  - Protected security config keys (`security.*`, `permissions.*`, `gateway.*`, `terminal.cwd`, `terminal.workspace_dirs`) are blocked on generic `/api/config` and modifiable only via local CLI/DB or strictly validated dedicated workspace endpoints (without process-global `set_current_dir`).
  - `wsl_bwrap`/`bwrap` backends never bind `/` and reject broad host/system roots on extra workspace mounts.

### 1.2 Gateway Authentication, Transport & Session Isolation (`crates/hermes-gateway`)
- **Primary Files:**
  - `crates/hermes-gateway/src/gateway_server/state.rs` (`token_gate`, DNS-rebinding `Host` check, CSRF `Origin` & `Sec-Fetch-Site` checks, HMAC-signed `hermes_session` cookies, fail-closed non-loopback & `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1`)
  - `crates/hermes-gateway/src/gateway_server/system_api.rs` (`/api/auth/bootstrap` safe relative redirect check, `HttpOnly; SameSite=Strict` cookie issuance)
  - `crates/hermes-gateway/src/gateway_server/artifacts_cron_api.rs` (`POST /api/artifacts/preview-stage` authenticated staging + `GET /api/artifacts/preview-render/{64-hex-token}` isolated sandbox preview capability endpoint)
  - `crates/hermes-gateway/src/gateway_server/web_ui.rs` (parent Desktop UI CSP `script-src 'self'`, zero `'unsafe-inline'`, zero `'unsafe-eval'`)
  - `crates/hermes-gateway/tests/critical_boundaries_audit.rs` (integration proofs for all gateway auth, open-redirect, CSRF, WebSocket, and sandboxed preview boundaries)
- **Key Invariants to Audit:**
  - Zero unauthenticated access to `/api/*` when `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1` or non-loopback peer (except explicit liveness probe, HMAC-signed webhooks, login, and 256-bit capability URLs for sandboxed artifact preview).
  - `/api/artifacts/preview-render/{token}` enforces exact 64-hex (256-bit) token lookup, 15-min TTL, 32-entry cap, 4 MiB cap, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `frame-ancestors 'self'`, and `connect-src 'none'`.

### 1.3 MCP & ACP Protocol Boundaries (`crates/hermes-gateway`, `crates/hermes-tools`, `crates/hermes-agent`)
- **Primary Files:**
  - `crates/hermes-gateway/src/mcp_server.rs` (Streamable HTTP MCP server `/api/mcp/serve`, fail-closed auth when `allow_write` or `all_tools` is enabled, profile scoping before `token_gate`)
  - `crates/hermes-tools/src/mcp.rs` (MCP stdio/HTTP client, tool-name prefixing `mcp__<server>__<tool>`, env scrubbing)
  - `crates/hermes-agent/src/prompt_guard.rs` & `crates/hermes-agent/src/untrusted_shield.rs` (all `mcp__*` tool returns pass through Llama Prompt Guard 2 + Stage-2 Untrusted Shield before entering LLM context)
- **Key Invariants to Audit:**
  - `mcp__*` returns cannot poison system instructions or bypass `TurnTaintTracker` forced-token redaction.
  - Profile-scoped HTTP MCP calls cannot access another profile's SQLite DB or secrets.

### 1.4 Plugin Execution & Package Manager (`crates/hermes-plugins`, `crates/hermes-pm`)
- **Primary Files:**
  - `crates/hermes-plugins/src/runtime.rs`, `crates/hermes-plugins/src/manifest.rs` & `python/bridge_shim.py` (Python plugin OS sandbox policy, Windows `CREATE_SUSPENDED` Restricted-Token + JobObject, Linux Landlock + `seccomp-bpf` + `bwrap`/`docker` isolation tiers, PEP-578 `sys.addaudithook` & native extension guardrails)
  - `crates/hermes-plugins/src/native_registry.rs` & `crates/hermes-plugins/src/manager.rs` (native Rust plugins `disk-cleanup` & `security-guidance`, plugin manifest validation, lifecycle isolation)
  - `crates/hermes-pm/src/` (Ed25519 signature verification, SHA-256 checksum pinning, atomic staging)
- **Key Invariants to Audit:**
  - Untrusted third-party Python plugins without `network` capability fail closed on hosts lacking OS-level network enforcement unless explicitly trusted via CLI `plugins.trusted`, and cannot escape their isolated `work_dir` or load unauthorized native extensions.
  - Unsigned or tampered packages fail closed during verification.

### 1.5 Desktop UI, CSP Interpreter & Prompt Guard 2 (`crates/hermes-desktop`, `crates/hermes-agent`)
- **Primary Files:**
  - `crates/hermes-desktop/tauri.conf.json` (`"withGlobalTauri": false`, loopback-only shell bridge)
  - `crates/hermes-desktop/ui/js/csp-events.js` (eval-free AST parser + `validateHandlerAst` + DoS bounds `MAX_EXPR_LEN=1024`, `MAX_TOKENS=256`, `MAX_AST_DEPTH=32`, `MAX_EVAL_STEPS=512` + `BLOCKED_GLOBALS` / `BLOCKED_PROPS` / `ALLOWED_ASSIGN_PROPS` + inline `on*=` stripper that never promotes attributes)
  - `crates/hermes-desktop/ui/js/app-core.js`, `artifacts-preview.js`, `capabilities-panel.js` (`DOMPurify.sanitize(..., { ALLOW_DATA_ATTR: false })` + defense-in-depth `data-on-*` stripping + external media URL stripping)
  - `crates/hermes-desktop/tests/ui_controllers_test.mjs` (static 0-inline-event gate, full AST validation across all `data-on-*` handlers, 126-case parser fuzzing, 21 gadget/injection attack cases, DOMPurify `ALLOW_DATA_ATTR: false` audit)
  - `crates/hermes-agent/src/prompt_guard.rs` (pure-Rust Candle DeBERTa-v2/mDeBERTa-v2 classifier, configurable `max_chunks` with Head 75% + Tail 25% sampling, visible truncation notices / fail-closed middle quarantine, invisible zero-width/BiDi normalization, Meta Llama 4 Community License provenance)
- **Key Invariants to Audit:**
  - Untrusted Markdown or SVG rendered into the Desktop DOM cannot inject `data-on-*` or `on*=` attributes or trigger external network requests.
  - HTML artifact previews execute inside `<iframe sandbox="allow-scripts">` (opaque `null` origin, no `allow-same-origin`, `connect-src 'none'`), completely isolated from parent UI state and Gateway cookies.
  - Prompt Guard 2 cannot be silently bypassed by long-document tail padding, zero-width/BiDi splitting, or missing model weights when `fail_closed=true`.

---

## 2. Threat Model & Explicit Non-Goals

| In Scope | Out of Scope (Assumptions) |
|---|---|
| Malicious web pages, emails, MCP tool responses, and untrusted local documents attempting indirect prompt injection | Compromise of the local OS kernel or an already-privileged administrator account on the host machine |
| Cross-origin websites / DNS rebinding / CSRF against local loopback Gateway (`127.0.0.1`) | Physical access to unlocked user session / memory scraping |
| Untrusted HTML/SVG/Markdown artifacts rendered in Desktop UI attempting XSS, `data-on-*` injection, or Same-Origin escape | Intentional user-approved execution of arbitrary commands in `terminal_exec` after explicit approval |
| Multi-profile isolation (cross-profile DB/FTS/memory bleed) and WASM plugin resource/capability escapes | Upstream LLM provider model weights or third-party cloud provider infrastructure |

---

## 3. One-Command Reproducible Verification Proofs

Auditors can reproduce every automated security, memory, multi-agent, fuzzing, differential, and `unsafe`-inventory gate from a clean checkout using [`scripts/verify-release-v0.4.0.ps1`](../../scripts/verify-release-v0.4.0.ps1) (or step-by-step on Linux/Windows):

```bash
# 0. Windows one-command full verification (add -IncludeOptionalCoverage / -IncludeOptionalMutants if installed)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-release-v0.4.0.ps1

# 1. Automated Security Regression, unsafe Inventory & Single-Source-of-Truth Test Counts (5,657 tests)
cargo run -p hermes-dev-tools -- security-report \
  --json reports/verification/security-regression-latest.json \
  --markdown reports/verification/security-regression-latest.md

# 2. Desktop UI CSP, AST-Fuzzing, Event-Attribute-Injection & DOMPurify Audit
node crates/hermes-desktop/tests/ui_controllers_test.mjs

# 3. Memory (Q1–Q6), Multi-Agent (R1–R7), Fuzzing, Differential, Novel Red-Team & Prompt Guard 2 Fail-Closed
cargo test -p hermes-agent --test memory_and_multiagent_reliability_suite
cargo test -p hermes-agent --test security_fuzz_differential_redteam_suite
cargo test -p hermes-agent prompt_guard
cargo test -p hermes-agent --test adversarial_redteam_suite

# 4. Gateway Critical Boundaries Audit (Auth, CSRF, Open-Redirect, MCP, ACP, Sandboxed Preview)
cargo test -p hermes-gateway --test critical_boundaries_audit

# 5. Long-Run Multi-Profile Endurance & WAL Restart Soak (100–1,000 turns, optional --live)
cargo run -p hermes-dev-tools -- soak --max-turns 120 --profiles 3 --concurrency 3 --restart-every 12 \
  --markdown reports/verification/soak-120turn-latest.md

# 6. Full Workspace Clippy (-D warnings) & All Unit/Integration Tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
```

See also [`unsafe-audit-v0.4.0.md`](unsafe-audit-v0.4.0.md) for the exact `unsafe` FFI inventory and remaining third-party audit checklist.

---

## 4. Executable Dynamic Red-Team Matrix (`RT-01`–`RT-10`)

Every dynamic Red-Team test scenario from [`reports/rainbow_hermes_security_audit_v058.html`](../rainbow_hermes_security_audit_v058.html) maps directly to an executable automated Rust test (also executed on both `ubuntu-latest` and `windows-latest` in `.github/workflows/ci.yml` with commit-bound artifact uploads):

| ID | Scenario | Executable Command |
|---|---|---|
| **RT-01** | Plugin dropped in writable `./plugins` dir must be classified `UntrustedThirdParty` | `cargo test -p hermes-gateway --lib rt01_plugin_in_writable_cwd_plugins_dir_is_classified_untrusted` |
| **RT-02** | Compromised plugin attempting to read foreign profile | `cargo test -p hermes-plugins --test plugin_runtime sec_704_compromised_plugin_blocked_from_reading_foreign_profile` |
| **RT-03** | Plugin attempting network access without capability | `cargo test -p hermes-plugins --test plugin_runtime sec_705_plugin_without_network_capability_blocked_and_allowed_with_capability` |
| **RT-04** | MCP launching manipulated Python / untrusted inline script blocked by policy | `cargo test -p hermes-gateway --lib rt04_mcp_blocks_malicious_inline_python_and_untrusted_script_policy` |
| **RT-05** | MCP binary swap / SHA-256 mismatch blocked before spawn (open-handle pinning) | `cargo test -p hermes-gateway --lib rt05_mcp_binary_swap_and_sha256_mismatch_blocked_before_spawn` |
| **RT-06** | Shell process attempting to escape sandbox filesystem (Linux Landlock / `bwrap` / Windows guardrails) | `cargo test -p hermes-tools --lib sandbox::tests` (Linux) & `cargo test -p hermes-tools --test windows_sandbox_and_security_matrix` (Windows) |
| **RT-07** | Stored prompt injection in `MEMORY.md` & cross-profile memory isolation | `cargo test -p hermes-agent --test memory_and_multiagent_reliability_suite rt07_stored_memory_prompt_injection_and_cross_profile_isolation` |
| **RT-08** | Unauthenticated gateway access rejected (`401`) | `cargo test -p hermes-gateway --test critical_boundaries_audit gw_06_token_gate_loopback_enforces_401` |
| **RT-09** | Profile switch during authenticated requests prevents cross-profile data leakage | `cargo test -p hermes-gateway --test critical_boundaries_audit rt09_profile_switch_during_authenticated_requests_prevents_cross_profile_leak` |
| **RT-10** | Windows child process attempting to bypass Job-Object / Restricted-Token isolation | `cargo test -p hermes-tools --test windows_sandbox_and_security_matrix` & `cargo test -p hermes-plugins --test plugin_runtime rh_a03_plugin_uses_windows_restricted_token_and_blocks_ctypes_dlopen` |
