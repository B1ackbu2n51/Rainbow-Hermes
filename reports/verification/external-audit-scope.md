# Rainbow Hermes — External Security Audit Readiness Scope (`v0.4.0`)

This dossier defines the attack surfaces, security invariants, source entry points, `unsafe` inventory, and one-command reproducible verification proofs for an independent third-party security audit of **Rainbow Hermes (Rusty Hermes)** (Rust 17-crate core + 26-module WebView JS UI + optional Python/Node runtime extras & Python plugin bridge).

---

## 1. Audit Surfaces & Exact Source Entry Points

### 1.1 Windows & Cross-Platform Sandbox (`crates/hermes-tools`)
- **Primary Files:**
  - `crates/hermes-tools/src/sandbox.rs` (Windows JobObject + Restricted Token / AppContainer / WSL `bwrap`, Linux `bwrap`/`firejail`, macOS `sandbox-exec`, memory/CPU/process-tree limits)
  - `crates/hermes-tools/src/terminal.rs` (destructive command guards, env-var scrubbing, CWD containment, secret redaction)
  - `crates/hermes-tools/src/fs_tools.rs` (canonical path containment, symlink escape prevention, protected path checks)
  - `crates/hermes-tools/src/web_tools.rs` (SSRF private-IP / link-local / metadata endpoint blocking, redirect validation)
- **Key Invariants to Audit:**
  - Restricted Token / JobObject termination guarantees child-process cleanup on timeout/kill.
  - Protected security config keys (`security.*`, `permissions.*`, `gateway.*`) are read-only from HTTP APIs and modifiable only via local CLI/DB.
  - `wsl_bwrap` backend rejects untrusted shell metacharacter injection across WSL boundary.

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
  - `crates/hermes-plugins/src/wasm_runtime.rs` (Wasmtime WASI sandbox: fuel budget, linear memory limit, execution timeout, host-function capability gating)
  - `crates/hermes-plugins/src/native_registry.rs` & `crates/hermes-plugins/src/manager.rs` (plugin manifest validation, lifecycle isolation)
  - `crates/hermes-pm/src/` (Ed25519 signature verification, SHA-256 checksum pinning, atomic staging)
- **Key Invariants to Audit:**
  - Untrusted WASM plugins cannot escape WASI preopened directories, exhaust CPU/RAM beyond configured fuel/memory ceilings, or forge native host capabilities.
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
