# Rusty Hermes Security Policy

This document summarizes the active security boundaries enforced in the **Rusty Hermes** workspace (`crates/`).

## Core Security Controls

1. **Tool Guardrails (`crates/hermes-tools/src/guardrails.rs`)**
   - `GuardrailConfig::from_configs` enforces filesystem write sandboxes (`sandbox_mode` + `blocked_paths` as the primary boundary), built-in default `blocked_paths` (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env`, browser profiles, Windows DPAPI/Credential Manager, Hermes vault), best-effort destructive command detection (including all recursive deletes & `shutil.rmtree`), SSRF/private-URL rules (with explicit `browser.auto_local_for_private_urls` opt-in), and automatic secret redaction in tool outputs.
   - *Note:* The destructive-command regex list is defense-in-depth (best-effort), not a sandbox — `sandbox_mode`, `blocked_paths`, and `manual` approval form the real security boundary.
2. **Interactive Approval Gates & Fail-Closed Mode Parsing (`crates/hermes-agent/src/approval.rs`, `lib.rs`, `tool_dispatch.rs`)**
   - Mutating or high-risk tool calls are classified (`RiskLevel`) and routed through `smart` / `auto` / `manual` approval channels with session-scoped pattern memory.
   - `ApprovalMode::parse` is **fail-closed** (unknown/typo modes or `"untrusted"` default to `Manual`).
   - `check_read_only` / `is_read_only_shell_command` and `is_allowlisted` reject newlines (`\n`, `\r`, `\0`), command chaining, redirections, subshells (`$(`, `${`), and mutating `git` flags (`git branch -D`, `git diff --output=...`).
3. **Gateway Authentication, DNS-Rebinding & Browser-CSRF Protection (`crates/hermes-gateway/src/gateway_server/state.rs`)**
   - `AppState::token_gate` protects loopback clients (`127.0.0.1` / `::1`) against DNS-Rebinding (`Host` must be `localhost`, `127.0.0.1`, `::1`, or `tauri.localhost`) and browser CSRF (`Origin` & `Sec-Fetch-Site: cross-site` rejected with `403`).
   - Non-loopback LAN/remote requests require a constant-time verified `Authorization: Bearer` token (`?token=` query auth is restricted strictly to WebSocket upgrades and browser remote endpoints with `Referrer-Policy: no-referrer`). Setting `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1` enforces token auth on loopback as well.
4. **Installer Download Verification (`crates/hermes-installer/src/main.rs`)**
   - Python 3.14.10 fallback checks Windows Authenticode signature (`Python Software Foundation`); Node.js Windows & Linux fallbacks verify `SHASUMS256.txt` before extraction; Piper voice downloads verify **pinned** build-time SHA-256 hashes (fail-closed) and JSON syntax.
4. **Path Traversal & Filename Sanitization**
   - Skill and file endpoints validate paths with `canonical_path_within` (`crates/hermes-gateway/src/lib.rs`) and memory document writes sanitize filenames via `sanitize_memory_filename` (`crates/hermes-gateway/src/gateway_server/memory_api.rs`).
5. **Credential & Vault Storage (`crates/hermes-auth`, `crates/hermes-state`)**
   - API keys and `.env` secrets are masked on read endpoints (`is_masked_secret`), stored with atomic file locks (`StoreLock`), and protected via Windows DPAPI vault encryption where enabled.

## Reporting a Vulnerability

If you discover a security vulnerability in **Rainbow Hermes / Rusty Hermes**, please do **not** open a public issue with exploit details. Report it privately via GitHub Security Advisories on the repository or contact the maintainer (`B1ackbu2n51`).
