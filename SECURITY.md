# Rusty Hermes Security Policy

This document summarizes the active security boundaries enforced in the **Rusty Hermes** workspace (`crates/`).

## Core Security Controls

1. **Tool Guardrails (`crates/hermes-tools/src/guardrails.rs`)**
   - `GuardrailConfig::from_configs` enforces filesystem write sandboxes, blocked path globs, destructive command blocking (`rm -rf`, `format`, `diskpart`, etc.), SSRF/private-URL rules (with explicit `browser.auto_local_for_private_urls` opt-in), and automatic secret redaction in tool outputs.
2. **Interactive Approval Gates (`crates/hermes-agent/src/approval.rs`)**
   - Mutating or high-risk tool calls are classified (`RiskLevel`) and routed through `smart` / `auto` / `manual` approval channels with session-scoped pattern memory.
3. **Gateway Authentication (`crates/hermes-gateway/src/gateway_server/state.rs`)**
   - `AppState::token_gate` exempts loopback peers (`127.0.0.1` / `::1`) for local Desktop/CLI use and requires a constant-time verified Bearer token or `?token=` query parameter for all non-loopback LAN/remote requests (`HERMES_GATEWAY_TOKEN` or auto-generated `gateway.token`).
4. **Path Traversal & Filename Sanitization**
   - Skill and file endpoints validate paths with `canonical_path_within` (`crates/hermes-gateway/src/lib.rs`) and memory document writes sanitize filenames via `sanitize_memory_filename` (`crates/hermes-gateway/src/gateway_server/memory_api.rs`).
5. **Credential & Vault Storage (`crates/hermes-auth`, `crates/hermes-state`)**
   - API keys and `.env` secrets are masked on read endpoints (`is_masked_secret`), stored with atomic file locks (`StoreLock`), and protected via Windows DPAPI vault encryption where enabled.

## Reporting a Vulnerability

If you discover a security vulnerability in **Rainbow Hermes / Rusty Hermes**, please do **not** open a public issue with exploit details. Report it privately via GitHub Security Advisories on the repository or contact the maintainer (`B1ackbu2n51`).
