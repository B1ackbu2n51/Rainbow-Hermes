# Rusty Hermes Security Policy

This document summarizes the active security boundaries, cryptographic verification mechanisms, and honest threat model of the **Rainbow Hermes / Rusty Hermes** workspace (`crates/`).

## Core Security Controls

1. **Tool Guardrails & SSRF Protection (`crates/hermes-tools/src/guardrails.rs`, `web.rs`, `file_ops.rs`)**
   - `GuardrailConfig::from_configs` enforces canonical filesystem write/read sandboxing (`sandbox_mode` + `blocked_paths`) and resolves symlinks/junctions via `canonicalize_best_effort` to prevent escapes outside the active project directory.
   - Built-in `DEFAULT_BLOCKED_PATHS` protects OS/developer secrets and Hermes state itself: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `.npmrc`, `.netrc`, `.git-credentials`, `.env`, `*.pem`, `*.pfx`, `*.kdbx`, browser profiles, Windows DPAPI/Credential Manager, `.master.key`, `hermes.db*`, `mcp.json`, and `mcp-tokens*`. Disabling defaults via config requires an explicit process-level `HERMES_ALLOW_DISABLE_BLOCKED_PATHS=1` environment variable.
   - `check_url` and `reqwest::redirect::Policy::custom` (max 5 hops) block loopback, private RFC1918, link-local/cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6-mapped IPv4 (`::ffff:127.0.0.1`), and non-HTTP(S) schemes unless explicitly opted in.
   - *Note:* The destructive-command regex list is defense-in-depth (best-effort), not a sandbox — `sandbox_mode`, OS/container sandboxing, `blocked_paths`, and `manual` approval form the primary execution boundary.

2. **OS-Kernel & Container Sandboxing (`crates/hermes-tools/src/sandbox.rs`, `process_registry.rs`, `code_kernel.rs`)**
   - **Windows**: Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory & process-count limits) + `kill_on_drop(true)` + child environment sanitization (`sanitize_child_env`).
   - **Linux**: Process groups (`setpgid`), `RLIMIT_AS`, and **active Linux Landlock LSM** enforcement via async-signal-safe `PreparedLandlock` inside `pre_exec` (syscalls `444`–`446` + `PR_SET_NO_NEW_PRIVS` when kernel ABI >= 1).
   - **Optional Container Backends (`permissions.sandbox_backend`)**:
     - `bwrap`: `--unshare-all`, `--tmpfs /root`, `--tmpfs /home`, canonical `--bind` on project directory only.
     - `docker` / `podman`: `--network=none`, `--read-only`, `--pids-limit`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=65534:65534`, fail-closed if working directory cannot be canonicalized.
   - Applies across `terminal_exec`, background jobs (`process_manage`), `execute_code`, goal `verify_command`, `/api/terminal/exec`, and RPC `shell.exec`.

3. **Fail-Closed Signed Staged Updates (`crates/hermes-gateway/src/updater.rs`, `crates/hermes-dev-tools`)**
   - Release downloads require `SHA256SUMS.txt` containing the exact asset hash AND, by default, a valid **Ed25519 signature** (`SHA256SUMS.txt.sig`) verified with `ring` against the pinned release public key:
     - Embedded Ed25519 public key (Base64): `R8ZLdDhT5UAf7ojpB3Aazecx55CnujRA58vJamu6Z/k=`
     - Release signing env var (maintainer CI/build): `HERMES_SIGNING_KEY` (generated via `hermes-dev-tools sign-keygen` / signed via `hermes-dev-tools sign-file`).
     - Custom build override (env-only, never configurable via HTTP/SQLite): `HERMES_RELEASE_SIGNING_PUBKEY`.
   - Verified installers are staged only in process memory (`STAGED_INSTALLER`) and **never auto-executed** — execution requires explicit user confirmation (`POST /api/update/launch`).
   - Docker/Podman update channel validates image references (`validate_docker_image`) and restricts configured container runtimes strictly to `docker`/`podman` (with pre-pull DB snapshot backups).
   - `hermes-skills::guard` statically scans skills and local/cloned plugin installs before activation and blocks `GuardVerdict::Dangerous` fail-closed.
   - `hermes debug share` redacts API keys, `Bearer` tokens, `sk-`/`ghp_`/`xoxb-`/`AIza`/`AKIA` tokens, and validates paste endpoints (`https://` or loopback `http://`, blocking metadata IPs).
   - Gateway HTTP probes, custom endpoint checks, LM Monitor benchmarks, and local-model probes (`custom_endpoints.rs`, `providers_api.rs`, `lm_monitor_book.rs`, `local_models/api.rs`) disable HTTP redirects (`Policy::none()`) and validate target URLs against metadata/link-local/unspecified/userinfo SSRF attacks while permitting loopback/RFC1918 local inference servers.
   - HTTP plugin/skill/memory/config boundaries (`plugins_api.rs`, `skills_api.rs`, `memory_api.rs`, `system_api.rs`, `chat_sessions_api.rs`) enforce `GuardrailConfig::default().path_blocked(...)`, strict filename/ID/host allowlists, SSH-tunnel option/host injection guards, and block HTTP modification of `tts.providers.*`, `stt.providers.*`, `terminal.ssh_command`, `python.executable`, `gateway.api_token`, `gateway.*password`, `security.master_key`, and `update.*` / `browser.*` runtime binaries.
   - `StateDb` `vault.list(include_values=true)` requires `vault.locked != "1"`, and pairing approval preserves foreign-platform pending codes cleanly on platform mismatch.

4. **At-Rest Secret Encryption & OS Keyring (`crates/hermes-state/src/secrets.rs`, `env_api.rs`)**
   - Default and profile databases automatically enable at-rest encryption on open (`security.encrypt_secrets=true`):
     - **Windows**: Per-user Windows DPAPI (`CryptProtectData`, prefix `enc:dpapi:v1:`).
     - **Linux / macOS**: `ChaCha20-Poly1305` AEAD (`ring`, prefix `enc:aead:v1:`), storing the 256-bit master key in the OS keyring (`secret-service` / Keychain) mirrored to an isolated `0o600` external keystore file (separate from `hermes.db`), or `HERMES_MASTER_KEY`.
   - `.env` secrets are encrypted at rest and written with `0o600` permissions on Unix. `GET /api/config`, `GET /api/env`, and `GET /api/mcp/*` mask sensitive values on read and safely ignore redacted previews on write; `HERMES_GATEWAY_TOKEN`, `HERMES_MASTER_KEY`, and signing key overrides are blocked from HTTP/RPC modification.

5. **Gateway Auth, CSRF, CSP, Desktop UI & Prompt-Injection Hardening (`gateway_server/state.rs`, `web_ui.rs`, `turn_loop.rs`, `ui/js/`)**
   - `AppState::token_gate` supports five configurable `gateway.auth_mode` modes (`token`, `cookie`, `basic`, HMAC-SHA256 `session` `v1.<exp>.<sig>`, and `self_hosted`) plus `POST /api/auth/login` and persistent `gateway.token` fallback.
   - Trusted proxy headers (`gateway.trusted_proxy_header`, default `X-Forwarded-User`) in `self_hosted` mode are accepted **only** from loopback peers and strictly ignored on non-loopback sockets to prevent header spoofing.
   - Loopback requests enforce `Host` (DNS-rebinding) and `Origin` / `Sec-Fetch-Site: cross-site` (CSRF) checks — including cookie-authenticated sessions (`/api/auth/bootstrap` & `/api/auth/login` set `HttpOnly; SameSite=Strict`).
   - Non-loopback requests are **fail-closed (`401`)** when auth credentials are unset (except cryptographically signed/verified external webhook ingress). Set `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1` (or enable `basic`/`self_hosted` mode) to require authentication on loopback as well.
   - `POST /api/mcp/serve` defaults to `read_only = true` with DB `security.approval_mode = "manual"` floor, rejects `mcp.server.allow_write` / `mcp.server.all_tools` (`403`) unless gateway auth is configured, and always enforces token auth on `/api/mcp/serve` when configured (even on loopback).
   - **Desktop Web UI & Tauri CSP:** Remote/inline artifact iframes omit `allow-same-origin` (`artifacts-preview.js`), all dynamic UI click/change handlers across `app-extras.js`, `subagent-panel.js`, and `capabilities-panel.js` use `data-*` attribute binding instead of string-interpolated inline JS, tokens in `app-panels.js` are escaped, MCP OAuth `authorization_url` values require `http(s)://`, `img-src` disallows remote `https:` origins, and `sanitizeHermesMarkdownHtml` (`DOMPurify 3.5.0`) strips external Markdown image/media URLs to prevent data exfiltration via model output. Note: `tauri.conf.json` currently retains `script-src 'unsafe-inline'` and `withGlobalTauri: true` for embedded initialization compatibility, relying on strict DOMPurify + `data-*` separation rather than external script origins.
   - **CLI Proxy & Backup Safety (`provider_cli.rs`, `data_cli.rs`, `ops_cli.rs`, `system_cli.rs`):** Local `hermes proxy` escapes TOML control characters, checks `HERMES_PROXY_TOKEN` in constant time (`hermes_platforms::constant_time_eq`) when bound non-loopback, enforces a 16 MiB body cap, validates `http`/`https` `base_url`, and disables HTTP redirects. `hermes import` rejects zip traversal (`enclosed_name()`), drive prefixes (`:`), and >512 MiB entries; `hermes hooks test` requires allowlisted hooks; `hermes security scan` parses TOML `pyproject.toml` pinned arrays accurately.
   - OOB steering, inter-agent inbox messages, and platform DMs pass through `sanitize_oob_envelope_text`; `@file:`/`@git:` mentions respect configured toolsets (`hermes-webhook`, `safe`), `manual` approval mode, and guardrails; ACP maps `"ask"` conservatively to `"manual"`.
   - Messaging & webhook hardening (`crates/hermes-platforms`): Slack (`X-Slack-Signature`), WhatsApp Cloud (`X-Hub-Signature-256` & GET `verify_token`), LINE (`X-Line-Signature`), Teams (`teams.webhook_secret` + `is_trusted_service_url` domain pinning preventing OAuth token SSRF), Google Chat (`verification_token`), and BlueBubbles (`webhook_secret`) all fail closed when secrets/signatures are missing or invalid. `is_platform_sender_authorized` restricts display-name matching strictly to `telegram`/`slack` (`@handle` on `discord`) and enforces canonical IDs/E.164/addresses across `signal`, `email`, `matrix`, and all 10 new adapters. Email `extract_canonical_email_addr` uses `rfind('<')`/`rfind('>')` with zero raw fallback, drops automated/bulk/self/daemon mail, and suppresses outbound pairing backscatter unless `email.pairing_reply=true`.
   - Remote Terminal & Cloud Browser hardening (`shell_session.rs`, `remote_env.rs`, `cloud_browser.rs`, `browser_session.rs`): SSH/SCP default to `StrictHostKeyChecking=accept-new`, reject leading-dash path/option injections, and enforce `DEFAULT_BLOCKED_PATHS` across guarded SCP transfers; HTTP remote sandboxes & cloud browser/remote CDP endpoints validate URLs/SSRF/scheme restrictions (`ws://`/`wss://`, blocking metadata IPs).
   - OpenClaw Migration (`openclaw_migrate.rs`): scans imported skill directories through `hermes_skills::guard::scan_skill_dir` fail-closed (blocking symlinks/traversal and `Caution`/`Dangerous` skills unless `--force`) and redacts API keys/tokens/secrets by default unless `--migrate-secrets` is passed explicitly.

## Honest Threat Model & Deployment Recommendations

- **Default local convenience vs. hardened mode:** On loopback (`127.0.0.1`), local processes running under your same OS user account do not require a gateway token unless `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1` is set, and the default approval mode is `smart`.
- **CI Security & Hygiene Checks:** `.github/workflows/ci.yml` executes `rustsec/audit-check@v2` (`Cargo.lock`), `ui_controllers_test.mjs`, and cross-platform Linux/Windows workspace checks; `hermes-dev-tools audit` scans line endings, hardcoded paths, and `.unwrap()` usage across the tree.
- **High-assurance / untrusted-content recommendation:** When handling untrusted repositories, webhooks, or external messages on a machine with sensitive credentials, run with:
  - `permissions.approval_mode = manual`
  - `permissions.sandbox_backend = docker` or `podman` (or `bwrap` on Linux)
  - `HERMES_REQUIRE_TOKEN_ON_LOOPBACK=1`
  - Dedicated VM or low-privilege user account.

## Reporting a Vulnerability

If you discover a security vulnerability in **Rainbow Hermes / Rusty Hermes**, please do **not** open a public issue with exploit details. Report it privately via GitHub Security Advisories on the repository or contact the maintainer (`B1ackbu2n51`).
