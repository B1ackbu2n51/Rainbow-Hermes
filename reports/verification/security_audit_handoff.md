# Agent Handoff — Rainbow Hermes Security Audit Remediation

Dieses Dokument ermöglicht es jedem anderen Coding-Agenten, die Behebung des unabhängigen Security-Audits nahtlos, sicher und ohne Kontextverlust an jedem beliebigen Einzelschritt zu übernehmen.

---

## 1. Kernkontext & verbindliche Leitplanken

- **Repository:** `C:\AI\Hermes_rust` (GitHub: `https://github.com/B1ackbu2n51/Rainbow-Hermes.git`, Branch: `main`)
- **Aktuelle Version:** `0.4.4` (Zyklus-1 `v0.4.2` bei `31beaef535`, Zyklus-2 `v0.4.3` bei `51be29b589`, Zyklus-3 `v0.4.4` 100% abgeschlossen)
- **Primärquellen:**
  - Erstes Original-Audit (unverändert): [`reports/verification/Rainbow-Hermes-Security-Audit.md`](./Rainbow-Hermes-Security-Audit.md) (100% abgeschlossen in `v0.4.2`)
  - Zweites Original-Audit (unverändert): [`reports/verification/Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) (100% abgeschlossen in `v0.4.3`)
  - Drittes Original-Audit (unverändert, aktiver Zyklus 3): [`reports/verification/Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) (`RH43-01`–`RH43-04`)
  - Lebender Fortschritts- & Begründungs-Tracker (nach **jedem** Einzelschritt aktualisieren!): [`reports/verification/security_audit.md`](./security_audit.md)
  - Dieses Übergabedokument (nach **jedem** Einzelschritt aktualisieren!): [`reports/verification/security_audit_handoff.md`](./security_audit_handoff.md)
- **Zwingende Arbeitsregeln des Nutzers:**
  1. **Gelöschter Code ist kein Fix:** Lücken ausschließlich durch Erweiterung, Härtung, Policies, Isolation und Durchsetzung schließen — keine Features/Funktionalität einfach entfernen.
  2. **Kleine Einzelschritte:** Pro Finding genau ein fokussierter, isolierter Schritt mit gründlicher Sicherheitsanalyse (keine neuen Lücken durch Seiteneffekte/Regressionen).
  3. **Tests bei jedem Schritt:** Betroffene bestehende Tests sauber anpassen UND neue Security-Regressionstests (`SEC-701` bis `SEC-710`) schreiben und grün laufen lassen.
  4. **Bei größeren Design-/Breaking-Default-Entscheidungen:** Immer erst beim Nutzer nachfragen.
  5. **User-Live-DB schützen:** `%LOCALAPPDATA%\rusty-hermes\hermes.db` (`181 MB`) **NIEMALS** verändern oder in Tests öffnen — alle Tests nutzen `tempfile::tempdir()`.
  6. **Workspace-Invarianten einhalten:**
     - `AGENTS.md` strikt `< 12.000` Zeichen.
     - Desktop-UI: `0` inline `on*=`-Attribute, `withGlobalTauri: false`, `0` `window.alert()`/`window.confirm()`, `shell.rs` ohne `.eval(`.
     - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` muss mit **0 Warnungen** bestehen.
     - `0` Test-Makros (nur literale `#[test]` / `#[tokio::test]`).

---

## 2. Build-, Test- & Umgebungs-Cheatsheet (Windows + Linux Docker)

- **Shell:** Windows PowerShell 5.1 (kein `&&` nutzen, sondern `; if ($LASTEXITCODE -eq 0) { ... }`).
- **Cargo-Umgebung:** Immer `$env:CARGO_INCREMENTAL = '0'` und `--target x86_64-pc-windows-gnu` setzen!
- **Gezielte Crate-Tests (schnell nach jedem Einzelschritt):**
  ```powershell
  Set-Location C:\AI\Hermes_rust; $env:CARGO_INCREMENTAL = '0'
  cargo test -p hermes-gateway --target x86_64-pc-windows-gnu mcp_server
  cargo test -p hermes-plugins --target x86_64-pc-windows-gnu
  cargo test -p hermes-tools --target x86_64-pc-windows-gnu sandbox
  cargo test -p hermes-agent --target x86_64-pc-windows-gnu
  ```
- **Clippy auf geänderte Crates / gesamten Workspace:**
  ```powershell
  Set-Location C:\AI\Hermes_rust; $env:CARGO_INCREMENTAL = '0'
  cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
  ```
- **Native Linux-Tests (Landlock / `bwrap` / Plugin-Linux-Sandbox) im vorhandenen Docker-Builder:**
  ```powershell
  docker run --rm -v "C:\AI\Hermes_rust:/work" `
    -v hermes-linux-cargo-registry:/usr/local/cargo/registry `
    -v hermes-linux-target:/target-linux `
    -e CARGO_TARGET_DIR=/target-linux `
    rusty-hermes-linux-builder:latest `
    cargo test -p hermes-tools --lib sandbox
  ```
- **Desktop-UI-Tests:** `node crates/hermes-desktop/tests/ui_controllers_test.mjs`
- **Quality Gates (am Ende jeder größeren Phase / vor Release):**
  ```powershell
  cargo run -p hermes-dev-tools --target x86_64-pc-windows-gnu -- security-report --json reports\verification\security-regression-latest.json --markdown reports\verification\security-regression-latest.md
  cargo run -p hermes-dev-tools --target x86_64-pc-windows-gnu -- alignment
  cargo run -p hermes-dev-tools --target x86_64-pc-windows-gnu -- test-controller --verify-repro
  ```

---

## 3. Empfohlene Reihenfolge der Einzelschritte & betroffene Dateien

Die Reihenfolge geht bewusst von kleinsten/risikoärmsten bis zu den größten OS-Sandbox-Erweiterungen, damit jeder Schritt sauber isoliert verifiziert werden kann:

| Schritt | Finding | Kern-Dateien | Zugehörige Audit-Tests | Status |
| :---: | :---: | :--- | :---: | :---: |
| **1** | **RH-004** | `crates/hermes-tools/src/guardrails.rs`, `crates/hermes-gateway/src/mcp_server.rs` (zentrale Redaktionsschicht für `prompts/get`, `resources/read`, `tools/call` + PEM/Token-Muster) | `SEC-706` | **DONE** (`61e4f22650`) |
| **2** | **RH-005** | `crates/hermes-gateway/src/mcp_server.rs`, `crates/hermes-cli/src/main.rs`, `crates/hermes-gateway/tests/critical_boundaries_audit.rs` | `SEC-707` | **DONE** (`0cc84e4bf3`) |
| **3** | **RH-006** | `crates/hermes-gateway/src/gateway_server/state.rs`, `crates/hermes-gateway/src/mcp_server.rs`, `crates/hermes-cli/src/main.rs` (+ Cross-Profile-Fallback-Fix) | `SEC-708` | **DONE** (`9d4b96871e`) |
| **4** | **RH-003** | `crates/hermes-gateway/src/mcp_security.rs`, `crates/hermes-gateway/src/mcp.rs`, `crates/hermes-gateway/src/gateway_server/system_api.rs` | `SEC-709` | **DONE** (`5cc5eb8bab`) |
| **5** | **RH-007** | `crates/hermes-tools/src/sandbox.rs`, `crates/hermes-tools/src/lib.rs`, `crates/hermes-gateway/src/gateway_server/system_api.rs` | `SEC-701`, `SEC-702` | **DONE** (`b6ecb15011`) |
| **6** | **RH-001** | `crates/hermes-tools/src/sandbox.rs`, `crates/hermes-tools/src/lib.rs`, `crates/hermes-agent/src/tool_dispatch/mod.rs`, `crates/hermes-gateway/src/gateway_server/system_api.rs` | `SEC-703` | **DONE** (`afc9a6dc42`) |
| **7** | **RH-002** | `crates/hermes-plugins/Cargo.toml`, `crates/hermes-plugins/src/runtime.rs`, `crates/hermes-plugins/src/manifest.rs`, `crates/hermes-plugins/python/bridge_shim.py`, `crates/hermes-gateway/src/gateway_server/plugins_api.rs` | `SEC-704`, `SEC-705` | **DONE** (`9771d6f840`) |
| **8** | **P2 / Ketten** | `crates/hermes-agent/src/prompt.rs`, `crates/hermes-agent/tests/security_fuzz_differential_redteam_suite.rs`, `crates/hermes-gateway/tests/critical_boundaries_audit.rs`, `SECURITY.md`, `CHANGELOG.md`, `security-regression-latest.{json,md}` | `SEC-710` + Ketten A/B/C | **DONE** (`f48422669d`) |

---

## 4. Aktueller Stand & offene Entscheidungen (Stand: 2026-12-02)

- **Abgeschlossen:**
  - `reports/verification/Rainbow-Hermes-Security-Audit.md` eingecheckt (`a12cd53b1e`) und auf `origin/main` gepusht.
  - Alle 7 Findings (`RH-001` bis `RH-007`) zeilenweise gegen `v0.4.1` verifiziert; Bonus-Leak (`mcp_server.rs:186-187` Cross-Profile-Fallback auf `root/MEMORY.md`) dokumentiert.
  - **Schritt 1 (RH-004 + `SEC-706`) abgeschlossen & verifiziert (`61e4f22650`):** zentrale MCP-Redaktionsschicht (`redact_mcp_text`) auf allen MCP-Ausgabepfaden (`resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `tools/call`) + erweiterte PEM-/Token-Redaktion in `guardrails.rs`.
  - **Schritt 2 (RH-005 + `SEC-707`) abgeschlossen & verifiziert (`0cc84e4bf3`):** `McpServerOptions::default()` auf `read_only = true`, getrennte `DEFAULT_READ_ONLY_MCP_TOOLS` / `DEFAULT_WRITE_MCP_TOOLS`, Pro-Client-Scoping (`mcp.server.clients.<id>.*`), `manual`-Approval-Default auf mutierenden Tools, CLI `--allow-write` & `--client`.
  - **Schritt 3 (RH-006 + `SEC-708`) abgeschlossen & verifiziert (`9d4b96871e`):** Pflicht-Auth auf `/api/mcp/serve` auch bei Read-Only (`401`/`403`), `expose_private_resources` Default `false` (Opt-in per Config/CLI `--expose-private-resources`), Client-Identität via `X-Hermes-Mcp-Client`, Cross-Profile-Fallback auf `root/MEMORY.md` beseitigt.
  - **Schritt 4 (RH-003 + `SEC-709`) abgeschlossen & verifiziert (`5cc5eb8bab`):** `McpSecurityPolicy` (Standard vs. Strict Allowlist), Inline-Interpreter-Egress-/Persistenz-Scan (`python`/`node`/`ruby`/`perl`/`deno`/`bun`), Loader-Env-Sperre (`NODE_OPTIONS`/`LD_PRELOAD`/`PYTHONSTARTUP` u. a.), Stdio-MCP OS-Sandbox (`ChildJobGuard` / Unix `setpgid`+`RLIMIT_AS`), HTTP-Config-Sperre auf `mcp.security.*`/`mcp.command_allowlist`/`mcp.allowlist_mode`.
  - **Schritt 5 (RH-007 + `SEC-701`/`SEC-702`) abgeschlossen & verifiziert (`b6ecb15011`):** Linux Landlock ABI v4+ TCP-Netzwerksperre (`LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP` bei `!allow_network`), `SandboxLimits::{allow_network, require_network_isolation, strict_profile, validate_for_backend}`, `configure_unix_custom_sandbox` für RH-002 vorbereitet, HTTP-Config-Sperre für `permissions.sandbox_allow_network`/`sandbox_require_network_isolation`; verifiziert auf Windows (16+96 Tests PASS) und nativem Linux-6.18-Kernel mit Landlock ABI v7 (18/18 PASS, 0 Warnungen).
  - **Schritt 6 (RH-001 + `SEC-703`) abgeschlossen & verifiziert (`afc9a6dc42`):** Reale Win32-Integration `CreateRestrictedToken` -> `CreateProcessAsUserW` (`CREATE_SUSPENDED` -> Zero-Race `ChildJobGuard::assign_handle` vor `ResumeThread`, deaktivierte Privilegien & Admin-SID, optional Low Integrity `S-1-16-4096`) + `requires_elevated_manual_floor` (`windows_os_unisolated_shell` für nicht-read-only Windows-`os`-Shell trotz `auto`/`yolo`) + strukturierte Sandbox-Audit-Logs + HTTP-Config-Sperre auf `security.profile`/`security.allow_auto_windows_os_shell`/`permissions.windows_*`/`plugins.sandbox.*`; verifiziert (97/97 `windows_sandbox_and_security_matrix` + 77/77 `adversarial_redteam_suite` + Linux-Docker-Kompilierung 0 Warnungen).
  - **Schritt 7 (RH-002 + `SEC-704`/`SEC-705`) abgeschlossen & verifiziert (`9771d6f840`):** `PluginSandboxPolicy` + Manifest-Capability-Auswertung (`allows_network`/`allows_subprocess`), Windows `ChildJobGuard` (1 GiB / 16 PIDs / UI-Limits), Linux `configure_unix_custom_sandbox` (Landlock FS + ABI v4+ TCP-Sperre ohne `network`-Capability + 9p-sicheres Read-Only-Shim-Staging), unveränderlicher PEP-578 `sys.addaudithook` in `bridge_shim.py`, profil- & plugin-isoliertes `HERMES_HOME`/`work_dir` in `plugins_api.rs`; verifiziert auf Windows (177/177 `hermes-plugins` PASS) und nativem Linux-6.18-Docker (12/12 `plugin_runtime` PASS inkl. `SEC-704` & `SEC-705`, 0 Warnungen).
  - **Schritt 8 (Abschluss — `SEC-710`, Angriffsketten A/B/C, Voll-Suite, Quality Gates, Doku & Push) abgeschlossen (`f48422669d`):** `sanitize_memory_prompt_block` in `prompt.rs`, End-to-End-Tests für `SEC-710` & Angriffsketten A/B/C, Voll-Workspace-Clippy (`0` Warnungen), **`5.703` literale Rust-Tests (`0` failed)**, `ui_controllers_test.mjs` PASS, `security-report` (`ALL GATES PASSED`), `alignment` (`19/19`), `test-controller --verify-repro` (`36/36`), `SECURITY.md` & `CHANGELOG.md` aktualisiert, alles auf `origin/main` gepusht.
- **Verbindlich vom Nutzer bestätigte Architekturentscheidungen:**
  1. **RH-005 & RH-006:** Least-Privilege-Default — Stdio & HTTP MCP standardmäßig `read_only = true` (`--allow-write` / `mcp.server.allow_write=true` für Schreibtools), HTTP-MCP immer mit Pflicht-Auth, private Ressourcen (`MEMORY.md`, `USER.md`, `sessions*`) standardmäßig gesperrt (Opt-in per `--expose-private-resources` / `mcp.server.expose_private_resources=true`).
  2. **RH-001 & RH-007:** Gestuft nach `security.profile` — `standard`: Win32 Restricted-Token-Spawn (`CreateProcessAsUserW`) + `manual`-Approval-Floor für riskante Windows-`os`-Shell + Linux Landlock ABI v4 TCP-Sperre (`allow_network=false`); `strict`: harter Fail-Closed-Block ohne `wsl_bwrap`/`bwrap`/`docker`.
  3. **RH-002 & RH-003:** Zweistufig ohne Funktionsverlust — `PluginSandboxPolicy` (Job Object / Landlock / `bwrap` + isoliertes Work-Dir + Netzwerksperre ohne Manifest-Capability); `McpSecurityPolicy` mit Standard-Runtime-Allowlist (`node`/`npx`/`uvx`/`python`/`docker`) + Inline-Code-Egress-Scan + OS-Sandbox im `standard`-Profil und strikter expliziter Allowlist im `strict`-Profil.
- **Status Zyklus 2 (`Rainbow-Hermes-Security-Audit-v0.4.2.md`, `RH-A01`–`RH-A07` + UX/Installer → `v0.4.3`):**
  - **Schritt 0 (`9f8a63a3cd`):** `reports/verification/Rainbow-Hermes-Security-Audit-v0.4.2.md` unverändert eingecheckt & gepusht.
  - **Schritt 1 (`UX-1`, `c9eb95e095`):** Deutsche Approval-Erklärungen (`ApprovalExplanation` / `explain_approval_action` in `approval.rs` + `renderApprovalExplanationHtml` & Deduplizierung in `app-events.js` + `shell.rs`), alle UI-CLI-Buttons auf `rusty_hermes ...` korrigiert (`backend-hub.js`, `app-panels.js`, `app-composer.js`), `ui_controllers_test.mjs` PASS, `approval::tests` 19/19 PASS, Clippy 0 Warnungen.
  - **Schritt 2 (`RH-A01` + `RH-A07`, `3208f5b2f3`):** MCP-HTTP vollständige DNS-SSRF-Validierung aller aufgelösten IPs (`validate_outbound_url_dns`) + atomares IP-Pinning (`resolve_to_addrs`) in `mcp.rs`, explizites CLI-gesperrtes `mcp.allow_private_urls`-Opt-in (Cloud-Metadata stets blockiert), 55+15+18 Tests PASS, Clippy 0 Warnungen.
  - **Schritt 3 (`RH-A06`, `8ffad9f5dc`):** MCP Command-Allowlist kanonische Pfad- & Trusted-Root-Prüfung, Ablehnung von `/tmp/attacker/python`, relativen Pfaden, PATH-Hijacks & Symlinks in untrusted Dirs + optionales SHA-256-Pinning (`mcp.command_sha256.*` HTTP-gesperrt), 56/56 `mcp` Tests PASS, Clippy 0 Warnungen.
  - **Schritt 4 (`RH-A02` + `RH-A05`, `91d1386bba`):** Fail-Closed Windows `ChildJobGuard::try_new` + Kill-on-assign-fail an allen 6 Spawn-Stellen (`sandbox.rs`, `lib.rs`, `code_kernel.rs`, `process_registry.rs`, `runtime.rs`, `mcp.rs`), fail-closed Unix `setpgid`/`RLIMIT_AS`/`RLIMIT_NPROC`, minimale Linux-Landlock-`/dev/{null,zero,urandom,random}`-Dateiregeln, `os.fork`/`os.forkpty` in `bridge_shim.py`; verifiziert auf Windows & nativem Linux-6.18-Docker (0 Warnungen).
  - **Schritt 5 (`RH-A04`, `c2d8efb04f`):** Echte Durchsetzung von `mcp.sandbox_backend` (`bwrap`/`wsl_bwrap`/`docker`/`podman`/`os`), `mcp.allow_network` (Linux Landlock ABI v4+ TCP-Sperre / `--unshare-all` / `--network=none`) & `strict`-Fail-Closed für Stdio-MCP; verifiziert auf Windows (58/58 PASS, Clippy 0 Warnungen) & nativem Linux-6.18-Docker (`rh_a04_*` PASS).
  - **Schritt 6 (`RH-A03`, `3482f08187`):** Windows Restricted Token (`CreateRestrictedToken` + `CreateProcessAsUserW` + Zero-Race `ChildJobGuard` mit Live-Stdin/Stdout-Pipes) für Python-Plugins in `sandbox.rs` + `runtime.rs`, `ctypes.dlopen`-Guard in `bridge_shim.py`, ehrliche `isolation_tier`/`restricted_token_applied`/`pep578_defense_in_depth`-Ausgabe in `capabilities()`; verifiziert Windows 178/178 PASS (inkl. `4/4 real_plugins_e2e`) + nativer Linux-6.18-Docker 13/13 PASS, Clippy 0 Warnungen.
  - **Schritt 7 (`UX-2`, `7771f500a9`):** Geführter Security-Setup-Wizard in `hermes-installer` (Win32 GUI + Windows/Linux CLI) mit `HostSecurityReadiness`, `SecuritySetupPlan`, `probe_host_security_readiness()`, `setup_security_components()` (non-destruktiv via `rusty_hermes config set`), optionaler WSL2-`bubblewrap`-Einrichtung, Offline-/OS-Bricking-Schutz und deutschem Sicherheits-Einrichtungsbericht; verifiziert Windows 105/105 PASS (inkl. E2E `guided_security_setup_persists_sandbox_defaults_non_destructively`) + nativer Linux-6.18-Docker (`RUSTFLAGS="-D warnings"`) PASS, Clippy 0 Warnungen.
  - **Schritt 8 (`v0.4.3` — ABGESCHLOSSEN):** Voll-Verifikation 100% grün (`5.718` literale Rust-Tests, `0` Clippy-Warnungen, nativer Linux-6.18-Docker `20+13+3+3` PASS, `ui_controllers_test.mjs` PASS, `security-report` `ALL GATES PASSED`, `alignment` `19/19`, `test-controller --verify-repro` `36/36`), Version-Bump `0.4.3`, Doku-Sync (`CHANGELOG.md`, `README.md`, `SECURITY.md`), signiertes Windows+Linux Release `v0.4.3`, lokales Deploy nach `%LOCALAPPDATA%\Rusty_Hermes\bin`, Tag `v0.4.3` & Push.
  - **Status Zyklus 3 (`Rainbow-Hermes-Security-Audit-v0.4.3.md`, `RH43-01`–`RH43-04` → `v0.4.4`):**
    - **Schritt 0 (`73571ad340`):** `reports/verification/Rainbow-Hermes-Security-Audit-v0.4.3.md` unverändert eingecheckt & gepusht; alle 4 Findings gegen `v0.4.3` verifiziert.
    - **Schritt 1 (`RH43-01`, `327c29d64b`):** Minimaler Least-Privilege-Dateibaum für alle `bwrap`/`wsl_bwrap`- & Linux-Landlock-Sandboxes (`sandbox.rs`, `mcp_security.rs`, `mcp.rs`, `runtime.rs`) ohne `--ro-bind / /`, ohne `/mnt`/`/media`/`/run`/`/var`/`/opt`; verifiziert auf Windows (`18+1+59` PASS, Clippy `0`) & nativem Linux-6.18-Docker mit echtem Live-`bwrap`-Test (`21+1+13+1+3` PASS, `RUSTFLAGS="-D warnings"`).
    - **Schritt 2 (`RH43-03`, `de1c1245cd`):** Einheitlicher Zero-Race Windows `CREATE_SUSPENDED`-Job-Object-Spawner (`spawn_in_job_suspended`/`run_in_job_suspended`) in `sandbox.rs`, ausgerollt auf alle 5 verbliebenen Windows-Spawn-Pfade (`lib.rs`, `code_kernel.rs`, `process_registry.rs`, `mcp.rs`, `runtime.rs`) — `0` Windows-Post-Spawn-`assign_pid()`-Aufrufe im gesamten Workspace; verifiziert (`19+8+4+97+13+59` PASS, Clippy `0`, Linux `-D warnings` `0`).
    - **Schritt 3 (`RH43-02`, `aec6c95c23`):** 15-Instruktionen-Linux-`seccomp-bpf`-Filter (`AF_INET`/`AF_INET6`/`AF_PACKET`/`AF_VSOCK`/`AF_BLUETOOTH` + x32/Compat-ABI/`io_uring_setup`-Block) in `sandbox.rs` + `McpNetworkIsolationMode` (`FullNamespace` Default fail-closed auch auf Linux `os`, `KernelSocketFilter`, `TcpOnly`, `mcp.network_isolation` HTTP-gesperrt); verifiziert auf Windows (`19+60` PASS, Clippy `0`) & nativem Linux-6.18-Docker (`22+3+2` PASS inkl. Live-Nachweis für IPv4 TCP/UDP, IPv6, DNS & `0` UDP-Datagramme).
    - **Schritt 4 (`RH43-04` + P1-Ergänzung, `6f4cd9c662`):** `PluginTrustLevel` (`TrustedBuiltin`/`UntrustedThirdParty`), `PluginIsolationSummary`, `auto`-Backend-Auswahl, fail-closed `require_full_network_namespace` & Untrusted-OS-Prüfung in `runtime.rs`/`plugins_api.rs` (`plugins.trusted` HTTP-gesperrt); systematischer Native-Extension-Schutz (`ExtensionFileLoader`, `_imp.create_dynamic`, `cffi`/`_ctypes`, `os.add_dll_directory`, `mmap(PROT_EXEC)`) in `bridge_shim.py`; farbkodierte Isolationstiefen-Badges (`formatPluginIsolationBadge`) in `capabilities-panel.js`; verifiziert auf Windows (`180` `hermes-plugins` + `2` `plugins_api` + `ui_controllers_test.mjs`, Clippy `0`) & nativem Linux-6.18-Docker (`14+2` PASS inkl. Live-Kernel-`seccomp-bpf` UDP/IPv6-Blockade im Plugin-Prozess).
    - **Schritt 5 (`v0.4.4` — ABGESCHLOSSEN):** Voll-Verifikation 100% grün (`5.726` literale Rust-Tests, `0` Clippy-Warnungen, nativer Linux-6.18-Docker `22+14+3+3+2+3` PASS, `ui_controllers_test.mjs` PASS, `security-report` `ALL GATES PASSED`, `alignment` `19/19`, `test-controller --verify-repro` `36/36`), Version-Bump `0.4.4`, Doku-Sync (`CHANGELOG.md`, `README.md`, `SECURITY.md`), signierte Windows+Linux Standard- & TL-Releases `v0.4.4`, lokales Deploy nach `%LOCALAPPDATA%\Rusty_Hermes\bin`, Tag `v0.4.4` & Push.
