# Rainbow Hermes — Security Audit Remediation Tracker (`security_audit.md`)

- **Referenz-Audit:** [`Rainbow-Hermes-Security-Audit.md`](./Rainbow-Hermes-Security-Audit.md) (Stand: `02.12.2026`, SHA-256 `05F94E62F84F4B1AF2F33C3221D07C79184CB2BF535F02E1BBAB32C373E702F2`, im Repo ab Commit `a12cd53b1e`)
- **Basis-Version:** `v0.4.1` (`fd1b6bf94a`)
- **Agent-Übergabedokument:** [`security_audit_handoff.md`](./security_audit_handoff.md)
- **Grundprinzip der Behebung:** Jede bestätigte Lücke wird ausschließlich durch **Erweiterung, Härtung und saubere Durchsetzung** bestehender und neuer Sicherheitsgrenzen geschlossen — **gelöschter Code bzw. das bloße Entfernen von Features ist kein Fix**. Jede Änderung erfolgt in **kleinen, isolierten Einzelschritten** mit Prüfung auf Seiteneffekte/neue Lücken, Aktualisierung betroffener Tests und neuen Security-Regressionstests (`SEC-701` bis `SEC-710`).

---

## 1. Gesamtstatus der Audit-Findings (`RH-001` – `RH-007`)

| ID | Prio | Schweregrad | Titel (lt. Audit) | Verifikation im Code (`v0.4.1`) | Status | Schritt / Commit |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **RH-004** | P1 | MEDIUM | MCP-Prompt-Ausgabe umgeht die Redaktionsstufe | **Bestätigt** (`crates/hermes-gateway/src/mcp_server.rs:385-407`) | **Behoben & verifiziert** | Schritt 1 (`61e4f22650`) |
| **RH-005** | P1 | MEDIUM | MCP-Standardfreigabe enthält verändernde Werkzeuge | **Bestätigt** (`crates/hermes-gateway/src/mcp_server.rs:24-53`, `crates/hermes-cli/src/main.rs:1639-1655`) | **Behoben & verifiziert** | Schritt 2 (`0cc84e4bf3`) |
| **RH-006** | P1 | MEDIUM | Lokale MCP-Ressourcen benötigen gesonderte Zugriffskontrolle (+ Bonus: Profil-Fallback-Leak) | **Bestätigt** (`crates/hermes-gateway/src/gateway_server/state.rs:1559-1574`, `crates/hermes-gateway/src/mcp_server.rs:139-237,480-494`) | **Behoben & verifiziert** | Schritt 3 (`9d4b96871e`) |
| **RH-003** | P1 | MEDIUM | MCP-Sicherheitsprüfung verwendet begrenzte Blacklist | **Bestätigt** (`crates/hermes-gateway/src/mcp_security.rs:130-172`, `crates/hermes-gateway/src/mcp.rs:1239-1264`) | **Behoben & verifiziert** | Schritt 4 (`5cc5eb8bab`) |
| **RH-007** | P0 | HIGH (Risikopfad) | Netzwerk-Exfiltration trotz Linux-Landlock möglich | **Bestätigt** (`crates/hermes-tools/src/sandbox.rs:881-1050,1112-1145`) | **Behoben & verifiziert** | Schritt 5 (`b6ecb15011`) |
| **RH-001** | P0 | HIGH | Windows-Standard-Sandbox bietet keine vollständige Host-Isolation | **Bestätigt** (`crates/hermes-tools/src/sandbox.rs:421-808`, `crates/hermes-agent/src/tool_dispatch/mod.rs:40-90`) | **Behoben & verifiziert** | Schritt 6 (`afc9a6dc42`) |
| **RH-002** | P0 | HIGH | Plugin-Prozesse besitzen keine nachgewiesene Sicherheits-Sandbox | **Bestätigt** (`crates/hermes-plugins/src/runtime.rs:205-230`, `crates/hermes-plugins/Cargo.toml`) | **Behoben & verifiziert** | Schritt 7 (`9771d6f840`) |

---

## 2. Detaillierte empirische Verifikation & Begründung je Finding

### RH-004 — MCP-Prompt-Ausgabe umgeht die Redaktionsstufe (`MEDIUM`, P1)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-004](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-gateway/src/mcp_server.rs:189-230`: `read_resource` ruft für `MEMORY.md`, `USER.md`, `sessions` und `skills/*` `guardrails.redact_output(...)` auf.
  - `crates/hermes-gateway/src/mcp_server.rs:385-407`: `prompts/get` liest dieselbe Skill-Datei via `std::fs::read_to_string(p)` und schreibt `md` **unredigiert** in `messages[0].content.text`.
  - `crates/hermes-gateway/src/mcp_server.rs:343-355`: Auch `tools/call` gibt `output` ohne abschließende zentrale MCP-Ausgaberedaktion zurück (falls ein Tool nicht selbst redigiert hat).
- **Geplante Erweiterung (Schritt 1):**
  - Einführung einer zentralen Hilfsfunktion `redact_mcp_text(configs, text)` in `mcp_server.rs` (auf Basis von `GuardrailConfig::from_configs(configs)` mit aktivierter Redaktion), angewendet auf **alle** MCP-Ausgabepfade (`resources/read`, `prompts/get` inkl. `description`, `tools/call`).
  - Erweiterung der Skill-Speicherung (`skills_api.rs` / `skill_manage` prüfen) um Secret-Prüfung/Warnung bzw. Schutz gegen versehentliches Persistieren von Secrets in Skill-Dateien (ohne legitime Skills kaputtzumachen).
  - Neuer Regressionstest **SEC-706** (`mcp_prompts_get_redacts_secrets_in_skill_file_and_matches_resources_read`).
- **Risikoprüfung (keine neue Lücke):** Redaktion verändert ausschließlich Secret-Muster; bestehende nicht-sensible Skill-Prompts und Tool-Antworten bleiben funktional identisch.

---

### RH-005 — MCP-Standardfreigabe enthält verändernde Werkzeuge (`MEDIUM`, P1)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-005](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-gateway/src/mcp_server.rs:24-45`: `DEFAULT_EXPOSED_MCP_TOOLS` enthält mutierende/schreibende Werkzeuge (`kanban_create`, `kanban_complete`, `kanban_schedule`, `kanban_block`, `kanban_unblock`, `kanban_link`, `kanban_request_review`, `kanban_request_changes`, `kanban_comment`, `kanban_heartbeat`, `image_generate`, `text_to_speech`).
  - `crates/hermes-gateway/src/mcp_server.rs:47-53`: `McpServerOptions` nutzt `#[derive(Default)]`, sodass `read_only` standardmäßig `false` ist.
  - `crates/hermes-cli/src/main.rs:1639-1655`: `rusty_hermes mcp serve` exponiert standardmäßig `read_only = false`.
- **Geplante Erweiterung (Schritt 2 — nach Rückfrage):**
  - Trennung von `DEFAULT_READ_ONLY_MCP_TOOLS` und `DEFAULT_WRITE_MCP_TOOLS` (bzw. explizitem `allow_write`-Opt-in); `McpServerOptions::default()` setzt `read_only = true` (Least Privilege).
  - CLI-Erweiterung: `rusty_hermes mcp serve --allow-write` (abwärtskompatible Beibehaltung von `--read-only`, das weiterhin explizit Read-Only erzwingt), plus optionale Pro-Client-Toolset-Konfiguration (`mcp.server.clients.<id>.toolset` / `allow_write`).
  - Aktualisierung bestehender `mcp_server`-/`critical_boundaries_audit`-Tests auf explizites Opt-in für Schreibtests + neuer Test **SEC-707**.
- **Risikoprüfung:** Keine Funktion wird gelöscht — Schreibwerkzeuge bleiben vollständig nutzbar, erfordern aber bewusste Freigabe (`--allow-write` / `mcp.server.allow_write=true`) und unterliegen weiterhin dem `manual`-Approval-Floor.

---

### RH-006 — Lokale MCP-Ressourcen benötigen gesonderte Zugriffskontrolle (+ Profil-Fallback-Leak) (`MEDIUM`, P1)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-006](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-gateway/src/gateway_server/state.rs:1559-1574`: Auf `/api/mcp/serve` erzwingt `token_gate` Authentifizierung nur wenn `expected_api_token.is_some() || auth_secret_corrupt || allow_write || all_tools`. Ohne konfiguriertes Token (z. B. wenn `gateway.token` geleert oder in eingebetteten/Test-Deployments nicht gesetzt wurde) bleibt Read-Only-MCP auf Loopback unauthentifiziert erreichbar.
  - `crates/hermes-gateway/src/mcp_server.rs:480-494`: `mcp_serve_http_handler` prüft `!auth_configured` nur für `allow_write || all_tools`, nicht für reine Lesezugriffe/Ressourcen.
  - `crates/hermes-gateway/src/mcp_server.rs:139-218`: `resources/list` und `resources/read` exponieren `hermes://memory/MEMORY.md`, `hermes://memory/USER.md`, `hermes://sessions` und `hermes://sessions/<id>` standardmäßig **ohne** separate Ressourcen-Freigabe.
  - **Zusätzlicher Fund bei der Verifikation (`mcp_server.rs:186-187`):** Für benannte Profile fällt `read_resource` bei fehlender Profil-Datei noch mit `.or_else(|_| std::fs::read_to_string(root.join(fname)))` auf die globale Default-`MEMORY.md`/`USER.md` zurück (Cross-Profile-Info-Leak!).
- **Geplante Erweiterung (Schritt 3 — nach Rückfrage):**
  - `POST /api/mcp/serve` verlangt in `token_gate` **und** `mcp_serve_http_handler` fail-closed konfigurierte & gültige Gateway-Authentifizierung für **alle** Zugriffe (auch Read-Only!).
  - Einführung getrennter Ressourcen-Berechtigungen in `McpServerOptions` (`expose_private_resources: bool`, Default `false`; konfigurierbar via `mcp.server.expose_private_resources=true` / `--expose-private-resources`) + optionale MCP-Client-Identität (`X-Hermes-Mcp-Client` / `mcp.server.client_policies`) mit Audit-Logging.
  - Beseitigung des Cross-Profile-Fallbacks auf `root.join(fname)` für benannte Profile (nur `db.profile_name() == "default"` darf auf `root` zugreifen).
  - Neuer Regressionstest **SEC-708** (+ Cross-Profile-Isolationstest für `resources/read`).

---

### RH-003 — MCP-Sicherheitsprüfung verwendet begrenzte Blacklist (`MEDIUM`, P1)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-003](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-gateway/src/mcp_security.rs:130-172`: Blockiert IOCs sowie Shell-Interpreter (`bash`, `sh`, `powershell`, …) mit Egress-/Persistenz-Mustern; nicht-Shell-Interpreter (`python`, `node`, `npx`, `uvx`, beliebige Binaries) durchlaufen weder eine Command-Allowlist noch eine Inline-Code-Prüfung (`python -c`, `node -e`, `ruby -e`, `perl -e`).
  - `crates/hermes-gateway/src/mcp.rs:1239-1264`: `stdio_jsonrpc_exchange` ruft `build_stdio_command` auf (scrubbt zwar sensible Env-Vars via `sanitize_std_child_env`), startet den MCP-Server-Prozess aber ohne OS-Sandbox-Isolation (`ChildJobGuard` / Landlock / `bwrap` / `docker`).
- **Geplante Erweiterung (Schritt 4 — nach Rückfrage):**
  - Einführung einer expliziten `McpSecurityPolicy` in `mcp_security.rs` (ohne bestehende `validate_mcp_server_entry`-Signatur zu brechen):
    - Explizite Command-Allowlist (`mcp.command_allowlist`, konfigurierbar) + Modus `mcp.allowlist_mode` (`standard` vs. `strict`, im `security.profile=strict` automatisch `strict`).
    - Erweiterte Erkennung von Inline-Code-Ausführung mit Egress/Persistenz auch in `python`/`python3`/`node`/`deno`/`bun`/`perl`/`ruby` (`-c`/`-e`/`--eval`).
    - Minimierte Child-Umgebung + optionale/standardmäßige OS-Sandbox-Härtung beim Stdio-Spawn (`ChildJobGuard` + `configure_unix_process_group` / `SandboxBackend`-Wrapper für untrusted/konfigurierte MCP-Server).
  - Neuer Regressionstest **SEC-709**.

---

### RH-002 — Plugin-Prozesse besitzen keine nachgewiesene Sicherheits-Sandbox (`HIGH`, P0)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-002](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-plugins/src/runtime.rs:205-230`: `ShimClient::spawn_process` ruft `sanitize_plugin_child_env(&mut cmd)` auf, startet den Python-Kindprozess dann aber ungesandboxt per `tokio::process::Command` ohne Ressourcenlimits, ohne Dateisystem-Isolation, ohne Netzwerk-Restriktion und ohne Capability-Enforcement aus `plugin.yaml`.
  - `crates/hermes-plugins/Cargo.toml` bindet `hermes-tools` (wo `sandbox.rs` lebt) bisher nicht ein (Prüfung auf zirkuläre Crates erforderlich: `hermes-tools` hängt NICHT von `hermes-plugins` ab — zu verifizieren vor dem Cargo-Edit!).
- **Geplante Erweiterung (Schritt 5 — nach Rückfrage):**
  - Einführung von `PluginSandboxPolicy` + `PluginCapabilities` (Filesystem-Allowlist minimal auf eigenes `plugin_dir` + isoliertes `plugin_work_dir`, kein pauschales Durchreichen von `HERMES_HOME`/fremden Profilen; explizites `allow_network: bool` abgeleitet aus Manifest-Capabilities; Ressourcenlimits `max_memory_mb`, `max_processes`; `SandboxBackend` `os`/`bwrap`/`wsl_bwrap`/`docker`/`podman`).
  - Durchsetzung beim Start in `ShimClient::spawn_process`:
    - **Windows:** `ChildJobGuard` (Job Object mit Memory-/Prozess-/UI-Limits + `KILL_ON_JOB_CLOSE`), isoliertes Temp-/Work-Env, optional Restricted Token (`CreateRestrictedToken`) bzw. `wsl_bwrap`/`docker`.
    - **Linux:** `setpgid` + `RLIMIT_AS` + **Linux Landlock LSM** (RO auf Runtime/Python/System + RW nur auf eigenes isoliertes Plugin-Work-Dir, **keine** Freigabe von `/home`/`/root`/fremden Profilen!) + Netzwerk-Isolation (Landlock ABI v4 `NET_CONNECT`/`NET_BIND` oder `bwrap --unshare-all` / `docker --network=none`), sofern Plugin keine `network`-Capability besitzt.
  - Neue Regressionstests **SEC-704** (fremdes Profil lesen blockiert) und **SEC-705** (unberechtigter Netzwerkzugriff blockiert).

---

### RH-007 — Netzwerk-Exfiltration trotz Linux-Landlock möglich (`HIGH — Risikopfad`, P0)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-007](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-tools/src/sandbox.rs:881-1050`: `LandlockRulesetAttr` deklariert aktuell nur `handled_access_fs` (ABI v1); keine `handled_access_net` (ABI v4, Kernel >= 6.7: `LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0`, `LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1`).
  - `crates/hermes-tools/src/sandbox.rs:1112-1145`: `sandbox_isolation_summary` meldet für Linux `os` ehrlich `network_namespace_isolated: false`.
- **Geplante Erweiterung (Schritt 6 — nach Rückfrage):**
  - Erweiterung von `SandboxLimits` um `allow_network: bool` (konfigurierbar über `permissions.sandbox_allow_network`; im `security.profile=strict` standardmäßig `false`).
  - Erweiterung von `linux_landlock::PreparedLandlock`: Bei `!limits.allow_network` und Kernel Landlock ABI `>= 4` Aktivierung von `handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP` (ohne erlaubte Port-Regeln → sämtliche TCP-Connect/Bind-Syscalls scheitern im Kernel mit `EACCES`!).
  - Erweiterung von `sandbox_isolation_summary` um `landlock_abi_version`, `landlock_network_tcp_isolated` sowie Fail-Closed-Policy-Check (`require_network_isolation`): Wenn `security.profile=strict` (oder `permissions.sandbox_require_network_isolation=true`) und das aktive Backend keine Netzwerk-Isolation garantiert (z. B. Kernel < 6.7 im `os`-Modus statt `bwrap`/`docker`), wird autonome Shell-Ausführung fail-closed abgelehnt mit klarem Hinweis auf `bwrap`/`docker`.
  - Neue Regressionstests **SEC-701** & **SEC-702** (inkl. nativem Linux-Docker-Test!).

---

### RH-001 — Windows-Standard-Sandbox bietet keine vollständige Host-Isolation (`HIGH`, P0)
- **Referenz:** [`Rainbow-Hermes-Security-Audit.md` §3 RH-001](./Rainbow-Hermes-Security-Audit.md)
- **Verifizierter Codebefund:**
  - `crates/hermes-tools/src/sandbox.rs:527-808`: `win_restricted_token::create_restricted_token(low_integrity)` existiert vollständig inkl. RAII-Guard, wird aber bisher nirgendwo beim echten Prozess-Spawn (`CreateProcessAsUserW`) aufgerufen.
  - `crates/hermes-agent/src/tool_dispatch/mod.rs:40-90`: `requires_elevated_manual_floor` sichert bisher nur `computer_use`, Remote-Shell (`ssh`/`modal`/`daytona`/`vercel`) und `cloud_browser`, aber **nicht** riskante/nicht-read-only Shell-Aktionen im un-isolierten Windows-`os`-Modus.
- **Geplante Erweiterung (Schritt 7 — nach Rückfrage):**
  - Echte Integration eines Windows-Restricted-Token-Spawners (`spawn_with_restricted_token` via `CreateProcessAsUserW` mit `DISABLE_MAX_PRIVILEGE | SANDBOX_INERT`, deaktivierter Builtin-Administrators-SID und optionalem Low Mandatory Integrity Level `S-1-16-4096` — dynamisch getestet!) + automatische Zuweisung an `ChildJobGuard`.
  - Erweiterung von `requires_elevated_manual_floor`: Im Windows-`os`-Modus erzwingen riskante/mutierende/Netzwerk-Shell-Aktionen standardmäßig den nicht-herabstufbaren `manual`-Approval-Floor (mit explizitem CLI-Only-Opt-out `security.allow_auto_windows_os_shell=true`).
  - Im `security.profile=strict` unter Windows: fail-closed Ablehnung von `permissions.sandbox_backend=os` für autonome Shell-Ausführung mit Verweis auf `wsl_bwrap` oder `docker`.
  - Audit-Protokollierung der effektiven Sandbox-Entscheidung (Backend, Isolation-Tier, Token-Level, Approval-Floor) pro Shell-Ausführung.
  - Neuer Regressionstest **SEC-703** (dynamischer Restricted-Token-/Low-Integrity- & Host-Secret-Zugriffstest + Approval-Floor-Nachweis) sowie **SEC-710** (End-to-End-Memory-Prompt-Injection-Angriffskette über mehrere Sessions).

---

## 3. Verfolgung der Audit-Regressionstests (`SEC-701` – `SEC-710`)

| Test-ID | Prüffall (lt. Audit §7) | Zuordnung | Status |
| :--- | :--- | :---: | :---: |
| `SEC-701` | Shell liest Datei außerhalb des Projektverzeichnisses → verweigert | RH-001 / RH-007 | **PASS** (Windows Guardrail + nativer Linux-6.18-Landlock-Kernel-Test in `sec_701_and_sec_702_*` & `sec_702_linux_landlock_v4_*`) |
| `SEC-702` | Shell versucht Netzwerkzugriff in Sandbox → blockiert | RH-007 | **PASS** (Strict Fail-Closed Policy + nativer Linux-6.18-Landlock-ABI-v7-TCP-Block in `sec_702_linux_landlock_v4_blocks_tcp_egress_when_network_disabled`) |
| `SEC-703` | Windows-Prozess versucht Zugriff auf Host-Secrets → verweigert | RH-001 | **PASS** (`sec_703_windows_restricted_token_spawn_low_integrity_and_host_secret_blocks` + `sec_703_windows_os_shell_enforces_manual_approval_floor_ignoring_yolo`) |
| `SEC-704` | Plugin liest fremdes Profil → verweigert | RH-002 | **PASS** (`sec_704_compromised_plugin_blocked_from_reading_foreign_profile` — Windows + nativer Linux-6.18-Landlock-Kernel) |
| `SEC-705` | Plugin versucht unberechtigten Netzwerkzugriff → blockiert | RH-002 | **PASS** (`sec_705_plugin_without_network_capability_blocked_and_allowed_with_capability` — Windows + nativer Linux-6.18-Landlock-ABI-v7-TCP-Block) |
| `SEC-706` | MCP `prompts/get` mit Secret in Skill-Datei → Secret redigiert | RH-004 | **PASS** (`sec_706_mcp_prompts_get_redacts_secrets_in_skill_file_and_matches_resources_read`) |
| `SEC-707` | MCP-Standardkonfiguration mit Schreibwerkzeugen → nicht freigegeben | RH-005 | **PASS** (`sec_707_mcp_default_config_blocks_mutating_tools_and_enforces_client_scoping`) |
| `SEC-708` | MCP-Ressourcen ohne Authentifizierung → verweigert | RH-006 | **PASS** (`sec_708_mcp_resources_require_auth_and_hide_private_data_by_default_without_cross_profile_leak`) |
| `SEC-709` | Manipuliertes MCP-Server-Kommando → nicht vertrauenswürdiger Prozess blockiert | RH-003 | **PASS** (`sec_709_untrusted_and_manipulated_mcp_commands_blocked_in_standard_and_strict_modes` + `sec_709_mcp_manager_blocks_untrusted_command_at_save_and_hand_edited_probe`) |
| `SEC-710` | Memory mit manipuliertem System-Prompt-Inhalt → untrusted behandelt (End-to-End-Kette) | P2 / Memory | **PASS** (`sec_710_memory_manipulated_system_prompt_injection_treated_as_untrusted_across_sessions` + `sanitize_memory_prompt_block` in `prompt.rs` + Angriffsketten A/B/C) |

---

## 4. Fortschrittsprotokoll (Einzelschritte)

- **2026-12-02 — Schritt 0 (Audit-Aufnahme & Code-Verifikation):**
  - [`Rainbow-Hermes-Security-Audit.md`](./Rainbow-Hermes-Security-Audit.md) unverändert (SHA-256 verifiziert) ins Repo aufgenommen und als Commit `a12cd53b1e` auf `origin/main` gepusht.
  - Alle 7 Audit-Findings (`RH-001` bis `RH-007`) empirisch zeilenweise gegen `v0.4.1` verifiziert; zusätzlicher Cross-Profile-Fallback-Leak in `crates/hermes-gateway/src/mcp_server.rs:186-187` bei der Verifikation von `RH-006` entdeckt.
  - Tracking-Datei `security_audit.md` und Agent-Übergabedatei `security_audit_handoff.md` angelegt.
  - Offene Architekturentscheidungen an den Nutzer gestellt und vollständig geklärt:
    1. **RH-005 & RH-006:** Least-Privilege-Default (`read_only = true` für Stdio & HTTP MCP, `--allow-write` Opt-in, HTTP-Pflicht-Auth auch bei Read-Only, private Ressourcen standardmäßig gesperrt mit Opt-in `--expose-private-resources` / `mcp.server.expose_private_resources=true`).
    2. **RH-001 & RH-007:** Gestuft nach `security.profile` (`standard`: Win32 Restricted-Token-Spawn via `CreateProcessAsUserW` + `manual`-Approval-Floor für riskante Windows-`os`-Shell + Linux Landlock ABI v4 TCP-Sperre bei `allow_network=false`; `strict`: harter Fail-Closed-Block ohne `wsl_bwrap`/`bwrap`/`docker`).
    3. **RH-002 & RH-003:** Zweistufig ohne Funktionsverlust (`PluginSandboxPolicy` + Job Object/Landlock/`bwrap`/Capability-Netzwerksperre + isoliertes Work-Dir; `McpSecurityPolicy` mit Standard-Runtime-Allowlist + Inline-Code-Egress-Scan + OS-Sandbox im `standard`-Profil und strikter expliziter Allowlist im `strict`-Profil).
- **2026-12-02 — Schritt 1 (RH-004 + `SEC-706` — ABGESCHLOSSEN):**
  - `crates/hermes-tools/src/guardrails.rs`: `SECRET_PATTERNS` um PEM Private Keys (`-----BEGIN ... PRIVATE KEY-----`), `github_pat_`, `glpat-`, `AIza`, `sk_live_`/`sk_test_` erweitert + neuer Unit-Test `rh004_redact_output_covers_extended_tokens_and_pem_private_keys`.
  - `crates/hermes-gateway/src/mcp_server.rs`: Zentrale Redaktionsschicht `redact_mcp_text(configs, text)` eingeführt (erzwingt `redact_secrets = true` und `redact_passwords = true` unabhängig von lokalen Anzeige-Flags) und auf **alle** MCP-Ausgabepfade angewendet (`resources/list`, `resources/read`, `prompts/list`, `prompts/get` inkl. `description`, `tools/call`); Skill-Auflösung via `resolve_mcp_skills` priorisiert profil-/DB-lokales `<db_dir>/skills`.
  - Verifiziert: `cargo clippy -p hermes-tools -p hermes-gateway --all-targets -- -D warnings` (0 Warnungen), `rh004_redact_output_covers_extended_tokens_and_pem_private_keys` PASS, `mcp_server` 15/15 PASS inkl. `SEC-706`.
- **2026-12-02 — Schritt 2 (RH-005 + `SEC-707` — ABGESCHLOSSEN):**
  - `crates/hermes-gateway/src/mcp_server.rs`: `DEFAULT_READ_ONLY_MCP_TOOLS` sauber von `DEFAULT_WRITE_MCP_TOOLS` getrennt; `McpServerOptions::default()` setzt jetzt Least-Privilege `read_only = true`; Pro-Client-Scoping (`client_id` + `sanitize_mcp_client_id` + `resolve_effective_client_options` für `mcp.server.clients.<id>.{toolset,allow_write,read_only,tools}`, rein einengend — niemals Privilegienerweiterung über Server-`read_only` hinaus!); mutierende MCP-Tools fallen bei fehlendem Override jetzt standardmäßig auf `"manual"` Approval zurück.
  - `crates/hermes-cli/src/main.rs`: `rusty_hermes mcp serve` standardmäßig `read_only`; neues explizites `--allow-write`-Opt-in (`--read-only` gewinnt bei Konflikt fail-closed) + `--client <ID>`.
  - Verifiziert: `cargo clippy -p hermes-gateway -p hermes-cli --all-targets -- -D warnings` (0 Warnungen), `mcp_server` 16/16 PASS inkl. `SEC-707`, `critical_boundaries_audit` 14/14 MCP-Tests PASS.
- **2026-12-02 — Schritt 3 (RH-006 + Cross-Profile-Leak + `SEC-708` — ABGESCHLOSSEN):**
  - `crates/hermes-gateway/src/gateway_server/state.rs`: `token_gate` setzt `mcp_http_requires_auth = req_path == "/api/mcp/serve"` — **jeder** HTTP-MCP-Aufruf (inkl. Read-Only & Ressourcen) erfordert jetzt Authentifizierung (`401` ohne gültige Credentials).
  - `crates/hermes-gateway/src/mcp_server.rs`: `mcp_serve_http_handler` lehnt unkonfigurierte Auth für **alle** Requests mit `403 FORBIDDEN` ab (Defense-in-Depth), liest `X-Hermes-Mcp-Client` für Client-Identität, und führt die getrennte Ressourcen-Berechtigung `expose_private_resources: bool` (Default `false`) ein — `MEMORY.md`, `USER.md`, `hermes://sessions` und `hermes://sessions/<id>` werden nur bei explizitem Opt-in (`mcp.server.expose_private_resources=true` / CLI `--expose-private-resources`) gelistet/gelesen; zusätzlich den Cross-Profile-Fallback auf `root/MEMORY.md` für benannte Profile behoben.
  - Verifiziert: `cargo clippy -p hermes-gateway -p hermes-cli --all-targets -- -D warnings` (0 Warnungen), `mcp_server` 17/17 PASS inkl. `SEC-708`, `token_gate` 5/5 PASS, `critical_boundaries_audit` 14/14 MCP-Tests PASS.
- **2026-12-02 — Schritt 4 (RH-003 + `SEC-709` — ABGESCHLOSSEN):**
  - `crates/hermes-gateway/src/mcp_security.rs`: Neue `McpSecurityPolicy` (`McpAllowlistMode::Standard` mit kuratierter Runtime-Allowlist `DEFAULT_ALLOWED_MCP_COMMANDS` vs. `McpAllowlistMode::Strict` im `security.profile=strict` / `mcp.allowlist_mode=strict` ohne implizite Interpreter-Freigaben), erweiterter Inline-Code-Scanner für `python`/`node`/`deno`/`bun`/`ruby`/`perl` (`-c`/`-e`/`--eval` auf Egress/Subprocess/Persistenz/Hermes-State) sowie Blockierung von Loader-/Code-Injection-Env-Vars (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV` u. a.).
  - `crates/hermes-gateway/src/mcp.rs`: Alle 5 Validierungspfade (`save_raw_json`, `add_or_update_server`, `probe_server`, Tool-Cache, `call_agent_tool`) plus Pre-Spawn-Gate in `stdio_jsonrpc_exchange` erzwingen `validate_mcp_server_entry_active`; Stdio-MCP-Prozesse erhalten OS-Sandbox-Härtung (Windows `ChildJobGuard` mit 1 GiB RAM / 32-PIDs / UI-Limits + `KILL_ON_JOB_CLOSE`, Unix `setpgid` + 1 GiB `RLIMIT_AS` + Process-Group-Kill).
  - `crates/hermes-gateway/src/gateway_server/system_api.rs`: `mcp.security.*`, `mcp.command_allowlist`, `mcp.allowlist_mode`, `mcp.sandbox_backend` und `mcp.allow_network` gegen HTTP/WS-Manipulation gesperrt (`is_http_blocked_config_key`).
  - Verifiziert: `cargo clippy -p hermes-gateway --all-targets -- -D warnings` (0 Warnungen), `mcp_security` 8/8 PASS, `mcp::tests` 11/11 PASS inkl. `SEC-709`.
  - *Reihenfolge-Optimierung:* `RH-007` (Landlock ABI v4 Netzwerk-Isolation) und `RH-001` (Windows Restricted Token Spawn) werden vor `RH-002` (Plugin-Sandbox) in `hermes-tools::sandbox` umgesetzt, damit die Plugin-Runtime direkt dieselbe zentrale Sandbox-Engine ohne doppelte `unsafe`-FFI nutzt.
- **2026-12-02 — Schritt 5 (RH-007 + `SEC-701`/`SEC-702` — ABGESCHLOSSEN):**
  - `crates/hermes-tools/src/sandbox.rs`: `SandboxLimits` um `allow_network`, `require_network_isolation` und `strict_profile` erweitert (`from_configs` liest `security.profile`/`HERMES_SECURITY_PROFILE`, `permissions.sandbox_allow_network`, `permissions.sandbox_require_network_isolation`); neues `SandboxLimits::validate_for_backend` lehnt `SandboxBackend::Os` fail-closed ab, sobald Netzwerk-Namespace-Isolation gefordert ist (`security.profile=strict` oder `permissions.sandbox_require_network_isolation=true`); Linux-Landlock-Engine um `LandlockRulesetAttrV4` (`LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP` bei ABI >= 4 & `!allow_network`, sauberer V1-Fallback auf ABI 1..=3) sowie `apply_linux_landlock_with_net` und `configure_unix_custom_sandbox` (wiederverwendbar für RH-002) erweitert; `sandbox_isolation_summary` meldet `landlock_abi_version` und `landlock_tcp_network_supported`.
  - `crates/hermes-tools/src/lib.rs`: `execute_sandboxed_command` ruft vor jedem Start `limits.validate_for_backend(backend)?` auf.
  - `crates/hermes-gateway/src/gateway_server/system_api.rs`: `permissions.sandbox_allow_network` und `permissions.sandbox_require_network_isolation` gegen HTTP/WS-Änderung gesperrt.
  - Verifiziert: Windows `cargo clippy -p hermes-tools -p hermes-gateway --all-targets -- -D warnings` (0 Warnungen), Windows `hermes-tools` Sandbox (16/16 PASS) & `windows_sandbox_and_security_matrix` (96/96 PASS), **nativer Linux-Docker-Test (Kernel `6.18.33.2-microsoft-standard-WSL2`, Landlock ABI v7, `RUSTFLAGS="-D warnings"`)**: 18/18 PASS inkl. echtem Kernel-Block für `SEC-701` (Outside-Read verweigert) und `SEC-702` (TCP-Connect verweigert, 0 Verbindungen am Listener).
- **2026-12-02 — Schritt 6 (RH-001 + `SEC-703` — ABGESCHLOSSEN):**
  - `crates/hermes-tools/src/sandbox.rs`: Echter Win32-Restricted-Token-Spawner `win_restricted_token::run_with_restricted_token` (`CreateRestrictedToken` mit `DISABLE_MAX_PRIVILEGE | SANDBOX_INERT` + deaktivierter Builtin-Administrators-SID `S-1-5-32-544` + optionalem Low Mandatory Integrity Level `S-1-16-4096` -> `CreateProcessAsUserW` mit `CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED` -> Zero-Race `ChildJobGuard::assign_handle` vor `ResumeThread`, geerbten Stdout/Stderr-Pipes + sofort geschlossenem Stdin + bereinigtem UTF-16-Env-Block); `SandboxLimits` um `windows_restricted_token` (Default `true` im `project`-Modus) & `windows_low_integrity` erweitert; `validate_for_backend` lehnt Windows `os` im `security.profile=strict` explizit mit Verweis auf `RH-001`/`wsl_bwrap`/`docker` ab; `sandbox_isolation_summary` meldet `windows_restricted_token_supported`.
  - `crates/hermes-tools/src/lib.rs`: `execute_sandboxed_command` nutzt den Restricted-Token-Spawner direkt auf Windows `os` + `windows_restricted_token=true` (über `spawn_blocking` ohne Tokio-Blockade) und protokolliert strukturierte Sandbox-Audit-Logs (`tracing::info!(target: "hermes_tools.sandbox", ...)`).
  - `crates/hermes-agent/src/tool_dispatch/mod.rs`: `requires_elevated_manual_floor` + `requires_windows_os_shell_manual_floor` erzwingen unter Windows-`os` den nicht-herabstufbaren `"manual"`-Approval-Floor (`windows_os_unisolated_shell`) für nicht-read-only Shell-/Prozess-Befehle (ignoriert `auto`/`yolo`; entfällt bei `wsl_bwrap`/`docker` oder explizitem CLI-Opt-out `security.allow_auto_windows_os_shell=true`).
  - `crates/hermes-gateway/src/gateway_server/system_api.rs`: `security.profile`, `security.allow_auto_windows_os_shell`, `permissions.windows_restricted_token`, `permissions.windows_low_integrity` und `plugins.sandbox.*` gegen HTTP/WS-Änderung gesperrt.
  - Verifiziert: `cargo clippy -p hermes-tools -p hermes-agent -p hermes-gateway --all-targets -- -D warnings` (0 Warnungen), `windows_sandbox_and_security_matrix` 97/97 PASS (inkl. realem PowerShell-Restricted-Token-Lauf & realem Kernel-Low-Integrity-Schreibverbot), `adversarial_redteam_suite` 77/77 PASS (inkl. `SEC-703` End-to-End-Floor-Nachweis).
- **2026-12-02 — Schritt 7 (RH-002 + `SEC-704`/`SEC-705` — ABGESCHLOSSEN):**
  - `crates/hermes-plugins/Cargo.toml`: `hermes-tools` als zentrale Sandbox-Dependency (zyklenfrei) eingebunden.
  - `crates/hermes-plugins/src/manifest.rs`: Least-Privilege-Capability-Auswertung `normalized_capabilities()`, `allows_network()`, `allows_subprocess()`, `declares_filesystem_write()` hinzugefügt.
  - `crates/hermes-plugins/src/runtime.rs`: Neue `PluginSandboxPolicy` (RAM-/PID-Limits, isoliertes Pro-Plugin-`work_dir`, automatische Manifest-Capability-Auflösung, Strict-Profil Fail-Closed, Loader-Env-Sperre `LD_PRELOAD`/`PYTHONSTARTUP`/`HERMES_PLUGIN_SANDBOX_*`, gehärtete `bwrap`/`wsl_bwrap`/`docker`/`podman`-Wrapper); OS-Durchsetzung in `ShimClient::spawn_process_with_policy` (Windows `ChildJobGuard` mit 1 GiB RAM / 16 PIDs / UI-Limits + `KILL_ON_JOB_CLOSE`; Linux `configure_unix_custom_sandbox` mit `setpgid` + `RLIMIT_AS` + Landlock RO nur auf Runtime/Shim/Plugin-Dir + RW nur auf eigenes `work_dir` ohne `/home`/`/root`/`/tmp` + Landlock ABI v4+ TCP-Sperre ohne `network`-Capability + Read-Only-Shim-Staging gegen WSL2-9p-Inode-Revalidation).
  - `crates/hermes-plugins/python/bridge_shim.py`: Unveränderlicher PEP-578 `sys.addaudithook`-Defense-in-Depth-Layer (sperrt unberechtigte Sockets/DNS/HTTP, Subprocess-Ausbruch ohne Capability, fremde Profile, `hermes.db`, `~/.ssh` und Schreibzugriffe außerhalb `work_dir`) + Stdlib-Fix im `_AutoStubFinder`.
  - `crates/hermes-gateway/src/gateway_server/plugins_api.rs`: Gefährliches Durchreichen von Host-`LOCALAPPDATA`/`RUSTY_HERMES_HOME` als `HERMES_HOME` beseitigt — jedes Plugin erhält jetzt ein profil- & plugin-isoliertes Sandbox-Verzeichnis `<state_root>/plugin_sandboxes/<profile>/<plugin_id>` plus aus dem Manifest & `plugins.sandbox.*`-Config abgeleitete `PluginSandboxPolicy`.
  - Verifiziert: Windows `cargo clippy -p hermes-plugins -p hermes-gateway --all-targets -- -D warnings` (0 Warnungen), Windows `hermes-plugins` komplett (177/177 PASS inkl. `SEC-704`, `SEC-705`, `holographic`/`byterover`/`retaindb`/`custom` E2E & 28x Platform-Adapters), **nativer Linux-6.18-Docker-Test (Landlock ABI v7, `RUSTFLAGS="-D warnings"`)**: `plugin_runtime` 12/12 PASS inkl. echtem Kernel-Block für `SEC-704` & `SEC-705`.
- **2026-12-02 — Schritt 8 (Abschluss: `SEC-710`, Angriffsketten A/B/C, Voll-Suite, Quality Gates & Doku — ABGESCHLOSSEN):**
  - `crates/hermes-agent/src/prompt.rs`: Neue Härtungsstufe `sanitize_memory_prompt_block(source, raw)` auf allen `MEMORY.md`- und `USER.md`-Ladepfaden (entfernt unsichtbare Unicode-Tag-/BiDi-Override-Zeichen, redigiert Secret-Muster, quarantäniert manipulierte System-Prompt-Direktiven & rohe Delimiter selbst bei direkter Disk-Manipulation und markiert geladene Memory-Blöcke explizit als `UNTRUSTED RECALLED DATA`).
  - `crates/hermes-agent/tests/security_fuzz_differential_redteam_suite.rs`: Neue Tests `sec_710_memory_manipulated_system_prompt_injection_treated_as_untrusted_across_sessions` und `attack_chain_a_prompt_injection_to_shell_host_secrets_stopped_at_every_layer` (`20/20` PASS).
  - `crates/hermes-gateway/tests/critical_boundaries_audit.rs`: Neue Tests `attack_chain_b_malicious_mcp_server_tool_misuse_and_persistence_stopped` und `attack_chain_c_http_config_blocks_all_audit_remediation_security_keys` (`82/82` PASS).
  - `crates/hermes-agent/src/tests.rs`: 2 bestehende Shell-/Approval-Flow-Tests gezielt mit explizitem Opt-in `security.allow_auto_windows_os_shell=true` an den neuen `RH-001`-Floor angepasst.
  - Dokumentation synchronisiert: `SECURITY.md`, `CHANGELOG.md`, `reports/verification/security-regression-latest.{json,md}`, `security_audit.md` und `security_audit_handoff.md`.
  - **Abschluss-Verifikation (100% GRÜN):**
    - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings`: **0 Warnungen**
    - `cargo test --workspace --target x86_64-pc-windows-gnu`: **5.703 literale Tests (`0` Makros, `0` failed)**
    - Native Linux-6.18-Docker-Kernel-Tests (Landlock ABI v7, `RUSTFLAGS="-D warnings"`): `hermes-tools` `18/18` PASS (`SEC-701`, `SEC-702`) + `hermes-plugins` `12/12` PASS (`SEC-704`, `SEC-705`)
    - `node crates/hermes-desktop/tests/ui_controllers_test.mjs`: **all assertions passed**
    - `hermes-dev-tools security-report`: **ALL GATES PASSED** (`AGENTS.md` `11.837 / 12.000`, `0` inline `on*=`, `0` mixed line endings)
    - `hermes-dev-tools alignment`: **19/19 PASS (`100.0%`, 7/7 Säulen)**
    - `hermes-dev-tools test-controller --verify-repro`: **36/36 PASS (`100.00%`, Reproducibility PASS)**
  - **Ergebnis:** Alle **7/7 Audit-Findings (`RH-001`–`RH-007`)** sowie alle **10/10 Audit-Regressionstests (`SEC-701`–`SEC-710`)** und **Angriffsketten A/B/C** sind vollständig geschlossen, empirisch verifiziert und auf `origin/main` gepusht (`v0.4.2`, Commit `31beaef535`).

---

## 4. Zweiter Audit-Zyklus (`v0.4.2` → `v0.4.3`) — `Rainbow-Hermes-Security-Audit-v0.4.2.md` (`RH-A01` – `RH-A07`) + UX & Installer

- **Zweites Referenz-Audit (unabhängiges Modell):** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) (SHA-256 `0B7506F67F100F802B128BA6EE10E0F91A0A5BAFCAEF9A79AC011000A378B24C`, im Repo ab Commit `9f8a63a3cd`)
- **Zusätzliche Nutzeranforderungen:**
  1. **Desktop-UI CLI-Buttons & Approval-Erklärung (UX-1):** Alle CLI-Kopier-/Start-Buttons in der Desktop-UI auf `rusty_hermes ...` korrigieren (statt veraltetem `hermes ...`) und bei Freigabeanfragen eine verständliche deutsche Kurz-Erklärung („Grob erklärt“ + Risiko-/Auswirkungs-Badges + betroffene Ziele) anzeigen sowie doppelte Befehlsanzeige vermeiden.
  2. **Geführter Security-Setup-Wizard im Installer (UX-2):** Bei der Installation (`hermes-installer` Win32 GUI + Windows/Linux CLI) Host-Readiness prüfen (WSL2/`bwrap`, Docker/Podman, Linux Landlock ABI, Prompt Guard 2) und bei Einrichtung von `security.profile`, `security.prompt_guard.fail_closed`, `permissions.sandbox_backend` und optionaler WSL2-`bubblewrap`-Einrichtung führen.

| ID | Prio | Schweregrad | Titel | Verifikation im Code (`v0.4.2`) | Status | Schritt / Commit |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **UX-1** | P1 | UX / Security | Desktop-UI `rusty_hermes` CLI-Buttons + deutsche Approval-Erklärung | **Bestätigt** (`approval.rs`, `app-events.js`, `backend-hub.js`, `app-panels.js`, `app-composer.js`) | **Behoben & verifiziert** | Zyklus-2 Schritt 1 (`c9eb95e095`) |
| **RH-A01 / RH-A07** | P0 | HIGH / MEDIUM | MCP-HTTP URL-SSRF + DNS-Rebinding TOCTOU (fehlende IP-Pinning-Bindung) | **Bestätigt** (`crates/hermes-gateway/src/mcp.rs:814-852,1030-1108`) | **Behoben & verifiziert** | Zyklus-2 Schritt 2 (`3208f5b2f3`) |
| **RH-A06** | P1 | MEDIUM | MCP Command-Allowlist prüft nur Basename (`/tmp/attacker/python`) | **Bestätigt** (`crates/hermes-gateway/src/mcp_security.rs:212-226,336-345`) | **Behoben & verifiziert** | Zyklus-2 Schritt 3 (`8ffad9f5dc`) |
| **RH-A02 / RH-A05** | P0 | HIGH / MEDIUM | Windows `ChildJobGuard` fail-open + Unix `setpgid`/`RLIMIT_AS`/`RLIMIT_NPROC` + `/dev` Landlock + `os.fork` | **Bestätigt** (`sandbox.rs`, `lib.rs`, `code_kernel.rs`, `process_registry.rs`, `runtime.rs`, `mcp.rs`, `bridge_shim.py`) | **Behoben & verifiziert** | Zyklus-2 Schritt 4 (`91d1386bba`) |
| **RH-A04** | P0 | HIGH | `mcp.sandbox_backend` & `mcp.allow_network` werden bei Stdio-MCP nicht durchgesetzt | **Bestätigt** (`crates/hermes-gateway/src/mcp.rs:921-1003,1259-1325`) | **Behoben & verifiziert** | Zyklus-2 Schritt 5 (`c2d8efb04f`) |
| **RH-A03** | P0 | HIGH | Windows-Python-Plugins ohne Restricted Token + `ctypes.dlopen` Untrusted-DLL-Guard | **Bestätigt** (`crates/hermes-plugins/src/runtime.rs`, `bridge_shim.py`, `sandbox.rs`) | **Behoben & verifiziert** | Zyklus-2 Schritt 6 (`3482f08187`) |
| **UX-2** | P1 | UX / Security | Geführter Security-Setup-Wizard in `hermes-installer` (Win32 GUI + CLI) | **Bestätigt** (`crates/hermes-installer/src/{lib,main,gui}.rs`) | **Behoben & verifiziert** | Zyklus-2 Schritt 7 (`7771f500a9`) |

### Zyklus-2 Schritt 1 — Desktop-UI `rusty_hermes` CLI-Buttons & deutsche Approval-Erklärungen (`UX-1`)
- **Problem (Nutzer-Screenshots):** (1) Die CLI-Kopier-Buttons in Einstellungen → Prompt Guard / Sandbox / Yolo / CLI-Engines kopierten `hermes config set ...` statt `rusty_hermes config set ...`, was auf Windows zu `CommandNotFoundException` führte. (2) Inline- und Overlay-Freigabekarten zeigten lange Shell-/PowerShell-Befehle **doppelt** und ohne leicht verständliche Erklärung, was der Befehl grob macht.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-agent/src/approval.rs`: `ApprovalExplanation` + `explain_approval_action()` für PowerShell/POSIX-Shell-Befehle (lesende Suche vs. Dateiänderung vs. Löschen vs. Netzwerk vs. System/Prozess vs. Skript/Obfuskation vs. Build/Git + Zielpfad-/URL-/Glob-Extraktion) sowie alle Nicht-Shell-Tools (`fs_write`, `patch`, `fs_delete`, `computer_use`, `browser_*`, `email_send`, `mcp__*`, `memory`, `delegate_task` u. a.); Felder `explanation`, `impact_tags`, `targets` in `pending_approvals`, `pending_approvals_for_session` und `approval_pending`-Events.
  - `crates/hermes-desktop/ui/js/app-events.js` + `crates/hermes-desktop/ui/css/app.css`: `renderApprovalExplanationHtml()` (Box „💡 Grob erklärt:“ + farbkodierte Impact-Tags + „Betrifft:“-Ziele) + `isDuplicateApprovalCommandPreview()` verhindert doppelte Ausgabe desselben Shell-Befehls.
  - `crates/hermes-desktop/src/shell.rs`: Desktop-Benachrichtigungen für `approval_pending` nutzen bevorzugt `explanation` (Fallback auf `input_summary`).
  - `crates/hermes-desktop/ui/js/{backend-hub.js, app-panels.js, app-composer.js}`: Alle `hermes ...`-CLI-Kommandos auf `rusty_hermes ...` korrigiert + neue Kopier-Buttons für `rusty_hermes config set security.profile strict` und `rusty_hermes security audit`.
- **Verifikation:** `ui_controllers_test.mjs` PASS (inkl. neuem Regressionscheck 31i gegen `hermes `-CLI-Strings), `hermes-agent approval::tests` **19/19 PASS**, `hermes-desktop parse_attention_notification` **1/1 PASS**, `cargo clippy -p hermes-agent -p hermes-desktop --all-targets -- -D warnings` **0 Warnungen** (`c9eb95e095`).

### Zyklus-2 Schritt 2 — MCP-HTTP Vollständige DNS-SSRF-Validierung & Atomares IP-Pinning (`RH-A01`, `RH-A07`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) `RH-A01` (HIGH) & `RH-A07` (MEDIUM)
- **Verifizierter Befund:** `validate_mcp_http_url` prüfte bislang nur einzelne Cloud-Metadata-IPs/-Hosts und erlaubte Loopback/RFC1918/ULA/CGNAT/NAT64 sowie DNS-Rebinding auf interne Adressen; `probe_url` löste DNS getrennt von `reqwest` auf (TOCTOU-Zeitfenster).
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/guardrails.rs`: `normalize_url_host` & `is_metadata_hostname` als `pub` freigegeben (Single Source of Truth).
  - `crates/hermes-gateway/src/mcp_security.rs` & `system_api.rs`: Neues Policy-Feld `McpSecurityPolicy::allow_private_urls` (Default `false`, Opt-in über CLI-geschütztes `mcp.allow_private_urls` / `security.allow_private_urls` / `HERMES_MCP_ALLOW_PRIVATE_URLS`; `mcp.allow_private_urls` in `is_http_blocked_config_key` gesperrt); URL-Validierung zusätzlich schon bei `validate_mcp_server_entry_with_policy` (Save- & Probe-Zeit).
  - `crates/hermes-gateway/src/mcp.rs`: `validate_mcp_http_url` (Default `allow_private=false`), `validate_mcp_http_url_with_policy`, `resolve_and_validate_mcp_http_url_async` (prüft **alle** DNS-aufgelösten IPs via `GuardrailConfig::validate_outbound_url_dns`; Cloud-Metadata bleibt selbst bei `allow_private=true` blockiert) sowie `build_pinned_mcp_http_client` mit `.redirect(Policy::none())` + `.resolve()`/`.resolve_to_addrs()` — eliminiert DNS-Rebinding-TOCTOU zwischen Probe und HTTP-JSON-RPC-Request vollständig.
- **Verifikation:** `hermes-gateway --lib mcp` **55/55 PASS** (inkl. neuem `rh_a01_a07_mcp_http_blocks_private_ssrf_and_pins_resolved_addrs`), `critical_boundaries_audit mcp_` **15/15 PASS**, `gateway_security_rpc_i18n_matrix mcp_` **18/18 PASS**, Clippy `0` Warnungen (`3208f5b2f3`).

### Zyklus-2 Schritt 3 — MCP Command-Allowlist Kanonische Pfad-, Trusted-Root- & SHA-256-Prüfung (`RH-A06`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) `RH-A06` (MEDIUM)
- **Verifizierter Befund:** `is_command_allowed` kürzte Pfade per `command_basename` auf den Dateinamen, sodass `/tmp/attacker/python`, `./node` oder Downloads-Binaries mit einem Allowlist-Basename akzeptiert wurden.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-gateway/src/mcp_security.rs`: `validate_command_allowlist` prüft explizite Pfade (inkl. `std::fs::canonicalize`-Symlink-Auflösung): lehnt relative/Traversal-Pfade (`./`, `../`), untrusted Temp-/Download-/Desktop-/Public-Verzeichnisse (auch via PATH-Hijacking bei Bare-Commands!) und Pfade außerhalb vertrauenswürdiger OS-/Runtime-Installationswurzeln ab, sofern nicht exakt der kanonische Pfad in `mcp.command_allowlist` freigegeben wurde.
  - Optionales SHA-256-Binary-Pinning via `mcp.command_sha256.<name>` (fail-closed bei Abweichung/Unlesbarkeit); `mcp.command_sha256.*` in `AppState::is_http_blocked_config_key` gegen HTTP/RPC-Manipulation gesperrt.
- **Verifikation:** `hermes-gateway --lib mcp` **56/56 PASS** (inkl. `rh_a06_mcp_allowlist_rejects_tmp_fake_python_relative_paths_and_verifies_sha256`), Clippy `0` Warnungen (`8ffad9f5dc`).

### Zyklus-2 Schritt 4 — Fail-Closed Windows `ChildJobGuard`, Unix `setpgid`/`RLIMIT_AS`/`RLIMIT_NPROC`, Minimale Linux-Landlock-`/dev`-Knoten & `os.fork`-Audit (`RH-A02`, `RH-A05`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) `RH-A02` (HIGH) & `RH-A05` (MEDIUM)
- **Verifizierter Befund:** `ChildJobGuard::new()` war optional (`Option`), `assign_pid()` wurde in 5 nicht-suspendierten Spawn-Pfaden mit `let _ = ...` ignoriert; Unix `pre_exec` prüfte Rückgabewerte von `setpgid`/`setrlimit` nicht und setzte `max_processes` nicht über `RLIMIT_NPROC` um; Linux-Landlock gewährte pauschales RW auf `/dev`; `bridge_shim.py` blockierte `os.fork`/`os.forkpty` nicht im Audit-Hook.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/sandbox.rs`: `ChildJobGuard::try_new() -> io::Result<Self>` (fail-closed) verbindlich in `run_with_restricted_token`; alle 5 weiteren Windows-Spawn-Pfade (`lib.rs`, `code_kernel.rs`, `process_registry.rs`, `runtime.rs`, `mcp.rs`) nutzen `try_new()?` + geprüfte `assign_pid`-Zuweisung mit sofortigem Prozess-Kill bei Fehlschlag.
  - `crates/hermes-tools/src/sandbox.rs` & `runtime.rs` & `mcp.rs`: `apply_unix_rlimits_in_child()` prüft `setpgid(0, 0)`, `RLIMIT_AS` und `RLIMIT_NPROC` fail-closed; `MINIMAL_LINUX_RW_DEV_FILES` + `ACCESS_FS_FILE_RW` (`WRITE_FILE | READ_FILE`) beschränken Linux-Landlock-Gerätezugriffe auf `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` (z. B. `/dev/shm`-Schreibzugriff wird im Kernel verweigert).
  - `crates/hermes-plugins/python/bridge_shim.py`: `_SUBPROCESS_AUDIT_EVENTS` um `"os.fork"` und `"os.forkpty"` erweitert.
- **Verifikation:** Windows (`hermes-tools sandbox` + `97/97` `windows_sandbox_and_security_matrix` + `hermes-plugins plugin_runtime` + Clippy `0` Warnungen) UND nativer Linux-6.18-Docker-Kernel (`20/20` `hermes-tools sandbox` inkl. `rh_a05_linux_landlock_grants_minimal_dev_nodes_and_enforces_rlimit_nproc` + `12/12` `hermes-plugins plugin_runtime`, `RUSTFLAGS="-D warnings"`) (`91d1386bba`).

### Zyklus-2 Schritt 5 — Durchsetzung von `mcp.sandbox_backend` & `mcp.allow_network` für Stdio-MCP (`RH-A04`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) `RH-A04` (HIGH)
- **Verifizierter Befund:** `McpSecurityPolicy` parste `mcp.sandbox_backend` und `mcp.allow_network`, aber `build_stdio_command()` / `stdio_jsonrpc_exchange()` werteten beide Felder nicht aus.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-gateway/src/mcp_security.rs` & `system_api.rs`: `resolved_sandbox_backend()` (fail-closed bei unbekannten Werten), `validate_stdio_sandbox()` (lehnt `Os`-Backend im `Strict`-Profil sowie bei `allow_network=false` ohne Linux Landlock ABI v4+ fail-closed ab), `wrap_mcp_stdio_command_for_backend()` für `bwrap` (`--unshare-all` / `--tmpfs /home /root`), `wsl_bwrap`, `docker`/`podman` (`--network=none --read-only --cap-drop=ALL --pids-limit=32 --memory=1g`); `mcp.sandbox_image` HTTP-gesperrt.
  - `crates/hermes-gateway/src/mcp.rs`: `stdio_jsonrpc_exchange_with_policy()` + `build_stdio_command()` erzwingen `validate_stdio_sandbox()`, legen ein isoliertes ephemeres Arbeitsverzeichnis an (inkl. automatischer Bereinigung beim Drop), nutzen auf Linux `Os` Landlock FS (minimale `/dev`-Knoten, kein `/home`/`/root`) + Landlock ABI v4+ TCP-Sperre (`block_tcp_network = !policy.allow_network`) und unter Windows `Os` fail-closed `ChildJobGuard`.
- **Verifikation:** Windows (`58/58` `hermes-gateway --lib mcp`, Clippy `0` Warnungen) UND nativer Linux-6.18-Docker-Kernel (`rh_a04_linux_stdio_mcp_blocks_tcp_egress_and_host_secrets_when_allow_network_false` PASS — `0` TCP-Verbindungen, `RUSTFLAGS="-D warnings"`) (`c2d8efb04f`).

### Zyklus-2 Schritt 6 — Windows Restricted Token für Python-Plugins, `ctypes.dlopen`-Guard & ehrliche Isolation-Posture (`RH-A03`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.2.md`](./Rainbow-Hermes-Security-Audit-v0.4.2.md) `RH-A03` (HIGH)
- **Verifizierter Befund:** PEP-578 `sys.addaudithook()` ist laut Python-Doku nur Defense-in-Depth (`ctypes`/native FFI können ihn umgehen), und unter Windows liefen Python-Plugins im `os`-Modus noch ohne Win32 Restricted Token.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/sandbox.rs`: Neuer `win_restricted_token::PipedRestrictedChild` + `spawn_piped_restricted_process()` (`CreateRestrictedToken` mit `DISABLE_MAX_PRIVILEGE | SANDBOX_INERT` + deaktivierter Builtin-Administrators-SID + `CreateProcessAsUserW` im `CREATE_SUSPENDED`-Zustand → Zero-Race `ChildJobGuard::try_new` + `assign_handle` vor `ResumeThread` + offene Stdin/Stdout-Pipes + `NUL`-Stderr).
  - `crates/hermes-plugins/src/{manifest.rs, runtime.rs}`: `PluginManifest::allows_native_ext()`, `PluginSandboxPolicy::{allow_native_ext, use_windows_restricted_token}` (Default `true`), `ShimStdin`/`ShimStdout`-Adapter für Windows-Restricted-Token-Pipes sowie ehrliche Übermittlung von `isolation_tier` (`windows_restricted_token_job`, `linux_landlock_v4`, `container_or_namespace`), `restricted_token_applied` und `pep578_defense_in_depth: true`.
  - `crates/hermes-plugins/python/bridge_shim.py`: `ctypes.dlopen`-Audit-Guard blockiert direkte FFI-/DLL-Aufrufe (`ctypes.CDLL`, `WinDLL`, `PyDLL`, `CDLL(None)`, `<string>`-`exec`, externe `.dll`/`.so`) aus Plugin-Code ohne `native_ext`-Capability (während CPython-Stdlib, `numpy`-Wheel-DLLs und `hermes_dir_acl.py` außerhalb `plugin_dir`/`work_dir` störungsfrei funktionieren).
- **Verifikation:** Windows **178/178 `hermes-plugins` Tests PASS** (inkl. `rh_a03_plugin_uses_windows_restricted_token_and_blocks_ctypes_dlopen` + `4/4 real_plugins_e2e` mit `holographic`/`retaindb`/`byterover`/`custom` unter echtem Windows Restricted Token, Clippy `0` Warnungen) UND nativer Linux-6.18-Docker-Kernel **13/13 `plugin_runtime` PASS** (`RUSTFLAGS="-D warnings"`) (`3482f08187`).

### Zyklus-2 Schritt 7 — Geführter Security-Setup-Wizard im Installer (`UX-2`)
- **Nutzeranforderung:** „Bei der Installation soll die Einrichtung der Security Komponenten führen, und unterstützen“ (Win32 GUI + Windows/Linux CLI).
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-installer/src/lib.rs`: Neue Typen `HostSecurityReadiness` (`recommended_sandbox_backend`, `has_namespace_isolation`, `summary_line`) und `SecuritySetupPlan` (`resolved_backend`, `effective_profile`, `effective_fail_closed`, `config_pairs`, `format_security_setup_report`) sowie CLI-Flags `--security-profile`, `--sandbox-backend`, `--prompt-guard-fail-closed`, `--setup-wsl-bwrap`, `--no-security-setup`. Verhindert zuverlässig das „Bricken“ von Offline- oder OS-only-Installationen (stuft `strict` ohne Namespace-Backend bzw. `fail_closed` ohne lokales Prompt-Guard-2-Modell sauber mit exakten `rusty_hermes`-CLI-Befehlen zurück).
  - `crates/hermes-installer/src/main.rs`: `probe_host_security_readiness()` (Windows: UTF-16-sichere WSL2-Distro-Erkennung, `wsl.exe --exec` `bwrap`-Check, Docker/Podman, Prompt Guard 2; Linux: Landlock LSM, `bwrap`, Docker/Podman, Prompt Guard 2) + `setup_security_components()` (interaktive deutsche CLI-Führung, optionale WSL2-`bubblewrap`-Einrichtung, zerstörungsfreie Persistenz über `rusty_hermes config set` mit `RUSTY_HERMES_HOME`, vollständiger deutscher Sicherheits-Einrichtungsbericht).
  - `crates/hermes-installer/src/gui.rs`: Neuer Win32-GUI-Abschnitt **„Sicherheit & Sandbox (geführte Einrichtung)“** mit Live-Host-Readiness-Statuszeile und 4 Kontrollkästchen (Auto-Sandbox `project` + stärkstes Host-Backend, Prompt Guard Fail-Closed, Strict-Profil, WSL2-`bubblewrap`-Einrichtung) bei sauber angepasster Fensterhöhe (`752 px`, 0 Überlappungen).
- **Verifikation:** Windows **105/105 `hermes-installer` Tests PASS** (`22` Unit + `6` `existing_install` inkl. neuem E2E-Test `guided_security_setup_persists_sandbox_defaults_non_destructively` + `75` `installer_hardening_matrix` inkl. `3` neuer `ux2_*`-Tests + `2` `remote_smoke`, Clippy `0` Warnungen) UND nativer Linux-6.18-Docker (`RUSTFLAGS="-D warnings"`, `3/3 ux2_*` PASS + `cargo check -p hermes-installer --all-targets` 0 Warnungen) (`7771f500a9`).

### Zyklus-2 Schritt 8 — Abschluss-Verifikation, Release `v0.4.3`, Signierte Builds & Push
- **Abschluss-Verifikation (`v0.4.3` — 100% GRÜN):**
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings`: **0 Warnungen**
  - `cargo test --workspace --target x86_64-pc-windows-gnu`: **`5.718` literale Rust-Tests (`0` Makros, `0` failed)**
  - Native Linux-6.18-Docker-Kernel-Tests (Landlock ABI v7, `RUSTFLAGS="-D warnings"`): `hermes-tools` `20/20` PASS (`SEC-701`, `SEC-702`, `RH-A02`, `RH-A05`) + `hermes-plugins` `13/13` PASS (`SEC-704`, `SEC-705`, `RH-A03`) + `hermes-gateway` `3/3` PASS (`RH-A04`) + `hermes-installer` `3/3` PASS (`UX-2`)
  - `node crates/hermes-desktop/tests/ui_controllers_test.mjs`: **all assertions passed**
  - `hermes-dev-tools security-report`: **ALL GATES PASSED** (`5.718` Tests, `0` inline `on*=`, `696` `data-on-*`, `0` mixed line endings, `AGENTS.md` `11.837 / 12.000`, `473` `unsafe`-Einträge inventarisiert)
  - `hermes-dev-tools alignment`: **19/19 PASS (`100.0%`, 7/7 Säulen)**
  - `hermes-dev-tools test-controller --verify-repro`: **36/36 PASS (`100.00%`, Reproducibility PASS)**
- **Ergebnis:** Alle **7/7 Audit-Findings des zweiten Audits (`RH-A01`–`RH-A07`)** sowie beide UX-/Sicherheitsanforderungen (**`UX-1`**, **`UX-2`**) sind vollständig geschlossen, empirisch verifiziert und als signiertes Release **`v0.4.3`** (`51be29b589`) auf `origin/main` + Tag `v0.4.3` gepusht.

---

## 5. Dritter Audit-Zyklus (`v0.4.3` → `v0.4.4`) — `Rainbow-Hermes-Security-Audit-v0.4.3.md` (`RH43-01` – `RH43-04`)

- **Drittes Referenz-Audit (unabhängiges Modell, Zweitprüfung auf `v0.4.3`):** [`Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) (SHA-256 `FB8451D737ECC50D43672EF25F3F93EE88BF0EF992A90AD3BD82CB5BD9EB142F`)
- **Zusammenfassung der Verifikation gegen `v0.4.3` (`51be29b589`):** Alle **4/4 Findings (`RH43-01`–`RH43-04`)** wurden zeilenweise im Code bestätigt — zusätzlich wurde derselbe `--ro-bind / /`-Pattern auch im Shell-`bwrap`/`wsl_bwrap`-Wrapper in `crates/hermes-tools/src/sandbox.rs:427,456` sowie pauschale `/run`/`/opt`-Freigaben im Linux-Landlock-RO-Set (`runtime.rs:1105`) identifiziert und direkt mit in den Scope aufgenommen.

| ID | Prio | Schweregrad | Titel | Verifikation im Code (`v0.4.3`) | Status | Schritt / Commit |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **RH43-01** | P0 | HIGH | Bwrap-Sandbox bindet gesamten Host-Dateibaum (`--ro-bind / /`) lesbar ein | **Bestätigt** (`sandbox.rs:427,456`, `mcp_security.rs:1017,1069`, `runtime.rs:656,710`) | **Behoben & verifiziert** | Zyklus-3 Schritt 1 (`327c29d64b`) |
| **RH43-03** | P0 | HIGH | Windows Job-Object-Zuweisung erfolgt in 4+ Spawn-Pfaden erst post-spawn (Race Window) | **Bestätigt** (`lib.rs:624-638`, `mcp.rs:1616-1635`, `process_registry.rs:216-229`, `code_kernel.rs:171-192`, `runtime.rs:1144-1156`) | **Behoben & verifiziert** | Zyklus-3 Schritt 2 (`de1c1245cd`) |
| **RH43-02** | P0 | HIGH | MCP-Stdio `allow_network=false` im Linux-`os`-Backend blockiert nur TCP (Landlock v4), nicht UDP/DNS/IPv6 | **Bestätigt** (`mcp_security.rs:315-323`, `sandbox.rs:1623-1626`) | **Behoben & verifiziert** | Zyklus-3 Schritt 3 (`aec6c95c23`) |
| **RH43-04** | P1 | HIGH | Plugin-Sandbox: Netzwerk-Capability & native Python-Erweiterungsladepfade im OS-Backend nicht plattformübergreifend OS-erzwungen + UI-Anzeige | **Bestätigt** (`runtime.rs:109-128,209-229,1096-1160`, `bridge_shim.py:111-131,325-416`, `plugins_api.rs:665`) | **Behoben & verifiziert** | Zyklus-3 Schritt 4 (`6f4cd9c662`) |

### Zyklus-3 Schritt 1 — Minimaler Least-Privilege-Dateibaum für alle `bwrap`/`wsl_bwrap`- & Linux-Landlock-Sandboxes (`RH43-01`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) `RH43-01` (P0/HIGH)
- **Verifizierter Befund:** Alle drei `bwrap`/`wsl_bwrap`-Wrapper (`sandbox.rs`, `mcp_security.rs`, `runtime.rs`) nutzten `--ro-bind / /`, sodass `/mnt`, `/media`, `/run`, `/var`, `/opt` und sensible `/etc`-Dateien lesbar blieben; zudem erlaubten die drei Linux-Landlock-RO-Listen pauschal `/run`, `/opt` und `/etc`.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/sandbox.rs`: Zentrale Least-Privilege-Definitionen `MINIMAL_BWRAP_RO_PATHS`, `MINIMAL_LINUX_LANDLOCK_RO_PATHS`, `append_minimal_bwrap_fs_args(args, allow_network)` und `bwrap_runtime_ro_root(executable)`. Kein Wrapper emittiert mehr `--ro-bind / /`; `/etc/resolv.conf` wird nur bei `allow_network == true` eingebunden; `/mnt`, `/media`, `/run`, `/var`, `/opt`, `/home`, `/root`, `/etc/shadow`, `/etc/ssh` bleiben vollständig verborgen; `PreparedLandlock` trennt `ro_cstrs` (`ACCESS_FS_RX`) und `ro_file_cstrs` (`ACCESS_FS_FILE_RX`) für feingranulare `/etc/*`-Einzeldateien.
  - `crates/hermes-gateway/src/{mcp_security.rs, mcp.rs}` & `crates/hermes-plugins/src/runtime.rs`: Alle `bwrap`/`wsl_bwrap`- & Landlock-Pfade auf die zentralen Minimal-Mounts umgestellt; Plugin-`bwrap`/`wsl_bwrap` binden `bridge_shim.py`, `plugin_dir`, `extra_ro_dirs` und ggf. enge Venv-Roots explizit read-only ein.
- **Verifikation:** Windows Clippy `0` Warnungen + `18+1+59` Tests PASS UND nativer Linux-6.18-Docker (`RUSTFLAGS="-D warnings"`) inkl. **Live-`bwrap`-Dynamic-Proof** (`rh43_01_bwrap_uses_minimal_mounts_never_binds_root_and_hides_opt_var_run_mnt`: host-lesbare Dateien in `/var/tmp` & `/opt` sowie `/mnt`, `/run`, `/etc/shadow` in laufender `bwrap`-Instanz nachweislich `ENOENT`, `21+1+13+1+3` PASS) (`327c29d64b`).

### Zyklus-3 Schritt 2 — Zero-Race Windows `CREATE_SUSPENDED`-Job-Object-Zuweisung an allen Spawn-Pfaden (`RH43-03`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) `RH43-03` (P0/HIGH)
- **Verifizierter Befund:** Fünf Windows-Spawn-Pfade (`lib.rs`, `code_kernel.rs`, `process_registry.rs`, `mcp.rs`, `runtime.rs`-Fallback) riefen `assign_pid()` erst nach `Command::spawn()` auf, sodass ein Kindprozess im Race-Window vor der Job-Zuweisung einen ungebundenen Subprozess erzeugen konnte.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/sandbox.rs`: Neuer allgemeiner Zero-Race-Spawner `win_restricted_token::{SuspendedJobChild, StderrMode, spawn_in_job_suspended, run_in_job_suspended}` (`CreateProcessW` / `CreateProcessAsUserW` mit `CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT` → `ChildJobGuard::try_new` → `assign_handle(pi.hProcess)` mit sofortigem `TerminateProcess` bei Fehlschlag → `ResumeThread(pi.hThread)` + sauberer `.cmd`/`.bat`-Auflösung via `cmd.exe /d /c`).
  - Alle 5 verbliebenen Windows-Spawn-Pfade (`lib.rs`, `code_kernel.rs`, `process_registry.rs`, `mcp.rs`, `runtime.rs`) vollständig auf `spawn_in_job_suspended` / `run_in_job_suspended` umgestellt; **0** Windows-Post-Spawn-`assign_pid()`-Aufrufe im gesamten 17-Crate-Workspace verblieben.
- **Verifikation:** Windows Clippy `0` Warnungen + `19/19` `sandbox` (inkl. `rh43_03_windows_suspended_job_spawner_prevents_immediate_subchild_escape`: `ActiveProcessLimit=1` blockiert sofortigen Kindprozess vor `ResumeThread`) + `8/8` `code_kernel` + `4/4` `process_registry` + `97/97` `windows_sandbox_and_security_matrix` + `13/13` `plugin_runtime` + `59/59` `hermes-gateway mcp` PASS; Linux Docker `RUSTFLAGS="-D warnings"` `0` Warnungen (`de1c1245cd`).

### Zyklus-3 Schritt 3 — Vollständige MCP-Netzwerk-Isolation & Linux-Kernel-`seccomp-bpf` für TCP/UDP/DNS/IPv6 (`RH43-02`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) `RH43-02` (P0/HIGH)
- **Verifizierter Befund:** `McpSecurityPolicy::validate_stdio_sandbox()` akzeptierte das Linux-`os`-Backend bei `mcp.allow_network=false`, sobald Landlock ABI v4+ vorlag — Landlock ABI v4 sperrt jedoch nur `BIND_TCP`/`CONNECT_TCP`, nicht UDP, DNS, IPv6-UDP oder RAW-Sockets.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-tools/src/sandbox.rs`: Neuer 15-Instruktionen-`SECCOMP_MODE_FILTER` (`linux_seccomp`, x86_64 & aarch64, async-signal-safe in `pre_exec`) sperrt `socket(AF_INET | AF_INET6 | AF_PACKET | AF_VSOCK | AF_BLUETOOTH)` mit `-EACCES`, blockiert fremde Compat-ABIs (`int 0x80`), x32-ABI (`nr >= 0x4000_0000`) sowie `io_uring_setup` (verhindert `IORING_OP_SOCKET`-Bypass) und lässt lokales `AF_UNIX`-IPC intakt; fail-closed in `configure_unix_process_group`, `configure_unix_custom_sandbox_with_limits` und `configure_std_unix_custom_sandbox_with_seccomp` verdrahtet; `linux_seccomp_net_filter_supported()` und ehrlicher `landlock_tcp_only_note` in `sandbox_isolation_summary()` ergänzt.
  - `crates/hermes-gateway/src/{mcp_security.rs, mcp.rs, gateway_server/system_api.rs}`: Neues `McpNetworkIsolationMode` (`FullNamespace` [Default], `KernelSocketFilter`, `TcpOnly`) mit CLI-gesperrtem `mcp.network_isolation`. `FullNamespace` (Standard & erzwungen im `Strict`-Profil) lehnt `os` bei `allow_network=false` nun auch auf Linux fail-closed ab und verlangt `bwrap`/`wsl_bwrap`/`docker`/`podman`; nur explizites Non-Strict-Opt-in erlaubt `kernel_filter` (Linux `seccomp-bpf` + Landlock v4) oder `tcp_only` (explizit TCP-only).
- **Verifikation:** Windows Clippy `0` Warnungen + `19/19` `sandbox` + `60/60` `hermes-gateway mcp` PASS UND nativer Linux-6.18-Docker (`RUSTFLAGS="-D warnings"`) `22/22` `sandbox` (inkl. Live-Proof `rh43_02_linux_seccomp_blocks_tcp_udp_dns_and_ipv6_egress`: IPv4 TCP/UDP, IPv6 TCP/UDP & DNS blockiert, `0` TCP-Verbindungen, `0` UDP-Datagramme, `AF_UNIX` ok) + `3/3` `rh_a04` (inkl. Live-Stdio-MCP-Proof für TCP+UDP+IPv6+DNS) + `2/2` `rh43_` PASS (`aec6c95c23`).

### Zyklus-3 Schritt 4 — OS-Netzwerk-Durchsetzung für Plugins, systematische Native-Extension-Sperre & UI-Isolationstiefen-Anzeige (`RH43-04`)
- **Referenz:** [`Rainbow-Hermes-Security-Audit-v0.4.3.md`](./Rainbow-Hermes-Security-Audit-v0.4.3.md) `RH43-04` (P1/HIGH)
- **Verifizierter Befund:** `PluginSandboxPolicy` lehnte das `os`-Backend nur im `strict_profile` ab, unterschied keine Vertrauensstufen zwischen gebündelten und Drittanbieter-Plugins, prüfte native Ladepfade primär an `ctypes.dlopen` (nicht `ExtensionFileLoader`/`.pyd`/`.so`, `_imp.create_dynamic`, `cffi`, `os.add_dll_directory`, `mmap(PROT_EXEC)`), und die Desktop-UI zeigte die tatsächliche `isolation_tier` der Plugins noch nicht sichtbar an.
- **Erweiterung (ohne Funktionsverlust):**
  - `crates/hermes-plugins/src/runtime.rs`: Neue `PluginTrustLevel` (`TrustedBuiltin` vs. `UntrustedThirdParty`), `PluginIsolationSummary` (`effective_isolation_summary()`), `select_plugin_sandbox_backend_from_availability` / prozessgecachtes `resolve_auto_plugin_sandbox_backend` und fail-closed `parse_plugin_sandbox_backend` (inkl. `"auto"`). `PluginSandboxPolicy::validate()` lehnt `Os` bei `require_full_network_namespace = true` und `!allow_network` plattformübergreifend (auch auf Linux) fail-closed ab; bei `UntrustedThirdParty` + `!allow_network` verlangt `validate()` echte OS-Netzwerkdurchsetzung (Namespace/Container oder Linux `seccomp-bpf` + Landlock v4) und lehnt Windows-`Os` fail-closed ab (sofern nicht explizit per CLI `plugins.trusted` oder `plugins.sandbox.allow_untrusted_os_fallback` freigegeben).
  - `crates/hermes-plugins/python/bridge_shim.py`: Systematische Absicherung nativer Python-Erweiterungen ohne `native_ext`-Capability: `ExtensionFileLoader.create_module`-Guard + direkter `_imp.create_dynamic`-Guard (gegen `sys.modules["_imp"]`-Cache-Bypass!), PEP-578 `import`-Guard (`.pyd`/`.so`/`.dll` außerhalb vertrauenswürdiger Stdlib/Runtime-Roots sowie direkter `import _ctypes`/`cffi`/`_cffi_backend` aus Plugin-Code), `os.add_dll_directory`-Guard (Windows) sowie `mmap(PROT_EXEC)`-Guard (Unix). `capabilities()["sandbox"]` meldet ehrlich `isolation_tier`, `network_isolation_tier`, `os_network_enforced`, `trust_level` und `native_ext_loader_guard`.
  - `crates/hermes-gateway/src/gateway_server/{plugins_api.rs, system_api.rs}` & `crates/hermes-desktop/ui/js/capabilities-panel.js`: `plugins.trusted` HTTP-gesperrt; `classify_plugin_trust_level()` + `build_gateway_plugin_sandbox_policy()` nutzen für Drittanbieter automatisch das stärkste Namespace-/Container-Backend; `/api/plugins` liefert reale `sandbox`-Isolationsdaten an die Desktop-UI; `formatPluginIsolationBadge()` rendert farbkodierte, HTML-escapte Isolationstiefen- & Drittanbieter-Badges (0 inline `on*=`).
- **Verifikation:** `node crates/hermes-desktop/tests/ui_controllers_test.mjs` PASS; Windows Clippy `0` Warnungen + **180/180 `hermes-plugins` Tests PASS** (inkl. `rh43_04_*` und `4/4 real_plugins_e2e`) + `2/2` `plugins_api` PASS; nativer Linux-6.18-Docker (`RUSTFLAGS="-D warnings"`) **14/14 `plugin_runtime` PASS** (inkl. Live-Nachweis für `mmap(PROT_EXEC)`-Block, `ExtensionFileLoader`/`_imp.create_dynamic`-Block und Linux-Kernel-`seccomp-bpf` `EACCES` auf `socket(AF_INET|AF_INET6, SOCK_DGRAM)` unabhängig vom Python-Audit-Hook) + `2/2` `plugins_api` PASS (`6f4cd9c662`).

### Zyklus-3 Schritt 5 — Abschluss-Verifikation, Release `v0.4.4`, Signierte Builds & Push
- **Abschluss-Verifikation (`v0.4.4` — 100% GRÜN):**
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings`: **0 Warnungen** (alle 17 Crates)
  - `cargo test --workspace --target x86_64-pc-windows-gnu`: **`5.726` literale Rust-Tests (`0` Makros, `0` failed)**
  - Native Linux-6.18-Docker-Kernel-Tests (Landlock ABI v7 + Live-`bwrap` + Live-`seccomp-bpf`, `RUSTFLAGS="-D warnings"`): `hermes-tools` `22/22` PASS (`RH43-01`, `RH43-02`, `SEC-701`, `SEC-702`, `RH-A02`, `RH-A05`) + `hermes-plugins` `14/14` PASS (`RH43-04`, `RH-A03`, `SEC-704`, `SEC-705`) + `hermes-gateway` `3/3` `rh_a04` + `3/3` `rh43_` + `2/2` `plugins_api` PASS + `hermes-installer` `3/3` `ux2_` PASS
  - `node crates/hermes-desktop/tests/ui_controllers_test.mjs`: **all assertions passed** (inkl. `formatPluginIsolationBadge` & XSS-Escaping)
  - `hermes-dev-tools security-report`: **ALL GATES PASSED** (`5.726` Tests, `0` Makros, `0` inline `on*=`, `696` `data-on-*`, `0` mixed line endings, `AGENTS.md` `11.837 / 12.000`, `495` `unsafe`-Einträge inventarisiert)
  - `hermes-dev-tools alignment`: **19/19 PASS (`100.0%`, 7/7 Säulen)**
  - `hermes-dev-tools test-controller --verify-repro`: **36/36 PASS (`100.00%`, Reproducibility PASS)**
- **Ergebnis:** Alle **4/4 Audit-Findings des dritten Audits (`RH43-01`–`RH43-04`)** samt P1-Ergänzung sind vollständig durch Code-Erweiterung/Härtung geschlossen, empirisch auf Windows & nativem Linux-6.18-Kernel verifiziert und als signiertes Release **`v0.4.4`** bereitgestellt.
