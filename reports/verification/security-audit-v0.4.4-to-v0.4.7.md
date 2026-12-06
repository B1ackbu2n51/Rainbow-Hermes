# Rainbow Hermes — Sicherheits- & Zuverlässigkeits-Audit (`v0.4.4` → `v0.4.7-dev`)

- **Audit-Datum:** 2026-12-06
- **Basis-Tag:** `v0.4.4` · **Auditiert bis:** `HEAD` (`630dacc8b8`, `v0.4.6`) + Working-Tree (`v0.4.7-dev`, inkl. interaktivem Sicherheits- & Setup-Onboarding-Assistenten, Live-PC-Minuteneingabe, 2-zeiligem Composer-Wrapping, Branch-KV-Cache-Sharing und Export-Zielpfad)
- **Umfang:** 52 geänderte Dateien (`+8.300+` / `-350+` Zeilen) über `hermes-state`, `hermes-tools`, `hermes-providers`, `hermes-agent`, `hermes-gateway`, `hermes-cli`, `hermes-desktop`, `scripts/build-all.ps1` und `build-linux.ps1`
- **Gesamturteil nach Behebung:** ✅ **ALLE 9 BEFUNDE BEHOBEN & VERIFIZIERT** (`0` offene Critical/High/Medium-Funde, `0` Clippy-Warnungen, `5.747` Rust-Tests, `hermes-dev-tools security-report` ✅ ALL GATES PASSED)

---

## 1. Executive Summary

Das Audit prüfte sämtliche seit `v0.4.4` eingeführten Funktionen (Phase 0–6, Releases `v0.4.5`, `v0.4.6` sowie die aktuellen Working-Tree-Erweiterungen für `v0.4.7`):

1. **Zero-Trust HTTP-/RPC-Konfigurationssperren** (`AppState::is_http_blocked_config_key`) & `strict`-Profil-Invarianten
2. **Sandbox → Live-PC (Mechanismen A + B)** (`execution_target: "live_host"`, `POST /api/sessions/{id}/live-promote`, zeitliche In-Memory-Leases bis 120 Min.)
3. **Freigabe-Whitelist (`ApproveAllowlist`), Projekt-Build-/Skript-Presets (`allow_workspace_builds` / `allow_workspace_scripts`) & Guardrails**
4. **Chat-Export-Save & Datei-Manager-Bridge** (`POST /api/sessions/{id}/export/save`, `POST /api/sessions/export/open-dir`)
5. **Stage-2 Untrusted Shield & Llama Prompt Guard 2 SQLite-Quarantäne-Sync** + `vision_analyze`-Screenshot-Ausnahme
6. **Audit-F1 (`AGENTS.md`/`CLAUDE.md` Sanitization + Write-Eskalation), F4 (Linux `PR_SET_DUMPABLE=0`), F10 (`classify_risk` Fail-Closed)**
7. **KV-/Prefix-Cache-Stabilität & Fazit-Compaction** (eingefrorener `system_prompt`, Fork/Branch-Prefix-Sharing, LAN-Side-Call-Schutz, `max_active_tokens`-Floor)
8. **Desktop-UI CSP / XSS / Interaktiver Sicherheits- & Setup-Assistent** + **Build-/Release-Skripte**

Dabei wurden **9 konkrete, reproduzierbare Befunde** (3× High, 4× Medium, 1× Low-Medium, 1× Low) identifiziert, **additiv gehärtet** (kein Feature gelöscht) und mit gezielten automatisierten Regressionstests abgesichert.

---

## 2. Identifizierte & behobene Audit-Befunde

| ID | Schwere | Komponente | Befund | Fix & Regressionstest | Status |
|---|---|---|---|---|---|
| **AUDIT-01** | **HIGH** | `system_api.rs`, `phase45_api.rs` | `sessions.export_dir` fehlte in `AppState::is_http_blocked_config_key` und `resolve_chat_export_dir` prüfte nur `..` — kein `blocked_paths`- oder Startup/System-Schutz. Ein HTTP-Client hätte `sessions.export_dir` z. B. auf Windows Startup / `.ssh` / `System32` umbiegen und via `POST /api/sessions/{id}/export/save` dort Dateien ablegen können. Zudem ließ `sanitize_export_filename` `,`, `;` und Steuerzeichen zu (Quirk bei `explorer.exe /select,`). | `"sessions.export_dir"` in `is_http_blocked_config_key` gesperrt (`system_api.rs:42`); `is_unsafe_export_dir` blockt `blocked_paths`, Startup/Autostart, `.ssh`, `System32`/`SysWOW64`, `Program Files`, `/etc`, `/usr` inkl. Kanonisierung; `sessions_export_save_handler` prüft kanonische Eingrenzung & Symlink-Freiheit; `sanitize_export_filename` erzwingt `.md`/`.html`/`.json` ohne `,`/`;`/Control-Chars. Tests: `audit01_export_dir_and_filename_reject_unsafe_targets_and_metachars` + `critical_boundaries_audit`. | ✅ Behoben |
| **AUDIT-02** | **HIGH** | `tool_dispatch/mod.rs:436` | Im Smart-Modus mit aktiver Desktop-UI übersprang `if !(is_smart_mode && !effective_yolo && has_live_ui_hook)` den Vorab-Check `destructive_block_reason` auch für `execution_target: "live_host"` sowie OS-Credential-Store-Dumps (`cmdkey /list`, `secret-tool`, `security find-generic-password`). Damit wäre bei isolierter Sandbox (`wsl_bwrap`) ein destruktiver Live-PC-Aufruf bis zur Freigabekarte durchgereicht worden. | `hard_enforce_destructive` erzwingt `destructive_block_reason` nun **bedingungslos** bei `is_live_host_request` sowie bei jedem `is_credential_store_command`. Test: `audit02_and_audit03_live_host_credential_dump_and_strict_workspace_preset_are_blocked`. | ✅ Behoben |
| **AUDIT-03** | **HIGH** | `guardrails.rs`, `tool_dispatch/mod.rs:658` | 1) `workspace_preset_kind` prüfte entgegen dem Kommentar nicht `!is_strict_profile` und nicht `!is_external_boundary` und nutzte veraltete Turn-Start-Guardrails statt `merge_live`. 2) `is_workspace_build_command` lief auch bei fehlendem `project_dir` (`None`) durch und ließ Flag-RCEs zu (`dotnet build /p:PreBuildEvent=...`, `go test -exec /bin/sh`, `cargo --manifest-path`, `gradle --init-script`/`-I`, `mvn -f`, `npm --prefix`, POSIX `/tmp/evil_test.py` unter Windows). 3) `is_workspace_script_command` ließ PowerShell-Flag-Abkürzungen (`-co`, `-enco`) und `node -r` / `--import` / `--loader` vor dem Skriptpfad zu. | `tool_dispatch/mod.rs` prüft `!is_strict_profile && !is_external_boundary` und `guardrails.merge_live(&all_configs)`. `is_workspace_build_command` fail-closed bei fehlendem `project_dir`, blockt sämtliche genannten Build-Flag-RCEs sowie absolute/führende `/` und `\` Pfade außerhalb `project_dir` (inkl. Windows-vs.-POSIX-Schutz für `wsl_bwrap`/`docker`). `is_workspace_script_command` nutzt strikte Flag-Allowlist für PowerShell und verbietet Interpreter-Flags vor dem Skript bei `node`/`python`/`bash`. `is_allowlisted` um dieselben RCE-Flags erweitert. Tests: `audit03_workspace_presets_and_allowlist_block_flag_rce_and_unset_project_dir` + `audit02_and_audit03_...`. | ✅ Behoben |
| **AUDIT-04** | **MEDIUM** | `tool_dispatch/mod.rs:843` | Ein 1-Shot Live-PC-Aufruf (`execution_target: "live_host"`) mit `background: true` konnte einen dauerhaften Hintergrundprozess auf dem Host spawnen, der über die einmalige 1-Shot-Freigabe hinaus weiterlief. | Fail-Closed-Ablehnung von `background: true` bei `is_live_host_request` (mit Audit-Log-Eintrag). | ✅ Behoben |
| **AUDIT-05** | **MEDIUM** | `tool_dispatch/mod.rs:733` | Im Profil `strict` konnte ein Eintrag in `permissions.command_allowlist` im Smart-Modus noch einen `RiskLevel::Dangerous`-Prompt umgehen. | `allowlisted` wird im Profil `strict` (`!is_strict_profile`) für `Dangerous`-Bypässe vollständig deaktiviert. | ✅ Behoben |
| **AUDIT-06** | **MEDIUM** | `tool_dispatch/mod.rs:854`, `system_api.rs:1376` | Bei Live-PC-Ausführungen (`executed_one_shot`, `executed_under_lease`, `promoted_from_sandbox`) wurde der rohe `cmd`-String unredigiert in SQLite `audit_logs` geschrieben (Risiko der Persistierung von Inline-Tokens/Passwörtern). Zudem fehlte bei `POST /api/sessions/{id}/live-promote` ein Längenlimit für `cmd`. | Beide Stellen maskieren Befehle vor `record_audit_event` über `guardrails.redact_output(...)`; `session_live_promote_handler` begrenzt `cmd` auf max. 16 KiB (HTTP 400). Test in `critical_boundaries_audit`. | ✅ Behoben |
| **AUDIT-07** | **MEDIUM** | `turn_loop.rs:1137`, `sessions_vault.rs:109` | Wenn ein eingefrorener `system_prompt` einer Session nach Wechsel von `permissions.sandbox_backend` (z. B. `os` → `wsl_bwrap`) als inkompatibel erkannt wurde, rief `turn_loop.rs` `freeze_session_system_prompt` auf — dessen SQL enthielt jedoch `WHERE ... AND (system_prompt IS NULL OR system_prompt = '')` (0 Zeilen aktualisiert). Dadurch wurde der System-Prompt in jedem Folgeturn neu gebaut und der KV-Cache dauerhaft gebrochen. | Neue Methode `StateDb::refresh_session_system_prompt` überschreibt inkompatible Alt-Snapshots genau einmalig; `freeze_session_system_prompt` behält das sichere Erst-Einfrieren bei. Test: `audit07_refresh_session_system_prompt_overwrites_stale_frozen_prompt`. | ✅ Behoben |
| **AUDIT-08** | **LOW-MED** | `settings-panel.js:113`, `app-panels.js:196` | `security.profile` ist gemäß Zero-Trust (Angriffskette C) korrekt in `is_http_blocked_config_key` gesperrt, wurde aber in den Einstellungen & im Prompt-Guard-Panel noch als bearbeitbares `<select>` dargestellt, das beim Ändern vom Backend abgewiesen wurde. | `security.profile` konsistent als `cliOnly: true` markiert; im Prompt-Guard-Panel durch ehrliche Statusanzeige + 1-Klick-CLI-Kopierbutton (`rusty_hermes config set security.profile strict`) ersetzt; `ui_controllers_test.mjs:3983` entsprechend aktualisiert. | ✅ Behoben |
| **AUDIT-09** | **LOW** | `critical_boundaries_audit.rs` | Die seit `v0.4.4` hinzugekommenen Routen (`/api/security/effective`, `/api/analytics/optimization`, `/api/sessions/{id}/live-lease`, `/api/sessions/{id}/live-promote`, `/api/sessions/{id}/export/save`, `/api/sessions/export/open-dir`) lagen zwar korrekt hinter `token_gate` + `profile_scope_middleware`, hatten aber noch keinen eigenen automatisierten Auth-/Boundary-Test. | Neuer Integrationstest `audit_v044_to_v047_new_endpoints_enforce_auth_export_confinement_and_live_promote_guards` prüft 401 auf allen 7 Endpunkten/Methoden ohne Token, HTTP-Block von `sessions.export_dir` sowie `live-promote`-Grenzen. | ✅ Behoben |

---

## 3. Verifizierte Sicherheits- & Zuverlässigkeits-Invarianten (Ohne Befund)

- **`unsafe`-Delta (`v0.4.4` → `v0.4.7-dev`):** Exakt **+1** (`495` → `496`), ausschließlich `libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)` auf Linux in `crates/hermes-gateway/src/gateway_server/lifecycle.rs:59` mit dokumentiertem `// SAFETY:`-Nachweis (Audit F4).
- **Stage-2 & Prompt Guard 2 SQLite-Quarantäne-Sync (`turn_loop.rs:2720–2739, 2869–2888`):** Sowohl parallele Read-Only-Batches als auch sequentielle Tool-Aufrufe persistieren quarantänisierte/bereinigte Ausgaben sofort per `update_message_content` zurück in SQLite — kein Re-Injection-Leak auf Turn `N+1`.
- **`vision_analyze` interne Screenshot-Ausnahme (`tool_dispatch/helpers.rs:696–747`):** Kanonisiert den Zielpfad (`std::fs::canonicalize`), erzwingt reguläre Datei + reine Bild-Endungen, prüft `guardrails.path_blocked(&canon_str)` *nach* Kanonisierung (Symlink-Ausbruch unmöglich) und erlaubt ausschließlich Hermes-Präfixe (`hermes_cu_`, `hermes_browser_`, `hermes_shot_`) in `temp_dir` oder `<state_root>/screenshots`.
- **Audit F1 (`prompt.rs:316–322`, `approval.rs:264–283`):** `AGENTS.md`/`CLAUDE.md` aus Workspaces werden vor Einbettung via `sanitize_memory_prompt_block` bereinigt; `fs_write`/`patch` auf `AGENTS.md`/`CLAUDE.md`/`SOUL.md` eskalieren stets auf `RiskLevel::Dangerous`.
- **Audit F10 (`approval.rs:233–379`):** `classify_risk` ist Fail-Closed (`_ => RiskLevel::Mutating`) mit expliziter Safe-Allowlist.
- **Read-Only Chat-Log-Analyzer (`crates/hermes-state/src/analytics.rs`):** 100 % lesende `SELECT`-Abfragen ohne DDL/DML; Labels mit Secret-Mustern werden als `[REDACTED]` maskiert.
- **Desktop-UI CSP & XSS:** `0` Inline-`on*=`-Attribute, `756` AST-validierte `data-on-*`-Handler, `0` `eval()`/`new Function`, `0` ungeschützte `DOMPurify.sanitize`-Aufrufe, `withGlobalTauri: false`, `escapeHtml` maskiert `& < > " ' \`` vollständig; sämtliche neuen Templates (inkl. 5-stufigem Setup-Assistenten) sind vollständig escaped.
- **Release-Skripte (`scripts/build-all.ps1`, `build-linux.ps1`):** Fail-Closed Ed25519-Key-Preflight, Stale-EXE-Bereinigung vor Payload-Snapshot, kein automatisches `git tag`/`git push`.

---

## 4. Verifikations-Nachweise (alle Läufe grün nach den letzten Fixes)

| Prüfung | Ergebnis | Details |
|---|---|---|
| `node --check` (`settings-panel.js`, `app-panels.js`, `app-extras.js`, `backend-hub.js`) | ✅ PASS | 0 Syntaxfehler |
| `node crates/hermes-desktop/tests/ui_controllers_test.mjs` | ✅ PASS | Alle CSP-, AST-, DOMPurify- & Settings-Assertions bestanden |
| `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` | ✅ PASS | **0 Warnungen** im gesamten Workspace |
| `cargo test -p hermes-state` | ✅ PASS | **245 passed** (`73` unit + `172` integration), `0` failed |
| `cargo test -p hermes-tools --lib guardrails::tests` | ✅ PASS | **31 passed**, `0` failed |
| `cargo test -p hermes-providers` | ✅ PASS | **340 passed** (`53` unit + `287` integration), `0` failed |
| `cargo test -p hermes-agent --lib approval::tests` + `edge_case_tests` | ✅ PASS | **24 passed** (`22` + `2`), `0` failed |
| `cargo test -p hermes-agent --test adversarial_redteam_suite --test alignment_gate` | ✅ PASS | **80 passed** (`77` Red-Team + `3` Alignment), `0` failed |
| `cargo test -p hermes-gateway --lib phase45_api::tests` | ✅ PASS | **10 passed**, `0` failed |
| `cargo test -p hermes-gateway --test critical_boundaries_audit` | ✅ PASS | **83 passed**, `0` failed |
| `cargo run -p hermes-dev-tools -- security-report` | ✅ PASS | **ALL GATES PASSED** · `5.747` Rust-Tests · `0` Test-Makros · `496` `unsafe` · `AGENTS.md` `11.837/12.000` · `0` Mixed Line Endings |
