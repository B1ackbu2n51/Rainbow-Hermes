# Harness Audit Report — `rusty-hermes` (`C:\AI\Hermes_rust`)

**Datum:** 2026-11-28 04:25:02 CET  
**Phase:** PHASE 1 (READ-ONLY AUDIT)  
**Zielsystem:** `rusty-hermes` v0.2.1 (17 Workspace-Crates, Rust Edition 2024, Target `x86_64-pc-windows-gnu`)

---

## 1. Systeminventar & Baseline-Checks

### Workspace-Crates (`Cargo.toml`)
1. `hermes-types`
2. `hermes-state`
3. `hermes-auth`
4. `hermes-providers`
5. `hermes-tools`
6. `hermes-pm`
7. `hermes-agent`
8. `hermes-platforms`
9. `hermes-plugins`
10. `hermes-skills`
11. `hermes-gateway`
12. `hermes-tui`
13. `hermes-cli`
14. `hermes-desktop`
15. `hermes-installer`
16. `hermes-dev-tools`
17. `hermes-testkit`

### Baseline-Ergebnisse (Phase 1, Read-Only)
- **`cargo check --workspace --all-targets --target x86_64-pc-windows-gnu`:** Erfolgreich (`Finished dev profile ... in 1m 54s`). Vorhandene Warnung: `hermes-testkit` hat `hermes-cli` ohne `lib`-Target als dev-dependency-Hinweis (`ignoring invalid dependency`).
- **Schema-vs-Dispatcher-Konsistenz (`tool_schemas.rs` vs. `tool_dispatch.rs`):** `17` Core-Schemas, `84` Dispatch-Arme, `0` fehlende Tools (`In schemas but NOT in dispatch: []`).
- **Async Lock-Disziplin (`std::sync::Mutex` / `RwLock`):** Scan über `hermes-agent`, `hermes-gateway`, `hermes-tools`, `hermes-providers` — keine `std::sync::MutexGuard`s über `.await`-Grenzen gehalten (`process_registry.rs` gibt den `parking_lot::Mutex` explizit vor `await` frei; `delegation.rs` gibt `DELEGATION_QUEUE`-Lock vor `tokio::spawn` frei).
- **Linux-Docker-Build-Protokoll (`task-13523`):** Erfolgreicher Release-Build + Installer-Tests; meldete Cross-Platform-Warnungen in `Cargo.toml:33`, `crates/hermes-gateway/src/pty_api.rs`, `crates/hermes-cli/src/ops_cli.rs:371` und `crates/hermes-installer/src/main.rs:81-82,204`.

---

## 2. Bestätigte Findings (Priorisiert nach Schweregrad)

### KRITISCH

#### `F-01` — Unvalidierte Query-Parameter in `remote_installer_download_handler` + `.unwrap()`-Panic auf `Response::builder()`
- **Ort:** `crates/hermes-gateway/src/gateway_server/remote_api.rs:210-285, 606-613`
- **Ursache:** `query.token` und `query.server` werden ohne Validierung direkt in die Batch-/PowerShell-Zeile (`irm '{server}/api/remote/client.ps1' | iex; Connect-Hermes -Token '{token}' -Server '{server}'`) sowie in den `Content-Disposition: attachment; filename="..."`-Header interpoliert. Anschließend rufen Zeile `284` und Zeile `612` `.unwrap()` auf `Response::builder()...body(...)` auf.
- **Auswirkung:** Command-Injection in generiertem `.cmd`/PowerShell-Skript, HTTP-Header-Injection (CRLF) sowie sofortiger Handler-Panic bei ungültigen Header-Zeichen.
- **Fix-Plan:** Strenge Allowlist-Validierung (`is_valid_remote_token`, `is_valid_remote_server_url`) mit HTTP `400 Bad Request` bei Verstoß und panic-freies Error-Handling statt `.unwrap()`.

#### `F-02` — Verwaiste Kindprozesse bei Timeout/Abbruch in `ToolExecutor::execute_command_with_timeout`
- **Ort:** `crates/hermes-tools/src/lib.rs:324-358`
- **Ursache:** `Command::new("powershell" | "bash")` wird ohne `.kill_on_drop(true)` gestartet und über `tokio::time::timeout(..., process.output())` ausgeführt. Bei Timeout oder Task-Abbruch wird das Future gedroppt, der Kindprozess läuft jedoch weiter.
- **Auswirkung:** Hängende/verwaiste Shell-Prozesse im Hintergrund nach Tool-Timeouts oder Session-Abbruch.
- **Fix-Plan:** `.kill_on_drop(true)` setzen, `spawn()` + Pipe-Reader verwenden, bei Timeout explizit `child.kill().await` und `child.wait().await` ausführen.

#### `F-03` — Python-`code_kernel` ohne `.kill_on_drop(true)` und ohne Reset bei Timeout/Stdin-Fehler
- **Ort:** `crates/hermes-tools/src/code_kernel.rs:86-115, 187-241`
- **Ursache:** `start_kernel` setzt kein `.kill_on_drop(true)`. Zudem prüft `execute_code` im Fehlerfall (`read_response_line`-Timeout oder Schreibfehler) nur `dead = try_wait().is_some()`. Ein hängender Python-Prozess (z. B. Endlosschleife) ist nicht `dead`, bleibt am Leben und korrumpiert/blockiert alle nachfolgenden `execute_code`-Aufrufe.
- **Auswirkung:** Permanenter Kernel-Hang / Desynchronisation von `stdout_buf` nach erstem Timeout sowie verwaister Python-Prozess bei Shutdown.
- **Fix-Plan:** `.kill_on_drop(true)` in `start_kernel`; bei jedem nicht-behebbaren Fehler (inkl. Timeout) in `execute_code` `reset_kernel().await` aufrufen.

#### `F-04` — Symlink-/Junction-Bypass in `GuardrailConfig::path_blocked`
- **Ort:** `crates/hermes-tools/src/guardrails.rs:303-320`
- **Ursache:** `path_blocked` prüft ausschließlich die rein lexikalische Normalisierung (`normalize_path`). Ein Symlink oder eine Junction innerhalb des Projektordners (oder `foo.env.example -> .env`), der auf `~/.ssh`, `.env` oder das Vault-Verzeichnis zeigt, wird nicht aufgelöst.
- **Auswirkung:** Sandbox-/Guardrail-Bypass über Symlinks/Junctions bei `fs_read`, `fs_write`, `patch` und Gateway-Datei-Endpunkten.
- **Fix-Plan:** `canonicalize_best_effort` (inkl. Auflösung existierender Vorfahren für neue Dateien + Bereinigung des Windows-`\\?\`-Präfixes) und Prüfung sowohl des lexikalischen Pfads als auch des kanonischen Ziels (inkl. `.env.example`-Ausnahme nur pro geprüfter Pfadform).

#### `F-05` — `<tool_call>`-Parser: Poison-/Regex-`.unwrap()`-Panics, Regex-Tippfehler & fehlendes Markdown-Fence-Stripping
- **Ort:** `crates/hermes-tools/src/tool_call_parser.rs:69, 170-215, 229-300, 437-487`
- **Ursache:**
  1. `CALL_ID_COUNTER.lock().unwrap()` (Z. 69) und `PARSER_REGISTRY.lock().unwrap()` (Z. 480, 486) können bei Mutex-Poisoning panicken.
  2. ~20 `Regex::new(...).unwrap()` und `caps.get(N).unwrap()` werden bei jedem Parse-Aufruf neu kompiliert.
  3. `parse_loose_json_tool_calls` (Z. 170-215) entfernt keine Markdown-Codefences (```` ```json ... ``` ````) innerhalb von `<tool_call>` und nutzt nicht `repair_json_args`, sodass bei kleinen JSON-Defekten (z. B. Trailing Comma) Argumente stillschweigend auf `{}` verworfen werden.
  4. Regex-Tippfehler: Z. 229 & 437 fehlt das führende `<` (`{ns}{tag}\b[^>]*>` matcht auch Klartext wie `tool_calls>...</tool_calls>`), Z. 442 enthält `</<tool_call>`.
- **Fix-Plan:** `AtomicU64` + poison-sicheres Lock-Recovery, `LazyLock<Regex>` ohne `.unwrap()`, Korrektur der Tag-Regexes (`<{ns}{tag}...`, `</tool_call>`), Fence-Stripping + `repair_json_args`-Fallback in `parse_loose_json_tool_calls`.

---

### HOCH

#### `F-06` — `extract_think_blocks` & `ThinkStreamSplitter`: verwaistes `</think>`-Leakage und Case-Sensitivität
- **Ort:** `crates/hermes-agent/src/attachments.rs:585-624` und `crates/hermes-providers/src/lib.rs:1921-1974`
- **Ursache:** Wenn ein Prompt-Template `<think>` öffnet und das Modell direkt mit Gedanken + `</think>Antwort` beginnt, ignoriert `extract_think_blocks` das verwaiste `</think>` komplett und leakt das gesamte Reasoning (inkl. dort erwähnter `<tool_call>`-Tags!) in `cleaned_content`. Zudem erkennen beide Funktionen nur kleingeschriebenes `<think>`/`</think>`.
- **Fix-Plan:** ASCII-case-insensitives Tag-Matching in beiden Komponenten; in `extract_think_blocks` Text vor einem verwaisten `</think>` als Think-Block extrahieren.

#### `F-07` — `ProcessRegistry::spawn` ohne `.kill_on_drop(true)`
- **Ort:** `crates/hermes-tools/src/process_registry.rs:112-132`
- **Ursache:** Hintergrund-Jobs (`process_manage`) werden ohne `c.kill_on_drop(true)` gespawnt; bei Entfernen eines laufenden Jobs oder Prozess-Abbruch bleiben Child-Prozesse bestehen.
- **Fix-Plan:** `c.kill_on_drop(true);` vor `c.spawn()` setzen.

#### `F-08` — Unbegrenzter `read_to_string`-Speicherverbrauch in `files_read_handler`
- **Ort:** `crates/hermes-gateway/src/gateway_server/files_terminal_api.rs:105-116`
- **Ursache:** `std::fs::read_to_string(&resolved_path)` lädt beliebig große Dateien vollständig in den RAM, bevor erst nachträglich auf 1 MB gekürzt wird.
- **Fix-Plan:** Bounded Read (`std::io::Read::take(..., 1_048_576 + 4)`) mit sauberer UTF-8-Grenzkürzung.

---

### MITTEL & NIEDRIG

#### `F-09` — Cross-Platform-Compiler-Warnungen (Linux/Windows Parity)
- **Ort:** `crates/hermes-gateway/src/pty_api.rs:28, 41, 292, 360` (plus `spawn`-Handler), `crates/hermes-cli/src/ops_cli.rs:367-371`, `crates/hermes-installer/src/main.rs:81-82, 204`
- **Ursache:** Windows-spezifische Symbole (`AtomicBool`, `REPLAY_CAP_BYTES`, `WindowsHandles`, `push_replay`) und `#[cfg(not(windows))] bail!(...)` ohne gepaartes `#[cfg(windows)]` erzeugen `dead_code`/`unreachable_code`-Warnungen unter Linux.
- **Fix-Plan:** Saubere `#[cfg(windows)]`/`#[cfg_attr(not(windows), allow(dead_code))]`-Annotationen und `#[allow(dead_code)]` für ungenutzte Parity-Felder im Installer.

#### `F-10` — Ungenutzte Workspace-Abhängigkeit `tracing-subscriber`
- **Ort:** `Cargo.toml:33`
- **Ursache:** `tracing-subscriber` wird in keinem Crate über `workspace = true` referenziert (durch `rg` über `crates/` bestätigt).
- **Fix-Plan:** Zeile 33 aus `Cargo.toml` entfernen.
