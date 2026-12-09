# Code-Audit `C:\AI\Hermes_rust` — Rainbow/Rusty Hermes v0.5.8

**Datum:** 2026-12-09 · **Phase:** Read-Only-Audit (Nachlauf zum Voraudit vom 2026-11-28 / v0.2.1)
**Datenbasis:** 17 Workspace-Crates, 307 `.rs`-Dateien, ~279k Zeilen, Edition 2024.
**Methode:** Struktur-/Grep-Pass (Master), dann 7 parallele Read-Only-Cluster-Audits (je Crate-Gruppe, Evidence mit Datei:Zeile), danach Eigenverifikation der kritischsten Treffer per Slice-Lesen. Kein `todo!()`/`unimplemented!()` im gesamten Workspace.

**Voraudit-Kontext:** Die zehn Funde F-01…F-10 des Audits v0.2.1 (28.11.) sind **alle live verifiziert**:
`is_valid_remote_token` (remote_api.rs:708), Bounded Read `take(1_048_576+…)` (files_terminal_api.rs:184), `kill_on_drop` (tools/lib.rs:642, process_registry.rs:335, computer_use.rs:442), `reset_kernel_for_session` (code_kernel.rs:413+), Canonicalize-Guardrails (`canonicalize_best_effort`, guardrails.rs).

---

## 1. Versprechen vs. Realität (Gap-Analyse)

| Aussage | Befund |
|---|---|
| README: „5,760+ literal `#[test]`-Attrs" | **Bestätigt:** 5.790@Test-Attribute, verteilt über alle Crates (Top: tools 1.065, gateway 1.058, agent 1.041) |
| README: „zero warnings / zero Clippy warnings across all targets" | **Aktuell nicht verifizierbar:** `cargo check --workspace --all-targets` crasht auf diesem Host beim Compilieren der Dependency `windows` v0.62.2 (rustc-Exit `0xc0000409 STATUS_STACK_BUFFER_OVERRUN`; auch mit `RUST_MIN_STACK=16 MiB`). Toolchain selbst ok: `-p hermes-types -p hermes-state` läuft sauber durch (10,7 s, keine Warnungen) |
| SECURITY.md (~30 kB, sehr detailliert) | Größtenteils **deckungskräftig bestätigt** (Job Objects, Landlock/seccomp, fail-closed Approval-Floors). Zwei Abweichungen: `check_url_with_dns`/Pinning wird „across web.rs" beworben, tatsächlich nutzt web.rs nur den String-Guard (F-3); `mcp-tokens*` ist blocked path, die Tokens liegen aber als **Plaintext-JSON** disk (F-9) |
| book.toml vs. Cargo.toml | **Widerspruch:** book.toml:8 `git-repository-url = NousResearch/hermes-agent`, Cargo.toml `[workspace.package] repository = B1ackbu2n51/Rainbow-Hermes` |
| Doku-Stand | docs/ enthält nur BUILD_SCRIPTS.md; mdBook-Quellen unter src/ (6 Seiten inkl. porting-status.md) — schlank, aber funktional |
| Platzhalter | Null `todo!()`/`unimplemented!()`; leere Handler/Mock-Werte nicht angetroffen. CLI: ~120 Subkommando-Varianten in main.rs, alle mit Treatern belegt (Stichproben) |

---

## 2. Kritische Bugs & Sicherheitsrisiken

Kein einzelner „Kritisch"-Fund mehr (die fünf kritischen aus v0.2.1 sind behoben). Verbleibend am härtesten:

| # | Schwere | Ort | Befund |
|---|---|---|---|
| F-1 | **Hoch** | `hermes-tools/src/file_ops.rs:439, :483/:583` + Dispatch `tool_dispatch/mod.rs:1630–1655` vs. `:590` | `patch_file` schreibt mit `std::fs::write(path, &replaced)` **ohne write_allowed-Gate** — der `"patch"`-Arm ruft die Funktion unguarded auf, während `fs_write` (mod.rs:590) das Gate hat. Asymmetrie Read/Write: `read_allowed` existiert bei file_ops.rs:130/:202. Zudem kein tmp+rename → Truncate-Fenster. *Eigenverifiziert.* |
| F-2 | **Hoch** | `hermes-state/src/secrets.rs:308–343, :594–622`; Permissions nur `#[cfg(unix)]` (:504–524) | Master-Key-Fallback liegt als Base64-**Datei** `master-<tag>.key` unter `%LOCALAPPDATA%\rusty-hermes-keystore\`; die 0o700/0o600-Vergabe greift nur auf Unix → auf Windows kann jeder Prozess desselben Users entschlüsseln. Zusätzlich `HERMES_MASTER_KEY`: simpler SHA-256 ohne KDF-Stretching (:538–544). *Eigenverifiziert.* |
| F-3 | **Hoch** | `hermes-tools/src/web.rs:769, :793` | (a) `pub async fn web_extract(url)` ruft direkt `web_extract_direct_with_client` — **erste URL komplett ungeprüft** (kein check_url; Redirect-Guard greift erst ab Hop 1). (b) `let body = resp.text().await?` unbounded → Speicher-DoS per Riesenantwort. Referenzpattern existiert nebendran (cloud_browser.rs:61–91: DNS-Pinning + `Policy::none()`). *Eigenverifiziert.* |
| F-4 | Mittel-Hoch | `hermes-tools/src/comms.rs:415–436` | `validate_sms_endpoint` blockt nur Literal-IPs/`.local`; Hostnames werden nie aufgelöst → DNS-Rebinding (`attacker.tld → 127.0.0.1`) und Decimal-/Kurzformen (`2130706433`, `127.1`) rutschen durch. Besseres Pattern existiert in remote_env.rs:263–291. |
| F-5 | Mittel-Hoch | `hermes-tools/src/guardrails.rs:1946` | `check_redirect_url` prüft Redirect-Ziele nur bei Literal-IPs (`h.parse::<IpAddr>()`) ohne Resolution pro Hop → Hostname, der auf `169.254.169.254` rebündet, passiert den Block; wirkt auf WEB_HTTP_CLIENT (web.rs:119–127). |
| F-6 | Mittel | `hermes-platforms/src/discord.rs:148, :267` | Reconnect immer frisches IDENTIFY (`"op": 2`, :151); `last_seq` (:161) wird getrackt aber nie als Resume (op 6) gespielt → Event-Lücken bei jedem Disconnect. |
| F-7 | Mittel | `hermes-platforms/src/slack.rs:163, :188–203` | HTTP-Status ignoriert (`resp.json()` ohne `error_for_status`), Crate-weit **0 Treffer für `Retry-After\|rate_limit\|429`** → Send stirbt beim ersten Rate-Limit ohne Retry. |
| F-8 | Mittel | `hermes-cli/src/data_cli.rs:2677` (+ :2664) | `let status = status.unwrap()` nach Poll-Loop (panic-fähig, wenn ein Branch ohne Early-Return fällt); `std::thread::sleep(150ms)`-Polling im Async-Kontext pinnt einen Tokio-Worker. *Eigenverifiziert.* |
| F-9 | Mittel | `hermes-state/src/secrets.rs` vs. `hermes-auth/src/mcp_tokens.rs:40–95` | OAuth-MCP-Tokens als Plaintext-JSON disk, **ohne** den AEAD-Secret-Store — ungleiches Schutzniveau im selben Home-Verzeichnis (während SECURITY.md `mcp-tokens*` nur über blocked_paths abdeckt). |
| F-10 | Mittel | `hermes-providers/src/lib.rs:59–63` | `.redirect(Policy::none()).build().unwrap_or_default()` — schlägt der Build fehl, ist der Default-Client **redirect-folgend und timeout-frei**: verlorener SSRF-relevanter Schutz + verlorene Idle-Timeouts. *Eigenverifiziert.* |

---

## 3. Rust-spezifische Fehlerquellen & Edge Cases

**Unwraps/Panics in Produktion** (von ~6.500 Gesamttreffern, überwiegend Tests):
- Reell panic-fähig: F-8 (`data_cli.rs:2677`); `hermes-providers/src/lib.rs:59–63` (`unwrap_or_default`, stumm statt Err); `local_models/hf.rs:140` (`.expect("reqwest client builds")` auf falliblem Build).
- Statische Regex-Literale per `.expect()` (approval.rs:234, prompt_guard.rs:1455/1762, command_registry.rs:793, web.rs:118–184 u. a.) — panic-theoretisch erst bei Refactor-Fehlern; durch Konstanten-Tests gedeckt bzw. cheap nachrüstbar.
- Fragile Invarianten: `browser_session.rs:249` `.unwrap()` auf `
`-Position, nur wegen Vorsatz-Loop sicher.

**Stillschluckende Fehler:** 1.441 `let _ =` im Workspace; kritische Pfade u. a.:
- DB-Titel-/Session-Writes (`chat_sessions_api.rs:235/280/333` → Handler antwortet trotzdem ok)
- Embedding-Index (`turn_loop.rs:549–552`, detached **und** `let _ =`)
- Audit-Spur bei Preset-Bypass (`tool_dispatch/mod.rs:809`)
- Goal-Checkpoints (`goals.rs:191`), Connector-Registry-Save (connectors.rs:309/416/591)
- Plugin-Toggle-Persistenz (`native_plugins.rs:477/593` → Toggles fallen nach Neustart still zurück)
- Startup-Migration `migrate_secrets_encryption` (state/lib.rs:369/:423 → Plaintext-Secrets können unbemerkt bleiben)

**Threading/Async:**
- Locks über `.await`: sauber — kein einziger Halt eines std/parking_lot-Guards über Await-Grenzen in allen geprüften Crates (hub.rs, dispatch.rs, delegation.rs:226–232 explizit vor Spawn frei).
- Blocking im Async-Kontext: `git_review.rs:173–186` (Sleep-Poll bis 30 s im Route-Handler), `platforms_cli.rs:693/699` (stdin-Read), `tui/app.rs:290` (`fs::write` ohne spawn_blocking), `plugins/runtime.rs:154–164` (wsl.exe-Coldstart synct).
- Detached Tasks ohne CancellationToken: Gateway-Cron (`gateway_server/mod.rs:53`), Benchmark-Stream (`system_api.rs:503`), Kanban-Supervisor (`kanban_supervisor.rs:158–211`, graceful shutdown deckt nur axum, Goal-Steps werden bei Exit ohne Drain abgerissen).
- Turn-Handle-Replace ohne Cancel des alten Turns (`turn_runtime.rs:266`) → verwaister Vorläufer-Turn weiterschreiben.

**Plattform:**
- Windows-MCP-Tree-Kill fehlt (mcp.rs:1630–1646: nur `terminate()`, Unix hat Process-Group-Kill :1638).
- PowerShell-Launch per PATH inkl. CWD-Suchpfad → Shadowing-Randnotiz (computer_use.rs:440).
- Master-Key-ACL-Fenster unter Windows (F-2).
- Toolchain-Crash beim `windows`-Crate auf windows-gnu (Gap-Analyse) — Hinweis, dass der Windows-GNU-Build-Pfad fragil ist.

---

## 4. Stärken

1. **Updater-Kette** (gateway/updater.rs): Ed25519 über SHA256SUMS + Per-Asset-SHA-256 + TOCTOU-Rehash vor Launch (:1047–1065) — Musterbeispiel für Supply-Chain-Härtung.
2. **Webhook-/Plattform-Ingress:** 5 HMAC-Schemata mit `ct_eq`, Replay-Fenster, Timestamp-Staleness (slack.rs:83), SSRF-Block inkl. Cloud-Metadata-Ranges; Fail-Closed ohne Secret.
3. **SSRF-Referenzpattern** cloud_browser.rs:61–91 / skills/sources.rs:277–308: DNS-Pinning via `resolve_to_addrs` + `Policy::none()` + IPv4-mapped-V6 — genau das Pattern, das web.rs noch fehlt.
4. **SQL-Lage:** durchgehend parametrisiert (`?n`), PRAGMA-Identifiers per Allowlist (state/lib.rs:43–47), Migrationen transaktional mit Rollback.
5. **Prozess-Hygiene & Fail-Closed-Floors:** argv-basierte Spawns ohne Shell-Interpolation in allen 8 Rest-Crates; Approval-Modes nicht von Protokoll-Grenzen herabstufbar (tool_dispatch/mod.rs:384–408); `classify_risk` endet `_ => Mutating` (approval.rs:432); DelegationCompletionGuard mit Retry statt Lost-Result (delegation.rs:125–157).
6. **Testkultur:** 5.790 Tests, korrekt hinter `#[cfg(test)]`; Installer mit gepinnten Hashes + atomarem Rollback (getestet).

---

## 5. Schwächen & technische Schulden

- **Drei URL-Validierungs-Standards** koexistieren: (a) DNS-Pinning (cloud_browser, skills, remote_env), (b) String-Guard `check_url` (web.rs), (c) IP-Literal-Guessing (comms.rs). Kein zentraler Facade — die Lücken F-3/F-4/F-5 sind dessen Symptom.
- **Fehler-Disciplin ungleich:** Migrationen transaktional, aber `append_message` (state/messages.rs:69–97: INSERT + Counter-UPDATE in zwei Autocommit-Statements → Drift bei Crash dazwischen) und der Import-Pfad (`configs.rs:436–491`, `lib.rs:395`) verschlucken komplette Ergebnisse.
- **Daemon-Lebensdauer ohne Steuerzeichen:** Cron, Kanban-Supervisor, Embedding-Index, Benchmark-Streams laufen bis Prozessende; nur die PTY-Registry ist shutdown-registriert (lifecycle.rs:11).
- **Ressourcen-Registries ohne Kappe:** `BROWSER_SESSIONS` (browser.rs:36/68) ohne Max-Cap/Idle-Reaper → verlassene Sessions halten Chrome bis Prozess-Exit.
- **Doku-Wartung:** book.toml-Repo-URL veraltet/falsch; SECURITY.md ist wertvoll, aber manuell gepflegt und weicht an zwei Stellen von der Implementierung ab (F-3, F-9).

---

## 6. Priorisierte Verbesserungsvorschläge

### Quick Wins (kleiner Diff, hohes Risiko-Reduktionspotenzial)
1. `patch`-Arm in tool_dispatch/mod.rs:1630–1655 das write_allowed-Gate geben (analog mod.rs:590) + tmp+rename in file_ops → schließt F-1.
2. web.rs:769 Guardrail-Check vor Request; :793 `take(max_body)` statt unbundetem Text → schließt F-3, Aufwand ~20 Zeilen.
3. Slack: `error_for_status()` + Retry mit `Retry-After` (F-7); Discord: Resume via op 6 mit `last_seq` (F-6).
4. `data_cli.rs:2677`: `unwrap()` → `?`/bail + Poll via `tokio::time::sleep` (F-8).
5. Providers lib.rs:62: Build-Fehler propagieren statt `unwrap_or_default` (F-10); `check_read_only` (agent/lib.rs:287) Klammern/Quotes in Blockliste aufnehmen.
6. book.toml:8 Repo-URL korrigieren; README-Testzahl an CI-Grep binden.

### Mittelfristig
7. **Ein URL-Validierungs-Facade** (`validate_outbound_url_dns` + Pinning als einziger Weg für alle HTTP-Outflows inkl. comms.rs und Redirect-Hops guardrails.rs:1946) — eliminiert die Dreifach-Standards-Klasse ganz.
8. `CancellationToken` für die vier Daemon-Loops (mod.rs:53, system_api.rs:503, kanban_supervisor.rs:158, turn_loop.rs:549); Drain vor Runtime-Exit.
9. Transaktion um `append_message`; alle Load-Bearing-`let _ =` (Migrationen, Checkpoints, Audit-Spur, Plugin-Save) auf `tracing::warn!`+Metrik heben.
10. Windows: Master-Key-Datei per ACL (`icacls`, CurrentUserOnly) härten; `HERMES_MASTER_KEY` mit Argon2/HMAC-Stretching; mcp_tokens in den AEAD-Store wandern (F-2/F-9). MCP-Tree-Kill auf Windows (Job Object existiert schon im Sandbox-Pfad — wiederverwenden statt terminate()).

### Langfristig
11. **Lint-Grenze gegen `let _ =`** in kritischen Modulen (clippy-Konfiguration / eigene CI-Zählstelle wie der bestehende Test-Attr-Gate) — macht die Fehler-Disciplin messbar.
12. Build-Fragilität des windows-gnu-Pfads angehen: pinned Toolchain + `windows`-Crate-Version im Blick behalten (der rustc-Crash blockiert das gesamte „zero warnings"-Gate); alternativ CI-Build gegen msvc prüfen.
13. Integrationstest-Matrix für die Plattform-Runtimes (Resume, Rate-Limit) — aktuell sind genau dort die zwei mittel-schweren Funktionslücken (F-6/F-7) durchgerutscht, obwohl der Testbestand riesig ist.

---

## Gesamturteil

Architektonisch ein ungewöhnlich reifer Harness — Fail-Closed-Denkweise, Signaturketten und Prozess-Hygiene stechen über das Feld üblicher Agent-Rust-Projekte hinaus. Die Restrisiken konzentrieren sich auf drei Schichten: (1) die verbliebene Guardrail-Asymmetrie bei `patch`/web.rs, (2) die Secret-at-Rest-Seite unter Windows, (3) Betriebs-Härtung (Resumes, Rate-Limits, Shutdown-Drain). Keiner der Funde ist strukturell — alle liegen im Rahmen lokaler Fixes.

*Erstellt von Hermes · Quellen: `_harness_audit/audit-report.md` + `fix-status.md` (v0.2.1-Baseline), 7 Cluster-Audits (gateway×2, tools×2, agent, cli+platforms, state/auth/providers, rest) mit Datei:Zeile-Evidenz; Verifikation per Slice-Lesen.*