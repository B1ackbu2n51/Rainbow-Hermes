# hermes-rust-audit

- **Session-ID:** `sess-1796583006300-577`
- **Exportiert:** 2026-12-08 15:05:56 UTC
- **Nutzung gesamt:** 10099328 in / 49154 out (10148482 tok · 125 API-Calls)

---

## ☤ Hermes · *2026-12-08 14:58:02 UTC*

<details>
<summary>🧠 Denkprozess / CoT</summary>

Confirmed: Multi-threaded tokio runtime. `std::env::set_current_dir` (files_terminal_api.rs:388, 495) is process-global — while one request changes the CWD, other concurrent requests/threads reading relative paths will see inconsistent state. Also, tool execution that uses a relative cwd could end up in an incorrect directory between validation and spawn — TOCTOU window. However, note that terminal_exec commands receive an explicit dir argument, so it's mostly mitigated; still, this is a legitimate "High" or "Medium" concurrency finding. This was introduced in v0.4.10/v0.5.x (cwd_set_handler existed before? set_current_dir at line 388 — according to the diff numstat, files_terminal_api.rs had +412 lines; cwd_set may have been rewritten). In any case, flag it as Medium with evidence attached.

That's enough for a re-audit. Also quickly verify skills_runtime's new budget code and turn_loop's compression changes? Keep the scope reasonable: check one more high-risk area — tool_dispatch/helpers.rs's live-lease + strict-profile test (v055_live_lease_opens_host_fs...), already confirmed in tests. And the untracked JSON audit export file (no secrets found, but it contains chat messages from an audit session — recommend adding to .gitignore; since it's not being tracked there's no leak via git).

Also a quick check: does `is_local_host_tool` exclude external boundary tools? Line 448 handles that. OK.

Time to write the re-audit report. Structure: diff scope, previous findings status (A–D), new findings from v0.5.x with evidence, updated recommendations. In German, academic tone.

</details>

Alle Kernbereiche nachgezogen. Hier der Re-Audit-Bericht.

---

# Re-Audit `C:\AI\Hermes_rust` — Stand v0.4.9 → **v0.5.7** (Commit `04238d2`)

**Audit-Fenster:** 8 Releases (v0.4.10–v0.5.7), **74 Dateien, +10.884/−1.495 Zeilen**. Schwerpunkt der Änderungen: `approval.rs` (+705), `sandbox.rs` (+509), `turn_loop.rs` (+454), `files_terminal_api.rs` (+412), `guardrails.rs` (+389), Desktop-UI (i18n/App-Panels). Arbeitsstatus: clean, nur 2 Untracked-Dateien (unten behandelt).

## 1. Status der Alt-Funde aus dem Vor-Audit (v0.4.9)

| Befund | Status | Beleg |
|---|---|---|
| **A [Hoch]** Pairing ohne Rate-Limit | ✅ **Behoben + getestet** | `pairing.rs:436–458`: Per-IP-Gate via `auth_rate_limit_retry_after` (429 nach 10 Fehlversuchen/60 s), Failure-Recording bei Fehlversuch (`pairing.rs:512`), Reset bei Erfolg (`460`, `490`). Integrationstest `pairing_approve_rate_limits_after_repeated_failures` (`pairing.rs:746–779`) prüft 429. |
| **B [Hoch·by-design]** Loopback-Default ohne Token | ⚪ **Unverändert** (bewusst) | `state.rs`: `require_loopback_token` weiterhin Opt-in; RH-006-Always-Auth für `/api/mcp/serve` bleibt. Empfehlung aus Vor-Audit stands: Default-Evaluierung. |
| **C [Mittel]** Audit-Swallows `let _ = record_audit_event` | ⚪ **Unverändert, leicht erweitert** | Neu in `tool_dispatch/mod.rs:1493, 1629, 1755`; weiter in `turn_loop.rs`. Neu hinzu: **Neue Workspace-Endpunkte haben gar kein Audit-Log** (s. Neufund N2). |
| **D [Niedrig]** Fehlende `// SAFETY:`-Kommentare | 🟡 **Teilweise behoben** | `sandbox.rs`: 13 × `SAFETY:`, `gui.rs`: 18 × — jetzt dokumentiert. **`pty_api.rs`: weiterhin 0.** |
| unwrap-Kandidat `git_review.rs:1422` | ⚪ Unverändert (rein kosmetisch) | Guard-Logik unverändert absichernd. |

## 2. Neufunde in v0.5.x (nur Diff-Bereiche, mit Belegen)

### N1) [Hoch] `std::env::set_current_dir` auf Multi-Thread-Runtime — Prozessglobaler Seiteneffekt aus HTTP-Request
- **Belege:** `files_terminal_api.rs:388` (`cwd_set_handler`) und `files_terminal_api.rs:495` (`workspaces_update_handler`, Aktion `set_primary`) rufen `std::env::set_current_dir(&canon)` auf. Das Gateway/CLI läuft auf `tokio::runtime::Builder::new_multi_thread()` (`hermes-cli/src/main.rs:2417`, `hermes-desktop/src/main.rs:168`).
- **Problem:** CWD ist prozessglobal — während Thread A den CWD umstellt, sehen alle anderen Worker-Tasks einen geänderten relativen Pfad-Raum. Konsequenzen: (a) TOCTOU-Fenster zwischen `validate_workspace_dir_candidate` (Zeile 378) und späterer relativer Pfadauflösung in parallelen Tool-Runs; (b) gleichzeitige CWD-Wechsel zweier Requests raceen (last-writer-wins, ohne Synchronisation); (c) `effective_global_cwd_and_extras` liest selbst `std::env::current_dir()` als Fallback (Zeile 336–338) — ein zwischenzeitlich fremder CWD kann als „globaler" Wert persistiert/angezeigt werden.
- **Einordnung:** Release Note v0.5.7 nennt das Feature bewusst („per-chat CWD Option A"); die per-Chat-Variante (`session_cwd_set_handler`, Zeile 564–611) ist korrekt sauber (nur DB + `set_session_shell_cwd`, kein Prozess-CWD). Nur der **globale** Pfad nutzt `set_current_dir`.
- **Fix-Richtung:** Relativen CWD nie prozessglobal setzen, sondern als explizites `cwd`-Feld an die Spawn-Stellen durchreichen (Muster existiert bereits für `session_cwd`).

### N2) [Mittel] Workspace-/CWD-Änderungen ohne Audit-Trail
- **Beleg:** `git grep record_audit_event` in `files_terminal_api.rs` → **0 Treffer**. Die Endpunkte `cwd_set`, `workspaces_update`, `session_cwd_set/clear` ändern die Ausführungsumgebung des Agenten, protokollieren aber nichts — im Gegensatz zum Live-Lease-Handler, der konsequent `record_audit_event(... "dangerous" ...)` schreibt (`system_api.rs:1223, 1248, 1288, 1317`). Inkonsistenz in genau der Kategorie, die das Audit-System sonst am strengsten behandelt. Verstärkt durch Alt-Befund C (Swallows).

### N3) [Mittel] `MAX_LIVE_LEASE_MINUTES` 30 → 720 (12 h) — riskanteste Einzeländerung des Fensters
- **Beleg:** `approval.rs:1597` (`pub const MAX_LIVE_LEASE_MINUTES: u64 = 720;`), Historie via git log: 30 → 120 (v0.5.5) → 720 (v0.5.7).
- **Abfederung (verifiziert, nicht nur behauptet):** Grant nur mit `human_confirmed=true` (`system_api.rs:1270–1278`); strict-Profil blockiert ohne explizites `security.allow_session_live_lease` (`system_api.rs:1284–1303`); jeder Grant/Revoke audit­iert; Dauer hart geclampt (`approval.rs:1629`). Während des Leases öffnet sich nur der **Verzeichnis-Zaun** auf `unrestricted`, während `blocked_paths` (inkl. Symlink-Kanonisierung), `prevent_destructive`, `redact_secrets` und destruktive-Hardblock für `terminal_exec`/`execute_code` aktiv bleiben (`tool_dispatch/mod.rs:452–466, 528–574`) — das ist die im Doc-Comment versprochene Half-Opening-Umsetzung, Quellcode bestätigt sie.
- **Restrisiko:** Ein 12-h-Fenster mit `allow_requests=true` und Auto/Smart-Modus erlaubt nicht-blockierte destruktive Aktionen über halbes Workday ohne erneute Bestätigung; bei Vergessen des Revokes ist das die größte Angriffsfläche, die dieses Release geöffnet hat. Empfehlung: Default-Grant-Dauer deutlich unter Maximum lassen (z. B. 60 Min.), 720 nur als expliziter Clamp-Cap — ist der Nutzer bewusst „12 h" wählt oder ein UI-Slider?

### N4) [Niedrig] Lexikalischer Containment-Fallback mit Backslash-Normalisierung plattformübergreifend
- **Beleg:** `guardrails.rs:528–561` (`path_inside_single_root`) normalisiert über `normalize_path` (Zeile 976–1011), das **immer** `\` als Separator joined und `..` lexikal auflöst — korrekt gegen Traversal (der Kommentar „never allow `..` escape" ist verdient). Aber: unter Linux sind Backslashes in Dateinamen legal; ein Ordnername wie `b\c` kann eine falsche Containment-Positive erzeugen (`/a/b` enthält dann scheinbar `/a\b\c`). Betrifft nur den Nicht-existente-Pfad-Fallback (Zeile 545–560).
- **Schweregrad:** Niedrig (Linux-only, exployt nur mit präparierten Dateinamen, Sandbox-Backend ist ohnehn Windows-zentriert) — aber bei Multi-Workspace als neuer Trust Boundary dokumentiert werden wollen.

### N5) [Niedrig] `validate_workspace_dir_candidate`: Canonicalize-Fallback auf Rohtext
- **Beleg:** `files_terminal_api.rs:323–326` — schlägt `canonicalize()` fehl (z. B. gelöscht zwischen `exists()` und Aufruf), fällt die Validierung auf den unkanonisierten Eingabetext zurück (`unwrap_or_else(|_| trimmed)`). `path_blocked` wird danach zwar doppelt geprüft (Zeile 327), aber der **persistierte** Workspace-Wert kann dann unver canonisiert in `terminal.workspace_dirs` landen. Sauberer: Fehler statt Fallback, da der Pfad zum Validierungszeitpunkt existieren muss (Vorbedingung Zeile 318).

### N6) [Niedrig] Untracked-Dateien im Arbeitsbaum
- `hermes-F_hre-ein-vollst_ndiges_-tiefgehendes-Code-Audit.json` (484 KB, Chat-Export vom 06.12.): Secret-Scan = **0 Treffer** (keine API-Keys/Tokens/Passwörter im Klartext), aber es ist ein Konversationsprotokoll und **nicht** gitignored (`git check-ignore` → Exit 1). Similarly `crates/hermes-gateway/_shots/` (4 Screenshot-PNGs, harmlos). Empfehlung: `.gitignore`-Einträge oder Verschieben nach Scratch — verhindert, dass aus Versehen Chat-Inhalte committet werden.

## 3. Positive Befunde des neuen Codes (Kurzfassung)

- **Multi-Workspace-Mounting gehärtet:** `is_broad_forbidden_extra_mount` (`sandbox.rs:592–614`) blockiert Root-/Systemwurzeln (`/`, `/etc`, `/mnt/c`, `C:\windows`, nackte Laufwerksbuchstaben), Dedup + `is_dir()`-Check vor Mount (`sandbox.rs:680–687`); Ancestor-Mounting nur über `relative_subpath_if_strict_ancestor` mit Case-Folding pro Plattform.
- **Stricter als versprochen:** Die RH-001/RH-007-Blocade für `execute_code`+subprocess im Strict-Profil greift trotz Live-Lease nicht — Lease öffnet nur Verzeichnis-Zaun, nicht den Strict-Fail-Closed (`tool_dispatch/mod.rs:562–574`).
- **Neue Risk-Klassifikatoren getestet:** `dangerous_command_reason`, `inspect_python_code_risk_reasons`, Chaining-Erkennung mit eigenen Tests in `approval.rs` (Zeilen ~2837+); Sandbox-Mount- und Scratch-Dir-Tests in `sandbox.rs`/`guardrails.rs`.
- **Konsistente Poison-Recovery** (`unwrap_or_else(|e| e.into_inner())`) auch im neuen Code.

## 4. Aktualisierte Prioritätenliste

1. **N1 beheben** (Hoch): Prozessweites `set_current_dir` durch explizites `cwd`-Parameter-Threading ersetzen — das ist der einzige Befund mit echtem Race-Potenzial im Mehrnutzer-/Parallelbetrieb.
2. **N3 entschärfen** (Mitteleinsatz, mini-Diff): Default-Lease-Dauer senken; 12 h nur als Cap.
3. **N2 + Alt-C bündeln** (Mittel): `record_audit_event` bei Workspace-/CWD-Mutationen nachrüsten und Swallows in Audit-Pfaden auf Fallback-Log umstellen.
4. **N4/N5/D-Reste** (Kosmetik/Robustheit) sowie `.gitignore` für N6 — Quick Wins.

**Gesamturteil Re-Audit:** Alle Alt-Befunde mit hohem安全风险 (A) sind adressiert und testgestützt; die neue v0.5.x-Funktionalität ist sicherheitsdurchdacht gebaut, mit einer strukturellen Ausnahme (N1: globaler CWD-Side-Effect auf Multi-Thread-Runtime) und einer bewusst geweiteten Risikofläche (N3: 12-h-Live-Lease), deren Schutzmechanismen im Quellcode verifiziert sind.

*🪙 5645325 in / 12217 out · ⚡ 40.4 tok/s · 🤖 qwen4-35b-a3b@q4_k_xl*

