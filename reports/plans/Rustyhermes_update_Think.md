# Rustyhermes_update_Think.md — Ausgearbeiteter Umsetzungsplan

> Stand: 2026-12-05 · Nur **Planung**, keine Codeänderungen.
> Alle Befunde sind gegen den actual Code in `C:\AI\Hermes_rust` verifiziert (Datei:Zeile angegeben).
> Prinzip: Bestehende Bausteine verknüpfen, keine neuen großen Baustellen.

---

## 0. Ist-Bestand (verifiziert) — Grundlage aller Teilpläne

| Baustein | Ort | Zustand |
|---|---|---|
| Approval-Flow mit Approve/Deny/ApprovePattern | `hermes-agent/src/approval.rs:340–352` | ✅ vollständig |
| Inline-Freigabekarten im Chat (✔ Freigeben / 🔁 Immer für Pattern / ✖ Ablehnen) | `hermes-desktop/ui/js/app-events.js:726–745` | ✅ existiert |
| Deny-Feedback ans Modell | `tool_dispatch/helpers.rs:515` — Err("Aktion abgelehnt … Führe keine gleichwertige Aktion ohne erneute Bestätigung") | ✅ existiert bereits |
| Session-Pattern-Gedächtnis (Ausnahme) | `approval.rs:901 remember_pattern`, `helpers.rs:438–455` (Auto-Approve bei Wiederholung, DB + Audit) | ✅ existiert |
| Security-Audit-Log (5000-Ring, Kategorien) | `hermes-state/src/schema.rs:149`, `sessions_vault.rs:600–670`, UI-Viewer in `app-panels.js:1220–1230` | ✅ existiert |
| `/api/security/sandbox-status` (Backend, Stage2, PG-Fail-Closed) | `gateway_server/system_api.rs:903–945` | ✅ existiert |
| `/api/security/prompt-guard/status` + Panel-Renderer | `system_api.rs:893`, `backend-hub.js:61 renderPromptGuardPanel` (als `customRenderer` in Settings eingebunden, `settings-panel.js:119`) | ✅ existiert |
| `sandbox_isolation_summary()` — ehrliche Plattform-Fähigkeiten | `hermes-tools/src/sandbox.rs:2608` | ✅ existiert |
| RPC-Config-Sperre für sicherheitskritische Keys | `dispatch.rs:424–470`, Blockliste `system_api.rs:13–45` | ✅ existiert |
| Onboarding | `app-extras.js:1272+ ONBOARDING_STEPS` — 4 generische UI-Tipps, **kein Sicherheits-Teil** | ❌ Lücke |
| LoopGuard (Recovery-Limit, Fehler-Signatur-Erkennung) | `hermes-agent/src/loop_guard.rs:92–130` | ✅ existiert |
| Clarify-Tool (HIL-Frage an User, UI-Karte) | `tool_dispatch/mod.rs:2357+`, Event `clarify_pending`, UI `app-events.js:706` | ✅ existiert |
| PTY-/Terminal-Deck im Chat (`/terminal`) | `gateway_server/pty_api.rs`, Slash in `app-composer.js:98` | ✅ existiert |
| Ed25519-Signierung + SHA256SUMS | `hermes-dev-tools/src/main.rs:43–53 sign-file`, Env `HERMES_SIGNING_KEY`; Release-Ordner enthalten `.sig` | ✅ existiert |
| Pre-Commit-Hook (Alignment-Gate) | `hermes-dev-tools install-hooks`, `main.rs:176+` | ✅ existiert |

---

## Teil 1: `build-all.ps1` — Orchestrator über alle bestehenden Skripte

### Ist-Reihenfolge (aus MEMORY + Skript-Reads verifiziert)
```
bump-version.ps1 → build.ps1 (+ build-linux.ps1) → verify-release-v0.4.0.ps1 → [Signierung] → Hermes_releases\vX\{windows,linux}
```

### Konzept: `scripts/build-all.ps1` (neu, ~120 Zeilen, nur Aufruf-Orchestrierung)

**Parameter:** `-Version patch|minor|major|X.Y.Z|Skip` · `-SkipLinux` · `-SkipVerify` · `-DryRun` · `-CleanFirst` · `-NoSign`

**Schritte (jeder = Aufruf des bestehenden Skripts, keine Logik-Duplikation):**
1. **Bump:** `scripts/bump-version.ps1 $Version` → liest neue Version aus Cargo.toml zurück (wie build.ps1:43–48)
2. **Windows-Build:** `build.ps1 -Release [-Variant Both]` — nutzt dessen Payload-Snapshot-Logik (WP-9.1), F-03-Abbruch bei Fehler
3. **Linux-Build:** `build-linux.ps1 -Variant …` (nur wenn Docker reagiert, sonst Warnung + Überspringen statt Fail — Docker ist optional)
4. **Verify-Gate:** `scripts/verify-release-v0.4.0.ps1` (7 Gates; bei `-SkipVerify` nur `cargo check --workspace`)
5. **Publish nach `C:\AI\Hermes_releases\v<VERSION>\{windows,linux}`** — das fehlt heute komplett und ist die Ursache, dass der Ordner manuell gefüllt wird:
   - Windows: Installer (Standard + TL) aus `bin/` → `vX\windows\`
   - Linux: Installer + `.deb` aus `bin/linux/` → `vX\linux\`
   - `SHA256SUMS.txt` je Unterordner erzeugen (PowerShell `Get-FileHash`, Format wie bestehende Manifeste)
   - Signatur via `cargo run -p hermes-dev-tools -- sign-file --key $env:HERMES_SIGNING_KEY --file SHA256SUMS.txt` → `.sig` (entspricht dem Ist-Zustand der Release-Ordner)
   - **Abbruch bei fehlendem `HERMES_SIGNING_KEY`** außer bei `-NoSign` (dann deutlich WARNEN, nie still überspringen)
6. **Optional Clean:** `cargo clean` nur bei `-CleanFirst` ODER interaktiv gefragt am Ende — nie ungefragt (Zerstörung von Build-Cache)
7. **Git-Tag-Vorschlag:** Nur Anzeige `git tag vX.Y.Z`, kein automatischer Tag/Push (Gatekeeper-Regel)

### Verknüpfungs-Punkte (bestehende Bausteine, keine neuen Abhängigkeiten)
- Version als Single Source of Truth: Cargo.toml (wie bump-version.ps1)
- Signatur-Weg identisch zu `hermes-dev-tools sign-file` + bestehendem `.sig`-Format
- Publish-Layout identisch zu `Hermes_releases\v0.4.x\{windows,linux}` (verifiziert v0.4.3/v0.4.4)

### Risiken / Entscheidungen offen
- `-Variant Both` verdoppelt Build-Zeit → Default "Standard", TL nur on-demand
- Linux über Docker: falls Docker aus → überspringen + Publish nur Windows-Teil (Manifest vermerkt das)
- **Aufwand: Klein** (reine Orchestrierung, ~1 Skript)

---

## Teil 2a: Komprimierung ohne Prefix-Cache-Bruch

### Ist-Befunde (verifiziert)
- `render_turns()` (`compression.rs:479–535`) speist den Summarizer **nur aus `m.content`** — Reasoning ist bei Persistenz bereits separiert (`extract_think_blocks`, `attachments.rs:717`; Aufruf `turn_loop.rs:2218`). **„Nur Sichtbares zusammenfassen" ist bereits Realität.**
- Brach-Ursache: Kompression ersetzt den Mittelteil durch Summary, die in **System-Block[0] gemergt** wird (`append_system_block`, `attachments.rs:10–23`; Aufruf `turn_loop.rs:1338`). Jede Änderung an Message 0 invalidiert den kompletten KV-Prefix.
- Micro-Compaction faltet einen Exchange in einen Marker und **deaktiviert DB-Zeilen** (`turn_loop.rs:1163–1200`) — persistent, wirkt im nächsten Turn.
- Trigger: Volle Kompression ab 50 % Kontextfenster (`compression.rs:182 threshold_percent`), Micro opt-in alle N Turns.

### Ideen-Ranking (ohne neuen Prefix zu brechen)

**A1 — Anker-basiertes „Zwischenfazit" (deine Idee, ausbaufähig):**
Der Chat erreicht periodically einen natürlichen Abschluss (Turn-Complete nach Tool-Schleife). **Nichts wird umgeschrieben**, bis ein hartes Limit (z. B. 85 %) erreicht ist. Dann wird **genau einmal** an der günstigsten Naht komprimiert: zwischen zwei User-Turns, nie mitten in einer Tool-Schleife. Der bis dahin unveränderte Verlauf bleibt als statischer Prefix erhalten; die Kompression wirkt ab diesem Punkt — subsequent compactions arbeiten nur noch im Segment NACH dem letzten Anker und brechen nur den (kleineren) aktiven Teil.
→ *Ehrlich:* Der Ersteingriff bricht den Cache einmalig (unvermeidbar bei Kompromierung). Vorteil: **ein** Bruch statt vieler, und nie mitten in Fluss einer gesunden Generierung.

**A2 — Slot-Trennung (kv_slots≥2, kein Code-Bruch):**
Bei `agent.kv_slots=2`: Hauptchat läuft auf Slot A mit vollem Verlauf. Steigt der Kontext über Schwelle, wird die komprimierte History **auf Slot B** fortgesetzt (LM Studio wendet `id_slot` deterministisch an — siehe llama.cpp `get_available_slot`). Ergebnis: Slot A behält seinen Cache für kurze Follow-ups; der teure Re-Prefill passiert einmal auf B statt wiederholt auf A.
→ *Voraussetzung:* Diff A ist angewendet + LM Studio akzeptiert `id_slot` (im Debug-Log zu verifizieren — noch offen).

**A3 — Anhängen statt Ersetzen (Sidecar-Summaries):**
Per-Nachricht-Mikro-Zusammenfassungen werden **nur im UI-Stream angezeigt** (`micro_compacted`-Event rendert heute schon einen Badge, `chat-stream.js:427–434`), die Prompt-Historie bleibt unangetastet bis A1/A2 greift. Kostet Kontextwachstum, aber null Cache-Brüche bis zum Schwellenpunkt.

**A4 — Kompression auf Idle verschieben:**
Nicht bei Turn-Anfang komprimieren (das ist der teuerste Moment), sondern wenn Session idle ist oder beim ersten Prompt NACH einer Pause. Gleicher Bruch, bessere Latenz-Wahrnehmung.

### Empfehlung
**A1 + A4 kombiniert** (Verdichtung an Naht + Idle-Verschiebung) als kleinster Eingriff in `turn_loop.rs` (Trigger-Logik ~20 Zeilen); **A2** als Config-Experiment sobald `id_slot` im LM-Studio-Log bestätigt ist. A3 nur falls UI-Zeitraffer gewünscht.
→ *Aufwand: Mittel* (Trigger-Umstellung), kein neuer Unterbau.

---

## Teil 2b: Konzept „Live-Ausführen" im Chat mit Approval-Floor

### Leitlinie
Kein neuer Ausführungs-pfad — der bestehende `terminal_exec`-Weg MIT dem RH-001-Manuellen-Floor (`tool_dispatch/mod.rs:42–80`: unter Windows-`os`-Backend erzwingt jeder Nicht-Lese-Befehl manuelle Freigabe, nur CLI-Opt-out nimmt ihn aus). Live = **sichtbarer Modus + Auditierung**, keine Umgehung.

### Konzept
1. **Sitzungs-scoped Toggle** (nicht global!): Slash `/live` im Composer (Muster existiert: `app-composer.js:78–99`) setzt ein Session-Flag, gespeichert wie andere Session-Config. Anzeige als Chip über dem Composer: „🔵 Live-Modus — Befehle laufen auf echtem System".
2. **Was der Toggle tatsächlich tut:** Nur die *Warp* der bestehenden Prüfung — im Live-Modus wird `permissions.sandbox_backend` für DIESE Session temporär auf `os` gesetzt (statt wsl_bwrap/docker), falls vorher isoliert konfiguriert. Der manuelle Floor bleibt **unangetastet** (RH-001).
3. **Approval-Karte im Chat:** existiert bereits inline (`app-events.js:726–745`) mit den drei Entscheidungen — keine UI-Neubauten nötig. Improvement: Kontextzeile „Läuft auf: echtem System (Live)" auf der Karte + Restzeit des Live-Fensters.
4. **Zeitliche Begrenzung:** Live-Modus läuft max. 30 min, dann automatisch zurück in Sandbox-Backend + Butterbar-Hinweis. Verlängerung nur per erneutem `/live`.
5. **Audit:** Jeder Toggle-Wechsel + jede Freigabe landet in `security_audit_logs` (Kategorien `approval`/`terminal` — Writer existiert: `sessions_vault.rs:601`).

### Was NICHT gebaut wird
- Kein „Yolo für die Session" (das wäre Umgehung des Floors → widerspricht der SECURITY.md-Haltung)
- Kein eigener Exec-Kanal (PTY-Deck `/terminal` ist der manuelle User-Weg, `terminal_exec` der Agenten-Weg — beide bleiben)

### Anbindung vorhandener Bausteine
| Bedarf | Vorhanden | Neu |
|---|---|---|
| Slash-Toggle | Composer-Slash-Liste | 1 Eintrag + Handler |
| Freigabe-Karte | `app-events.js` Inline-Cards | Kontextzeile |
| Floor | RH-001 (`requires_windows_os_shell_manual_floor`) | nichts — bewusst unangetastet |
| Audit | `record_audit_event` | 2 Aufrufstellen (Toggle an/aus) |
| Timeout | Butterbar-Notice + Event-Bus | kleiner Timer im UI + Reset-Hook |

→ *Aufwand: Mittel* (UI-JS + Session-Flag; Gateway-seitig minimal).

---

## Teil 2c: Konzept „Effektive Sicherheitslage"-Panel

### Leitidee
Ein **read-only Spiegel der Wahrheit** — verknüpft alle vorhandenen Bausteine zu einer Ansicht, die zeigt, was *tatsächlich* wirkt (inkl. der per RPC gesperrten `cliOnly`-Einstellungen, die in den Settings heute unsichtbar-inaktiv sind).

### Datenquellen (alle existieren bereits)
| Quelle | Inhalt | Ort |
|---|---|---|
| `/api/security/sandbox-status` | Backend, Stage2, PG-Fail-Closed, Scan-Workspace | `system_api.rs:903` |
| `sandbox_isolation_summary()` | Ehrliche FS-/Netz-Isolation pro Plattform + Windows-Warnung | `sandbox.rs:2608` |
| `/api/security/prompt-guard/status` | PG-Modelle, Threshold, Action | `system_api.rs:893` |
| `GuardrailConfig::from_configs` | Allowlist, Blocked-Paths, Redaction, Approval-Mode | `guardrails.rs:230–265` |
| `security_audit_logs` + `list_audit_events(50)` | letzte Ereignisse | `sessions_vault.rs:640` |
| Approved Patterns (+ Widerruf) | UI existiert in Security-Sektion | `app-panels.js:1210–1214` |

### Umsetzung (minimal-invasiv)
1. **Neuer Endpoint `/api/security/effective`** (~40 Zeilen in `system_api.rs`): ruft die obigen Quellen zusammen, liefert ein JSON mit Ampel-Semantik je Area:
   - Sandbox: Backend + Isolation-summary + Strict-Profil-Konflikt (RH-001/RH-007-Fall aus `sandbox.rs:187`)
   - Approvals: Modus + Floor aktiv? (aus RH-001-Logik abgeleitet)
   - Prompt Guard: aktiv/fail-closed/Modell installiert
   - Redaction/Allowlist/Blocked-Paths: Zähler + letzte 5 Einträge
   - Audit-Frische: letztes Ereignis, Anzahl letzte Stunde
2. **UI-Panel:** Neue Settings-Sektion `id: 'security-effective'` mit `customRenderer` (Muster wie `promptGuardPanel`, `settings-panel.js:119`) + Verlinkung auf bestehende Panels (Audit-Viewer, Approved Patterns, PG-Panel). Render-Funktion in `backend-hub.js` ergänzen (~80 Zeilen JS) — Ampel-Karten, kein neuer Framework.
3. **Onboarding-Anbindung:** Teil 2e verlinkt auf dieses Panel.

### Bewusste Grenzen
- **Read-only** — Änderungen bleiben bei den bestehenden Pfaden (Settings + CLI für gesperrte Keys). Kein zweiter Schreib-pfad → keine Konfliktquelle mit `is_http_blocked_config_key`.
- Keine neuen Config-Keys.

→ *Aufwand: Klein–Mittel* (1 Endpoint + 1 Renderer, alles wiederverwendet).

---

## Teil 2d: Ablehnung als Turn-Feedback + HIL-Schleife mit Ausnahmen

### Ist-Befund (wichtig — halbe Idee existiert schon)
- **Deny-Feedback ist bereits implementiert:** Bei Ablehnung/Timeout geht ein Err-Text ans Modell zurück: „Aktion abgelehnt … Führe keine gleichwertige Aktion ohne erneute Bestätigung" (`helpers.rs:515, 531`). Das Modell erhält also schon Feedback und soll nicht blind wiederholen.
- **Ausnahmen per Freigabe existieren:** Button „🔁 Immer für dieses Pattern" → `ApprovePattern` → `remember_pattern` (Session+Profil-scoped) + DB + Audit (`helpers.rs:481–500`). Wiederholte gleiche Calls werden auto-approved.
- **LoopGuard zählt Fehlversuche** mit Fehler-Signatur (`loop_guard.rs:107–130`) und steuert nach max. Versuchen — aber er kennt Ablehnungen nicht als eigene Signatur-Klasse.

### Konzept: „Ablehnung → HIL-Eskalation" (drei Stufen)
**Stufe 1 (bestandlos, nur messbar):** Deny wird wie heute an das Modell zurückgegeben (bestehender Weg). Zusätzlich `record_audit_event("approval","denied",…)` — existiert schon.

**Stufe 2 (neu, klein): Eskalations-Zähler im LoopGuard.**
`LoopGuard.record_step` bekommt Kenntnis, dass ein Tool-Call mit „abgelehnt"-Fehler-Signatur endete (Signatur-Muster aus `helpers.rs:515` ableiten). Bei **zwei aufeinanderfolgenden Ablehnungen derselben Ziel-Kategorie** (`normalize_target_from_call_or_error` existiert bereits, `loop_guard.rs:126`) statt nur Steering eine **Clarify-Frage** an den User:
> „Der Versuch, X auszuführen, wurde 2× abgelehnt. Wie soll ich vorgehen? [Anderen Weg wählen] [Ausnahme für dieses Pattern freigeben] [Aufgabe abbrechen]"

Die Clarify-Maschinerie ist fertig (`tool_dispatch/mod.rs:2357+`, UI-Karte `app-events.js:706`) — es braucht nur einen neuen Aufrufer-Pfad aus dem LoopGuard-Steer-Zweig.

**Stufe 3 (neu, mittel): Ausnahme-Vorschlag per HIL-Eingabe.**
Antwortet der User mit „Ausnahme freigeben", wird ein **konkreter Pattern-Vorschlag** über den bestehenden Clarify-Kanal angezeigt (Tool + die ersten 80 Zeichen des Befehls — exakt das Format von `pattern_key`, `approval.rs:886–889`) und nach Bestätigung per `remember_pattern` + Audit eingetragen. Der User erteilt die Ausnahme also **im Chat-Gespräch**, nicht blind im Hintergrund.
- Wichtig: Ausnahme gilt nur für Session+Profil (bestehende Scoped-Key-Logik, Test `approval.rs:1372`) — kein dauerhafter Allowlist-Missbrauch.
- Widerruf bleibt wie heute über die Approved-Patterns-Liste in den Security-Einstellungen.

### Was bewusst NICHT passiert
- Kein Auto-Retry nach Deny (LoopGuard stoppt statt zu steuern)
- Keine Ausnahme über `command_allowlist` (die bleibt CLI/Settings-Domäne, ist global wirksam — zu grob für HIL)

→ *Aufwand: Mittel* (Stufe 2+3; Clarify-Wiederverwendung macht es klein).

---

## Teil 2e: Security-Onboarding-Lücke schließen

### Ist-Befund
`ONBOARDING_STEPS` (`app-extras.js:1268–1273`): 4 Schritte, rein UI-orientiert (Chat/Agents/Quick-Entry). **Null Sicherheit** — obwohl das dichteste Schutzset der Codebasis (strict Profil, PG-Fail-Closed, Sandbox-Backends, RH-001-Floor, Redaction) unsichtbar ist.

### Konzept: „Sicherheits-Setup" als Onboarding-Abschnitt + Brücke zum Panel aus 2c
1. **3 neue Onboarding-Schritte** (reine Daten-Erweiterung im `ONBOARDING_STEPS`-Array, ~15 Zeilen):
   - 🛡️ *Deine Sicherheitslage*: „Öffne Einstellungen → Sicherheit → Effektive Sicherheitslage für eine Ampel-Ansicht dessen, was gerade wirkt."
   - 🔐 *Freigaben verstehen*: „Kritische Befehle erfordern deine Freigabe im Chat — ✔ einmal, 🔁 als Session-Ausnahme, ✖ Ablehnen. Abgelehnte Versuche eskalieren nach zwei Mal mit einer Frage."
   - 📦 *Sandbox-Wahl pro Plattform*: Windows-`os` = Prozess-Limits ohne Datei-Isolation (RH-001-Floor greift); für untrusted Workloads `wsl_bwrap`/`docker` empfohlen — Änderung per CLI (Zero-Trust).
2. **Verdrahtung:** Der Schritt „Effektive Sicherheitslage" verlinkt direkt auf die neue Settings-Sektion aus 2c (Muster: bestehende customRenderer-Navigation, `app-panels.js:183–213`).
3. **Optional (zweiter Ausbauschritt):** Einmaliger First-Run-Hinweis im Command Center („Sicherheit noch nicht eingerichtet — Onboarding starten?"), getriggert wenn kein `security.profile` explizit gesetzt ist.

### Bewusste Grenzen
- Kein erzwungener Wizard (Onboarding bleibt überspringbar, wie heute)
- Keine neuen Config-Keys, keine Änderungen an Guardrail-Logik

→ *Aufwand: Klein* (JS-Daten + 1 Verdrahtung; hängt funktional an 2c).

---

## Empfohlene Umsetzungsreihenfolge (Abhängigkeiten berücksichtigt)

| Phase | Inhalt | Begründung |
|---|---|---|
| **P1** | `build-all.ps1` (Teil 1) | Löst die offene Release-Frage sofort; ohne Build kein Test der anderen Teile |
| **P2** | 2c Effektive-Sicherheitslage-Panel | Read-only, risikofrei; 2e hängt daran |
| **P3** | 2e Onboarding-Erweiterung | Setzt auf P2 auf, klein |
| **P4** | 2d HIL-Ablehnungs-Schleife (Stufe 2+3) | Nutzt Clarify + LoopGuard; unabhängig von P1–P3 machbar |
| **P5** | 2b Live-Modus-Konzept | Braucht UI-Toggle + Audit; bewusst nach den Sicherheits-Sichtbarkeiten |
| **P6** | 2a Komprimierungs-Nebenlogik (A1+A4) | Letztens, weil Wirkung erst mit `id_slot`-Messung aus LM-Studio-Log bewertbar ist (offener Verify-Punkt aus Diff-A-Lauf) |

## Offene Verifikationspunkte (vor Umsetzung je Phase)
1. **LM Studio `id_slot`-Annahme** — Diff A Messlauf ausstehend (User-seitiger Build + 10–20 Turns Debug-Log). Blockiert nur P6/A2, nicht P1–P5.
2. **`HERMES_SIGNING_KEY` Verfügbarkeit** auf dem Build-Rechner — build-all bricht sonst bei Schritt 5 ab (bewusst).
3. **Docker-Daemon** für Linux-Teil — Skip-Pfad definieren (oben geschehen).
4. **LoopGuard-Ablehnungs-Signatur**: exakter String aus `helpers.rs:515` als Signaturquelle in Stufe 2 — bei Umsetzung gegen Tests prüfen, dass keine Falsch-Treffer mit anderen Err-Texten.

---
*Änderungshistorie dieser Datei:*
- v1 (2026-12-05): Erstfassung nach Code-Verifikation aller Teilpläne (Build-all, 2a–2e), Ist-Bestandstabelle, Reihenfolge P1–P6.