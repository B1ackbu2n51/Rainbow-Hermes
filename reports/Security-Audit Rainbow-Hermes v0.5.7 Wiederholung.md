# Wiederholung des Audits: Rainbow-Hermes v0.5.7

Statische Code-Review der Trust Boundaries, Abgleich mit dem Audit zu v0.4.4 · Stand: 08.12.2026

## Version

Ich habe das Tag-Archiv `v0.5.7` direkt von GitHub geladen. `Cargo.toml` steht auf 0.5.7, der CHANGELOG-Eintrag ist vom heutigen Tag. Der Versionsabgleich ist diesmal sauber.

Gegenüber 0.4.4 sind `approval.rs`, `guardrails.rs`, `sandbox.rs` und `gateway_server/state.rs` stark verändert. `mcp_security.rs`, `memory_api.rs` und das Plugin-`runtime.rs` sind byte-identisch. Die Methode ist dieselbe wie zuvor: statische Review, nichts kompiliert oder ausgeführt.

## Status der alten Findings

| ID | Status in v0.5.7 |
| --- | --- |
| F1 Workspace-`AGENTS.md` roh im Prompt | **Teilweise behoben**: `terminal.cwd`-Dateien laufen jetzt durch `sanitize_memory_prompt_block`. Profil-/Home-`AGENTS.md` und `AGENTS.<os>.md` werden weiter roh eingebettet (`prompt.rs` ca. 257–293). Der Shield ist heuristisch, keine harte Grenze. |
| F2 Smart-Modus fragt nur bei "Dangerous" | **Offen** (`needs_prompt = risk == Dangerous && !allowlisted`, unverändert) |
| F3 Lexikalische Pfadsperre | **Offen**, durch N1 jetzt gravierender |
| F4 `/proc` lesbar, kein PID-Namespace | **Offen**, kein `PR_SET_DUMPABLE` |
| F5 `/tmp` RW plus `AF_UNIX` | **Offen** |
| F6 Race beim `loopback.token` | **Offen** (`fs::write`, dann `chmod`) |
| F7 Default-Header `X-Forwarded-User` | **Offen** |
| F8 Token in der URL | **Offen** (`/api/remote/*` weiter in der Liste) |
| F9 Audit-Scope veraltet | **Offen** (`wasm_runtime` steht weiter drin) |
| F10 `classify_risk` fail-open | **Behoben**: Default ist jetzt `Mutating` |

## Neue Findings

### N1 (Hoch): Live-PC-Lease öffnet den Host für bis zu 12 Stunden

Das Limit wurde von 120 auf **720 Minuten** angehoben. Bei aktiver Lease setzt der Dispatch `sandbox_mode` auf `"unrestricted"` (`tool_dispatch/mod.rs`, ca. 457). Außerdem entfällt unter Windows der pauschale Manual-Floor, sodass nur noch der eingestellte Modus gilt (im Standard also Smart, siehe F2). Es bleiben `blocked_paths`, die Destruktiv-Regex und `redact_secrets`. Das sind genau die lexikalischen Prüfungen aus F2 und F3.

Damit ist während einer Lease die Umgehung aus F3 (`cat ~/.s\sh/id_rsa`, Globs, Variablen-Indirektion) direkt ausnutzbar, auf allen Plattformen. Ob die Lease unter Linux wirklich ohne Landlock/bwrap läuft, habe ich anhand des Dispatch-Codes und des CHANGELOG abgeleitet, nicht getestet. Ein Prompt-Injection-Treffer in dieser Zeit wäre damit ein Host-Kompromiss mit Zugriff auf Zugangsdaten.

**Empfehlung:** Lease standardmäßig kurz halten (z. B. 30 Minuten) und für 12 Stunden eine zusätzliche Bestätigung verlangen. Bei aktiver Lease sollten Shell-Befehle immer manuell freigegeben werden müssen. Außerdem sollte der Pfad-Check die Shell-Expansion auflösen (F3).

### N2 (Niedrig bis Mittel): "Menschliche Bestätigung" ist ein selbst gesetztes Flag

`POST /api/sessions/{id}/live-lease` prüft nur `body["human_confirmed"] == true`. Das setzt der Aufrufer selbst, und jeder Token-Inhaber kann die Lease damit auslösen. Zwei Ungenauigkeiten kommen dazu:

- Der Doc-Kommentar des Handlers sagt noch "max. 30 Min.".
- Der Audit-Eintrag schreibt "Manual-Approval-Floor aktiv", obwohl v0.5.5 diesen Floor unter Lease aufhebt. Das Audit-Log ist damit irreführend.

### N3 (Niedrig): Vorhersehbares Scratch-Verzeichnis

`hermes_scratch_dirs()` erlaubt im Projekt-Modus Lese- und Schreibzugriff auf `<temp>/rusty-hermes-scratch`. Unter Linux ist das `/tmp/rusty-hermes-scratch` im gemeinsamen Temp-Verzeichnis. Ein anderer lokaler Nutzer kann es vorab anlegen, auch als Symlink. Der Code kanonisiert den Pfad und erlaubt dann das Ziel. Abhilfe: pro Nutzer ein Verzeichnis mit `0700` anlegen und den Eigentümer prüfen.

### N4 (Info): Build-/Script-Presets

`allow_workspace_builds` und `allow_workspace_scripts` sind per Default aus, was gut ist. Wenn aktiviert, laufen `cargo build`, `npm test` oder `pytest` ohne Rückfrage. Das führt Code aus dem Repo aus (`build.rs`, npm-Skripte, `conftest.py`). Die Flag-Filterung ist sorgfältig, aber für fremde Repos sollte das Preset aus bleiben.

## Priorisierung

1. N1 zusammen mit F2 und F3: Lease begrenzen, Freigabe unter Lease erzwingen und den Pfad-Check nach Shell-Expansion durchführen.
2. F1 ganz schließen: Profil-/Home-`AGENTS.md` ebenfalls sanitizen.
3. F4 über `PR_SET_DUMPABLE=0` und bwrap als Standard, F6 und N3 über sichere Datei- und Verzeichnis-Erstellung.
4. F7 und F9 sowie die Audit-Texte aus N2 korrigieren.

## Grenzen

Nicht neu geprüft habe ich den MCP-Client, `bridge_shim.py` und die Plugin-Audit-Hooks. Von den nachweislich unveränderten Dateien abgesehen habe ich dort nichts verglichen. Offen bleiben außerdem das `unsafe`-Review, die Update-Signaturkette, die Desktop-UI und das Dependency-Audit.
