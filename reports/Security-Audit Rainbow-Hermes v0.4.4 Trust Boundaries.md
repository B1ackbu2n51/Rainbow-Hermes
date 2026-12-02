# Security-Audit Rainbow-Hermes v0.4.4: Trust Boundaries

Statische Code-Review der kritischen Trust Boundaries (Shell, Sandbox, MCP, Plugins, Memory, Gateway) · Stand: 02.12.2026

## Stand und Grenzen der Prüfung

- **Version:** Das hochgeladene ZIP ist ein `main`-Snapshot. Es meldet sich intern als **0.4.4**: `Cargo.toml` steht auf `0.4.4`, der CHANGELOG-Eintrag ist vom 2026-12-02. Den Abgleich mit dem Tag `v0.4.4` auf GitHub konnte ich nicht machen, weil GitHub automatisierte Zugriffe sperrt und die Suche das Repo nicht fand. Ob das ZIP exakt dem Tag entspricht, ist damit **nicht verifiziert**. Das lässt sich mit `git diff v0.4.4` gegen einen Checkout prüfen.
- **Methode:** Statische Code-Review der Trust Boundaries (rund 25 von etwa 300.000 Zeilen Rust, siehe Abdeckung unten). Es stand kein Rust-Toolchain zur Verfügung, also wurde nichts kompiliert, keine Tests ausgeführt und keine Exploits nachgestellt. Die Behauptungen aus CHANGELOG und SECURITY.md ("5.726 Tests", "ALL GATES PASSED") wurden nicht nachgeprüft.
- **Gewichtung:** Alle Findings sind aus dem Code abgeleitet. Wo das Verhalten vom Kernel oder von der Konfiguration abhängt, steht es dabei.

## Gesamtbild

Das Projekt ist für diese Art Software außergewöhnlich sorgfältig gehärtet, und die drei Audit-Zyklen sind im Code nachvollziehbar. Die Schwachstellen liegen nicht in den einzelnen Härtungen, sondern in den **Übergängen zwischen den Schichten**. Der wichtigste Punkt: Im Standardmodus ist die Sandbox die einzige harte Grenze. Davor sitzt nur eine Regex-Blacklist, und eine ungeprüfte Textquelle landet direkt im System-Prompt.

| ID | Schwere | Bereich | Kurzbeschreibung |
| --- | --- | --- | --- |
| F1 | **Hoch** | Memory / Prompt | Workspace-`AGENTS.md`/`CLAUDE.md` gehen ungefiltert in den System-Prompt |
| F2 | **Hoch** (Design) | Shell / Approval | Im Smart-Modus fragt nur die Regex-Klasse "Dangerous" nach |
| F3 | Mittel (macOS: Hoch) | Shell / Guardrails | Pfadsperre ist rein lexikalisch und umgehbar |
| F4 | Mittel | Sandbox (Linux `os`) | `/proc` lesbar, kein PID-Namespace: Gateway-Umgebung leakbar |
| F5 | Niedrig bis Mittel | Sandbox (Linux `os`) | `/tmp` beschreibbar plus `AF_UNIX` erlaubt |
| F6 | Niedrig | Gateway | `loopback.token` wird mit Race-Fenster geschrieben |
| F7 | Niedrig | Gateway | `self_hosted`: Default-Header wirkt auch unkonfiguriert |
| F8 | Niedrig | Gateway | Token in der URL bei mehreren Endpunkten |
| F9 | Info | Prozess | Audit-Scope-Dokument beschreibt nicht existierenden Code |
| F10 | Info | Approval | `classify_risk` fällt bei unbekannten Tools auf "Safe" |

## Findings

### F1 (Hoch): Workspace-Anweisungsdateien sind ein ungefilterter Prompt-Injection-Kanal

In `hermes-agent/src/prompt.rs` (ca. Zeile 308–319) werden `AGENTS.md`, `AGENTS.<os>.md` und `CLAUDE.md` aus dem Arbeitsverzeichnis (`terminal.cwd`) bis 8 KiB **roh** als "Projekt-Kontext" an den System-Prompt angehängt. Dabei wird nur `filter_markdown_for_os` angewendet. Dagegen laufen `MEMORY.md` und `USER.md` durch `sanitize_memory_prompt_block`, das Unicode-Tricks entfernt, Injektionszeilen unter Quarantäne stellt und den Block als "untrusted" markiert. Für die Workspace-Dateien gibt es das nicht, und eine Vertrauensabfrage für neue Workspaces wurde nicht gefunden.

**Folge:** Ein geklontes fremdes Repo oder eine heruntergeladene Datei mit präpariertem `AGENTS.md` bekommt Anweisungsrang im System-Prompt. Der Agent kann diese Dateien zudem selbst schreiben (`fs_write` gilt als "Mutating", siehe F2), was Persistenz über Sessions hinweg bedeutet. Das ist genau das Szenario, vor dem SECURITY.md im Hochsicherheits-Abschnitt indirekt warnt, aber der Code schützt hier nicht.

**Empfehlung:** Workspace-Anweisungsdateien wie untrusted behandeln (Shield plus Markierung) oder beim ersten Laden pro Workspace per Hash-Pinning bestätigen lassen. Änderungen an diesen Dateien durch den Agenten sollten immer eine Freigabe erfordern.

### F2 (Hoch, Designschwäche): Smart-Modus bedeutet praktisch nur Blacklist

In `tool_dispatch/mod.rs` (ca. Zeile 641–662) gilt im Smart-Modus: `needs_prompt = risk == Dangerous && !allowlisted`. Alles, was nicht per Regex als "Dangerous" erkannt wird, läuft **ohne Rückfrage**. Das umfasst beliebige Shell-Befehle (z. B. `python3 x.py`, `npm install`, `curl` mit Daten), `fs_write`, `patch`, `memory`-Schreibzugriffe, `delegate_task`, `browser_exec` und alle `mcp__*`-Tools. Auf Linux und macOS gibt es keinen erhöhten Approval-Floor für die Shell. Den gibt es nur unter Windows und für Remote-Backends.

SECURITY.md räumt selbst ein, dass die Regex-Liste "defense-in-depth, not a sandbox" ist. Die Konsequenz: Zusammen mit F1 (oder jeder anderen Injektion über Web, E-Mail oder MCP) reicht ein einziger Modell-Fehltritt für Ausführung **ohne Mensch in der Schleife**. Der Stage-2-Shield und Prompt Guard sind probabilistische Filter und keine harten Grenzen. Ab diesem Punkt zählt nur noch die Sandbox (F3 bis F5).

**Empfehlung:** Im Standardprofil mindestens Netzwerk-fähige oder interpretierende Shell-Befehle sowie Schreibzugriffe auf Anweisungsdateien freigabepflichtig machen. Alternativ `smart` nur zusammen mit einem erzwungenen OS-Sandbox-Backend zulassen.

### F3 (Mittel, auf macOS Hoch): Pfadsperre arbeitet lexikalisch auf dem Roh-String

`command_blocked_path_reason` (guardrails.rs) tokenisiert den Befehl und vergleicht Tokens mit `blocked_paths`. Die Shell-Auflösung fehlt:

- Backslash-Escapes wie `cat ~/.s\sh/id_rsa` ergeben in bash `.ssh`, im Token aber `.s\sh`, das nicht matcht.
- Globs und Zeichenklassen wie `~/.ss[h]/…` oder `~/.ss?/…` matchen die Muster nicht.
- Variablen-Indirektion (`d=.ssh; … ~/$d/…`) wird nicht aufgelöst.

`normalize_shell_obfuscation` läuft nur für die Destruktiv-Regex, nicht für den Pfad-Check. Außerdem stuft `check_read_only` `cat ~/.s\sh/id_rsa` als "Safe" ein, weil `\` nicht in der Metazeichen-Liste steht.

**Wirkung:** Unter Linux fängt Landlock das ab, weil `/home` nicht im Read-Set liegt. Unter **macOS** wurde in `sandbox.rs` keine OS-spezifische Isolation gefunden (kein Treffer für `sandbox-exec`/Seatbelt), und SECURITY.md führt auch keine auf. Dort bleibt dann nur der lexikalische Check. Die Umgehung wurde nicht ausgeführt.

**Empfehlung:** Den Pfad-Check nach Shell-Expansion durchführen (oder besser ganz auf Kernel-Isolation setzen) und für macOS eine Seatbelt-Sandbox ergänzen. Mindestens sollte die Dokumentation macOS klar als "keine Isolation" ausweisen.

### F4 (Mittel): Linux-`os`-Sandbox kann die Gateway-Umgebung über `/proc` lesen

`MINIMAL_LINUX_LANDLOCK_RO_PATHS` (sandbox.rs, ca. Zeile 434) enthält `/proc` und `/sys` lesbar, und beim `os`-Backend gibt es keinen PID-Namespace. Ein sandboxed Prozess unter derselben UID kann damit `/proc/<gateway-pid>/environ` lesen. Dort können `HERMES_GATEWAY_TOKEN`, `HERMES_MASTER_KEY` und Provider-API-Keys stehen, falls sie per Umgebungsvariable gesetzt wurden. Dagegen steht nur die Credential-Regex, die sich per Glob umgehen lässt. Der `bwrap`-Pfad ist nicht betroffen (`--unshare-all` plus eigenes `--proc`). Das Linux-Verhalten bei `environ` ist Standard, aber hier nicht getestet.

**Empfehlung:** Gateway beim Start auf `PR_SET_DUMPABLE=0` setzen. Das macht `/proc/<pid>/environ` für Fremdprozesse unlesbar. Zusätzlich sollte `bwrap` als Standard gelten, wenn es verfügbar ist. Plugins machen das bereits über `resolve_auto_plugin_sandbox_backend`.

### F5 (Niedrig bis Mittel, Hypothese): `/tmp` plus `AF_UNIX`

Landlock gewährt RW auf `/tmp` und `/var/tmp`, und der Seccomp-Filter lässt `AF_UNIX` bewusst zu. Unix-Sockets anderer Prozesse in `/tmp` (typisch `/tmp/.X11-unix/X0` auf X11-Sitzungen, teils ssh-agent-Sockets) wären damit erreichbar. Bei einer X11-Sitzung wäre das ein Sandbox-Escape-Pfad (Tastatur- und Bildschirmzugriff). Nicht verifiziert. Bitte auf einer X11-Maschine kurz testen. Abhilfe: pro Sandbox ein privates Temp-Verzeichnis statt des gemeinsamen `/tmp`.

### F6 (Niedrig): `loopback.token` mit Race-Fenster

`write_loopback_token_file` (state.rs) ruft `std::fs::write` auf und setzt erst danach `0o600`. Zwischen Erstellung und `chmod` ist die Datei mit der Standard-Umask lesbar, und ein vorab angelegter Symlink würde befolgt. Unter Windows gibt es gar keine ACL. Die Datei steht zwar in `DEFAULT_BLOCKED_PATHS`, aber das ist der Schutz vor dem Agenten, nicht vor anderen lokalen Nutzern. Abhilfe: `OpenOptions` mit `mode(0o600)` und `create_new`, dann atomar umbenennen.

### F7 (Niedrig): `self_hosted` ohne konfigurierten Header

In `token_gate` wird bei nicht gesetztem `gateway.trusted_proxy_header` stillschweigend `X-Forwarded-User` verwendet. Im Modus `self_hosted` authentifiziert dann **jeder Loopback-Peer** mit einem beliebigen Wert in diesem Header, auch wenn ein Token konfiguriert ist. Wer `self_hosted` plus Token wählt und annimmt, das Token werde erzwungen, liegt falsch. Außerdem erscheinen hinter einem lokalen Reverse-Proxy alle Clients als Loopback. Abhilfe: Ohne explizit gesetzten Header diesen Pfad deaktivieren.

### F8 (Niedrig): Token in der URL

`path_allows_query_token` erlaubt `?token=` unter anderem für `/api/remote/installer.cmd`, `/api/remote/session` und mehrere WebSocket-Pfade. Das landet in Logs und Browser-Verlauf. Die `Referrer-Policy: no-referrer` wird nur bei erfolgreicher Antwort gesetzt. Für WebSockets ist das üblich, für die `/api/remote/*`-Endpunkte sollte ein Header genügen.

### F9 (Info): Audit-Scope ist veraltet

`reports/verification/external-audit-scope.md` verweist auf `wasm_runtime.rs`, `native_registry.rs`, `manager.rs`, `hermes-tools/src/terminal.rs` und `hermes-tools/src/mcp.rs` samt WASM-Sandbox-Invarianten. Diese Dateien existieren in v0.4.4 nicht. Das Plugin-System ist eine Python-Bridge (`hermes-plugins/src/{bridge,runtime,manifest}.rs`, `python/bridge_shim.py`). Wer sich nach diesem Dokument richtet, prüft die falsche Angriffsfläche.

### F10 (Info): Fail-open-Default in `classify_risk`

Unbekannte Tool-Namen fallen auf `RiskLevel::Safe`. Es konnten nur 27 Tools aus den Schema-Dateien extrahiert werden. Davon fallen sechs durch (`clarify`, `fs_list`, `git_status`, `skill_view`, `skills_list`, `todo_list`), alle harmlos. Der Default sollte trotzdem `Mutating` sein, damit künftig hinzugefügte Tools nicht automatisch freigegeben sind.

## Positive Beobachtungen

- **Gateway-Auth:** Konstantzeit-Vergleich über SHA-256-Digests, Fail-closed bei nicht entschlüsselbaren Secrets, DNS-Rebinding- und Origin-Checks (`null`-Origin abgelehnt, Port-Handling korrekt), `/api/mcp/serve` verlangt immer Auth.
- **Sandbox:** Least-Privilege-Mounts statt `--ro-bind / /`, Seccomp-Filter, fail-closed Spawn-Pfade.
- **Config-Schutz:** HTTP/WS-Config-Blocklist für `security.*`, `permissions.sandbox_*`, `mcp.*` und `plugins.*`.
- **MCP-Server:** `read_only` standardmäßig an und Secret-Redaction durchgängig.

## Nicht oder nur oberflächlich geprüft

- **MCP-Client:** Nur Defaults und die Allowlist-Struktur überflogen. `mcp.rs` (2.872 Zeilen) und die DNS-Pinning-Logik sind nicht im Detail geprüft.
- **Plugins:** Nur die Backend-Auswahl gelesen, nicht `bridge_shim.py` und die Audit-Hook-Umgehungsmöglichkeiten. Die In-Process-Guards sind laut Doku Defense-in-Depth, die echte Grenze ist die OS-Sandbox.
- **Rest:** Windows-Restricted-Token- und `unsafe`-Code (495 Einträge), die Update- und Installer-Signaturkette (nur SECURITY.md gelesen), Desktop-UI/CSP, Plattform-Adapter, Abhängigkeits-Audit (`cargo audit`).

## Empfohlene Reihenfolge

1. F1 und F2 gemeinsam angehen (Vertrauensgrenze für Anweisungsdateien plus Approval-Floor).
2. F4 über `PR_SET_DUMPABLE=0` und bwrap-Default.
3. macOS-Isolation (F3) klären oder dokumentieren.
4. F6, F7 und F9 sind kleine Korrekturen.
