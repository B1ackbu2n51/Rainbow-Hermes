# Unabhängiger Security-Audit – Rainbow Hermes v0.4.2

**Prüfgegenstand:** [Rainbow Hermes](https://github.com/B1ackbu2n51/Rainbow-Hermes)  
**Prüfgrundlage:** Vom Nutzer bereitgestelltes Repository-Archiv `Rainbow-Hermes-main.zip`  
**Audit-Typ:** Statische, quellcodebasierte Sicherheitsprüfung  
**Prüfdatum:** 02.12.2026

> **Wichtiger Hinweis:** Dieser Bericht dokumentiert eine statische Quellcodeprüfung des bereitgestellten v0.4.2-Snapshots. Er ist keine zertifizierte Sicherheitsprüfung und ersetzt keine dynamischen Penetrationstests, Build-Verifikation oder unabhängige Prüfung der Release-Binärdateien.

## 1. Management Summary

Die Sicherheitsarchitektur von Rainbow Hermes ist erkennbar durchdacht. Die Implementierung weist jedoch mehrere Lücken zwischen konfigurierter Sicherheitsrichtlinie und tatsächlicher Betriebssystemdurchsetzung auf.

Besonders kritisch sind die MCP- und Plugin-Grenzen, die Windows-Prozessisolierung sowie die vollständige Durchsetzung von Netzwerk- und Ressourcenlimits.

**Vorläufiges Gesamturteil: Nicht freigabereif für den Einsatz mit nicht vertrauenswürdigem Fremdcode oder sensiblen Hostdaten.**

## 2. Prüfplan und Trust Boundaries

| Trust Boundary | Prüfschwerpunkt |
|---|---|
| Shell-Ausführung | Command Injection, Argumente, Umgebungsvariablen, Prozessrechte |
| Sandbox | Isolation, Fail-Closed, Race Conditions, Dateisystem und Netzwerk |
| MCP | Authentifizierung, Tool-Rechte, Datenabfluss, Client-Isolation |
| Plugin-System | Fremdcode, Capability-Modell, Sandbox-Ausbruch |
| Memory | Prompt Injection, Profiltrennung, Manipulation persistierter Daten |
| Gateway | Authentifizierung, SSRF, WebSocket, HTTP/RPC, Zugriffskontrolle |

Zusätzlich wurden mögliche Angriffsketten zwischen den Komponenten betrachtet.

## 3. Findings – technische Einzelprüfung

### RH-A01 – MCP-HTTP: SSRF durch unvollständige DNS-Prüfung

**Schweregrad:** Hoch – P1/P2, abhängig vom Bedrohungsmodell  
**Betroffene Datei:** `crates/hermes-gateway/src/mcp.rs`  
**Fundstellen:**
- Zeilen 1028–1067: `validate_mcp_http_url`
- Zeilen 814–851: `probe_url`
- Zeilen 1070–1108: HTTP-Client und Authentifizierungsheader

**Feststellung:**

Die URL-Prüfung blockiert bestimmte bekannte Metadata-IP-Adressen und Metadata-Hostnamen. Sie prüft jedoch nicht sämtliche IP-Adressen, die ein beliebiger Hostname tatsächlich auflösen kann.

Ein Hostname wird nicht anhand aller aufgelösten Adressen auf private, Loopback- oder Link-Local-Adressen geprüft.

Zusätzlich gibt es zwei getrennte Verbindungswege:

1. `probe_url` löst DNS auf und prüft die TCP-Erreichbarkeit.
2. `reqwest` löst den Hostnamen für die eigentliche MCP-Anfrage erneut auf.

Es gibt keine erkennbare verbindliche DNS-Pinning-Verknüpfung zwischen diesen Schritten.

**Mögliches Angriffsszenario:**

Ein manipulierter MCP-Server-Eintrag verwendet einen Hostnamen, dessen DNS-Antwort auf einen internen Dienst oder eine Cloud-Metadata-Adresse zeigt. Damit kann die Anwendung möglicherweise interne HTTP-Endpunkte erreichen, obwohl bestimmte direkte Metadata-Adressen blockiert werden.

**Empfohlene Behebung:**

- Alle DNS-Antworten vor Verbindungsaufbau validieren.
- Loopback, RFC1918, Link-Local, ULA und Metadata-Adressen standardmäßig ablehnen.
- DNS-Auflösung und tatsächliche Verbindung durch IP-Pinning zusammenführen.
- Redirects deaktivieren.
- Explizite Ausnahmen für vertrauenswürdige interne MCP-Dienste separat konfigurieren.

### RH-A02 – Windows: Job-Object-Zuweisung ist nicht durchgehend Fail-Closed

**Schweregrad:** Hoch – P1  
**Betroffene Dateien:**
- `crates/hermes-tools/src/sandbox.rs`
- `crates/hermes-tools/src/lib.rs`
- `crates/hermes-plugins/src/runtime.rs`
- `crates/hermes-gateway/src/mcp.rs`

**Feststellung:**

Im Windows-Restricted-Token-Pfad wird der Kindprozess zunächst suspendiert und vor dem Fortsetzen einem Job Object zugewiesen. Das ist eine sinnvolle Maßnahme.

Allerdings ist die Erstellung des Job Objects optional:

```rust
let job_guard = ChildJobGuard::new(limits);
```

Wenn die Erstellung fehlschlägt, wird der Prozess trotzdem fortgesetzt.

Im normalen Windows-Ausführungspfad wird außerdem das Ergebnis der Zuweisung ignoriert:

```rust
let _ = g.assign_pid(pid);
```

Auch im Plugin- und MCP-Pfad werden die entsprechenden Ergebnisse nicht konsequent geprüft.

**Sicherheitsauswirkung:**

Wenn die Job-Object-Erstellung oder die Prozesszuweisung scheitert, können insbesondere folgende Schutzmaßnahmen entfallen:

- `KILL_ON_JOB_CLOSE`
- Prozessanzahlbegrenzung
- konfigurierte Speicherbegrenzung
- Beendigung von Kindprozessen über das Job Object

Der Restricted Token selbst bleibt davon unberührt. Es handelt sich also nicht automatisch um einen vollständigen Sandbox-Ausbruch, sondern um eine Lücke bei der Prozess- und Ressourcenbegrenzung.

**Empfohlene Behebung:**

1. Job Object erstellen.
2. Fehler sofort behandeln.
3. Kindprozess suspendiert starten.
4. Zuweisung prüfen.
5. Bei Fehler Prozess beenden.
6. Erst danach den Prozess fortsetzen.

Dasselbe Prinzip sollte für Plugins und MCP-Prozesse gelten.

### RH-A03 – Plugin-Sandbox: PEP 578 ist keine Sicherheits-Sandbox

**Schweregrad:** Hoch – P1  
**Betroffene Dateien:**
- `crates/hermes-plugins/python/bridge_shim.py`
- `crates/hermes-plugins/src/runtime.rs`

Der Python-Shim installiert seinen Schutz über:

```python
sys.addaudithook(_audit_hook)
```

Der Hook kontrolliert unter anderem Dateiöffnungen, Schreibzugriffe, Netzwerkoperationen, Subprocess-Aufrufe und Zugriffe auf bestimmte Host-Dateien.

Das ist als zusätzliche Schutzschicht sinnvoll.

**Grundlegendes Problem:** Python dokumentiert ausdrücklich, dass `sys.addaudithook()` nicht für die Implementierung einer Sandbox geeignet ist. Bösartiger Code kann Python-seitig installierte Hooks umgehen. Native Erweiterungen und `ctypes` sind dabei besonders relevant.

Der Hook wird innerhalb des laufenden Interpreters installiert. Er ist keine eigenständige Betriebssystem-Sicherheitsgrenze.

**Betriebssystemvergleich:**

| Schutz | Linux OS | Windows OS |
|---|---|---|
| Python Audit Hook | Ja | Ja |
| Landlock-Dateisystemschutz | Ja | Nein |
| TCP-Sperre | ABI abhängig | Nein |
| Job Object | Nein | Ja |
| Vollständige Netzwerk-Namespace-Isolation | Nein | Nein |
| Vollständige Dateisystem-Namespace-Isolation | Nein | Nein |

Die Linux-Landlock-Integration bietet zusätzlichen Schutz, ist aber nicht mit vollständiger Containerisolation gleichzusetzen.

Auf Windows existiert im normalen OS-Backend keine vollständige Dateisystem- oder Netzwerk-Namespace-Isolation. Das Plugin läuft grundsätzlich weiterhin unter derselben Benutzeridentität wie der Host.

Der Strict-Modus lehnt dieses Backend zwar ab, der Standardmodus erlaubt es aber.

**Empfohlene Behebung:**

1. Unbekannte Plugins standardmäßig in Docker, WSL-bwrap oder einer dedizierten VM ausführen.
2. Python Audit Hooks nur als zusätzliche Telemetrie- und Schutzschicht betrachten.
3. Native Erweiterungen bei nicht vertrauenswürdigen Plugins einschränken.
4. Plugin-Prozesse auf Betriebssystemebene isolieren.
5. Netzwerk- und Dateisystemrechte unabhängig von Python durchsetzen.

### RH-A04 – MCP-Stdio: Netzwerk- und Sandbox-Konfiguration wird nicht durchgesetzt

**Schweregrad:** Hoch – P1  
**Betroffene Dateien:**
- `crates/hermes-gateway/src/mcp.rs`
- `crates/hermes-gateway/src/mcp_security.rs`

Die MCP-Sicherheitspolitik enthält folgende Konfigurationsmöglichkeiten:

- `mcp.sandbox_backend`
- `mcp.allow_network`
- `mcp.allowlist_mode`
- `mcp.command_allowlist`

In `McpSecurityPolicy::from_configs_and_env()` wird beispielsweise `mcp.allow_network=false` im Strict-Profil eingelesen.

Allerdings konnte ich keine entsprechende Durchsetzung dieser Netzwerkpolicy beim tatsächlichen Stdio-Prozessstart feststellen.

Die Funktion `build_stdio_command()` führt im Wesentlichen Folgendes aus:

- Programm starten.
- Prozessgruppe konfigurieren.
- `RLIMIT_AS` setzen.
- Sensible Umgebungsvariablen entfernen.
- Standard-Ein- und Ausgabekanäle konfigurieren.

Eine Anwendung von `mcp.sandbox_backend` oder eine Netzwerkisolation über `configure_unix_custom_sandbox()` findet dort nicht statt.

**Konsequenz:**

Ein explizit erlaubter MCP-Prozess kann trotz `mcp.allow_network=false` grundsätzlich Netzwerkverbindungen aufbauen.

Das betrifft insbesondere den Schutz gegen Datenexfiltration. Ein MCP-Server, der Zugriff auf sensible Daten besitzt, kann diese möglicherweise über Netzwerkverbindungen nach außen übertragen.

Das Problem wird besonders relevant, wenn ein Administrator den Strict-Modus aktiviert und davon ausgeht, dass MCP-Prozesse ebenfalls netzwerkisoliert sind.

**Empfohlene Behebung:**

- MCP-Stdio-Prozesse müssen dieselbe zentrale Sandbox-Policy verwenden wie andere ausführbare Prozesse.
- `allow_network=false` muss auf Betriebssystemebene durchgesetzt werden.
- Im Strict-Profil muss die Anwendung bei fehlender Isolation den MCP-Prozessstart verweigern.
- Netzwerk- und Dateisystemrechte müssen getrennt geprüft werden.

**Freigabehinweis:** Nicht vertrauenswürdige MCP-Server sollten bis zur Behebung nicht freigegeben werden.

### RH-A05 – Linux: Ressourcenbegrenzung ist unvollständig

**Schweregrad:** Mittel – P2  
**Betroffene Dateien:**
- `crates/hermes-tools/src/sandbox.rs`
- `crates/hermes-plugins/src/runtime.rs`
- `crates/hermes-gateway/src/mcp.rs`

Die Linux-Implementierung verwendet unter anderem:

```rust
libc::setpgid(0, 0);
libc::setrlimit(libc::RLIMIT_AS, &lim);
```

Dabei werden die Rückgabewerte ignoriert. Wenn das Setzen des Ressourcenlimits scheitert, wird der Prozess trotzdem gestartet.

Ein weiteres Problem: `SandboxLimits` besitzt ein Feld `max_processes`. Dieses Limit wird im Windows-Job-Object umgesetzt und bei Container-Backends konfiguriert. In der nativen Unix-Implementierung wird es dagegen nicht entsprechend durchgesetzt.

Die Unix-Implementierung verwendet lediglich Prozessgruppen und Speicherbegrenzungen.

Zusätzlich enthält die Python-Sandbox eine Liste blockierter Subprocess-Ereignisse. `os.fork` und `os.forkpty` sind darin nicht enthalten.

Ein Plugin kann daher versuchen, die vorgesehene Subprocess-Beschränkung über andere Prozessstartmechanismen zu umgehen.

**Mögliche Auswirkungen:**

- Prozess-Fork-Bomb.
- Ressourcenerschöpfung.
- Gateway-Instabilität.
- Verwaiste Kindprozesse.
- Beeinträchtigung anderer Profile.

**Empfohlene Behebung:**

- `setpgid()` und `setrlimit()` auf Fehler prüfen.
- Fehler bei verpflichtenden Limits müssen den Prozessstart verhindern.
- Prozesslimits durch cgroups oder eine vergleichbare Betriebssystemmechanik umsetzen.
- Fork- und Forkpty-Verhalten berücksichtigen.
- Ressourcenlimits für Plugins, MCP und Shell zentral vereinheitlichen.

Zusätzlicher Punkt: `runtime.rs` nimmt unter Linux `/dev` vollständig in die schreibbare Landlock-Pfadliste auf. Das ist eine unnötig breite Gerätefreigabe. Hier sollten nur tatsächlich benötigte Geräte und Schnittstellen zugelassen werden.

### RH-A06 – MCP-Command-Allowlist: Binärpfad wird nicht vertrauenswürdig geprüft

**Schweregrad:** Mittel – P2  
**Betroffene Datei:** `crates/hermes-gateway/src/mcp_security.rs`

Die Standard-Allowlist erlaubt unter anderem:

- `python`
- `node`
- `npm`
- `uvx`
- `docker`
- `podman`

Die Funktion `command_basename()` reduziert den übergebenen Befehl auf seinen Dateinamen. Anschließend prüft `is_command_allowed()` nur diesen Namen gegen die Allowlist.

Das bedeutet beispielsweise:

```text
/tmp/attacker/python
```

kann dieselbe Allowlist-Prüfung bestehen wie eine vertrauenswürdige Python-Installation.

Die Funktion `command_exists()` akzeptiert gleichzeitig einen existierenden absoluten Pfad.

Damit ist die Prüfung eine Namens-Allowlist, aber keine vertrauenswürdige Binär-Allowlist.

**Empfohlene Behebung:**

- Kanonische Binärpfade prüfen.
- Vertrauenswürdige Installationsverzeichnisse definieren.
- Binärdateien über Hashes oder Signaturen verifizieren.
- PATH-Manipulationen und austauschbare Executables berücksichtigen.
- Explizite benutzerdefinierte Binaries separat freigeben.

### RH-A07 – MCP-HTTP: DNS-Rebinding und private Netzwerkziele

**Schweregrad:** Mittel – P2

Ergänzend zu RH-A01 ist die fehlende vollständige IP-Prüfung besonders relevant.

`validate_mcp_http_url()` kontrolliert ausgewählte Metadata-Adressen, aber keine vollständige Liste privater und lokaler Zieladressen.

`probe_url()` löst die DNS-Adresse auf, prüft aber nicht, ob die erhaltenen IP-Adressen zu gesperrten Netzbereichen gehören.

Der spätere HTTP-Aufruf verwendet einen separaten DNS-Auflösungsvorgang.

Damit besteht ein möglicher DNS-Rebinding- beziehungsweise DNS-TOCTOU-Pfad.

**Empfohlene Behebung:** DNS-Auflösung, IP-Prüfung und tatsächliche Verbindung müssen eine gemeinsame Sicherheitsentscheidung bilden.

## 4. Bewertung der sechs geforderten Trust Boundaries

| Trust Boundary | Bewertung | Begründung |
|---|---|---|
| Shell-Ausführung | Bedingt ausreichend | Linux-Landlock und Windows Restricted Token sind gute Maßnahmen. Prozesslimits und Fehlerbehandlung bleiben lückenhaft. |
| Sandbox | Erheblicher Verbesserungsbedarf | Windows-Standardmodus und optionale Sandbox-Komponenten bieten keine durchgängige Isolation. |
| MCP | Erheblicher Verbesserungsbedarf | Stdio-Netzwerkpolicy wird nicht tatsächlich durchgesetzt. HTTP-DNS-Prüfung ist unvollständig. |
| Plugin-System | Erheblicher Verbesserungsbedarf | PEP 578 ist keine Sicherheits-Sandbox. Besonders Windows OS benötigt stärkere Isolation. |
| Memory | Gut, mit Restrisiken | Profilbezogene Pfadauflösung, Prompt-Sanitization und Secret-Redaktion sind sinnvoll implementiert. |
| Gateway | Gut, mit Prüfvorbehalt | Zentrale Authentifizierung, Loopback-Host-/Origin-Prüfungen und gesonderter MCP-Authentifizierungsschutz. |

### 4.1 Memory – positive Feststellungen

In `crates/hermes-agent/src/prompt.rs` wird `sanitize_memory_prompt_block()` eingesetzt.

Der Code:

- Entfernt ausgewählte unsichtbare Unicode- und BiDi-Zeichen.
- Erkennt bestimmte Prompt-Delimiter.
- Verwendet den Untrusted-Data-Shield.
- Redigiert erkannte Secrets.
- Kennzeichnet gespeicherte Inhalte ausdrücklich als nicht vertrauenswürdige Fakten.

Auch die Profiltrennung ist sinnvoll umgesetzt: Benannte Profile erhalten ihre eigenen `MEMORY.md`- und `USER.md`-Dateien, ohne stillen Rückfall auf das globale Gedächtnis.

In den untersuchten Pfaden wurde kein neuer bestätigter Cross-Profile-Leak gefunden. Das ist eine positive Feststellung, aber keine Garantie gegen sämtliche Prompt-Injection-Angriffe.

### 4.2 Gateway – positive Feststellungen

Besonders positiv:

- Zentrale `token_gate`-Middleware.
- Authentifizierung für `/api/mcp/serve` auch bei Loopback-Zugriffen.
- Host-Header-Prüfung.
- Origin-Prüfung.
- CSRF-Schutz.
- Fail-Closed-Verhalten bei fehlender Authentifizierung für externe Zugriffe.
- Gesonderte Freigabe privater MCP-Ressourcen.

Auch MCP selbst verwendet standardmäßig `read_only=true` und `expose_private_resources=false`.

Die Tool-Aufrufe werden gegen die tatsächlich freigegebenen Werkzeuge geprüft.

In den untersuchten Gateway- und MCP-Authentifizierungspfaden wurde kein offensichtlicher Authentifizierungs-Bypass identifiziert.

## 5. Versions- und Release-Identität

Es gibt eine Diskrepanz zwischen dem bereitgestellten Archiv und dem öffentlich sichtbaren GitHub-Stand.

| Quelle | Angezeigte Version |
|---|---:|
| Hochgeladenes ZIP – Cargo.toml | 0.4.2 |
| Hochgeladenes ZIP – Changelog | 0.4.2 |
| Öffentliches GitHub main – Cargo.toml | 0.4.1 |
| Öffentliches GitHub Releases – Latest | 0.4.0 |

Das bedeutet: Geprüft wurde der vom Nutzer gelieferte **0.4.2-Quellcode-Snapshot**. Dass dieser bereits als offizielles öffentliches GitHub-Release veröffentlicht wurde, konnte nicht bestätigt werden.

**SHA-256 des geprüften ZIP-Archivs:**

```text
cd7c34bf169646be243f1bc47fa7c7ea0a61c491b6b6ac993bcc7d36d6f0d9d5
```

## 6. Gesamturteil

**Ergebnis: Nicht freigabereif für den Einsatz mit nicht vertrauenswürdigem Fremdcode oder sensiblen Hostdaten.**

Die Sicherheitsarchitektur ist ernsthaft durchdacht. Die Implementierung hat aber noch mehrere Lücken zwischen konfigurierter Sicherheitsrichtlinie und tatsächlicher Betriebssystemdurchsetzung.

Besonders die MCP- und Plugin-Grenzen müssen vor einem Einsatz mit nicht vertrauenswürdigem Fremdcode verbessert werden.

### Einsatzempfehlung

| Einsatzszenario | Empfehlung |
|---|---|
| Lokale Entwicklung | Vertretbar |
| Kontrollierte Testumgebung | Vertretbar |
| Eigene vertrauenswürdige Plugins | Mit Einschränkungen |
| Fremde MCP-Server | Derzeit nicht empfehlen |
| Unbekannte Plugins | Derzeit nicht empfehlen |
| Autonome Shell-Ausführung mit sensiblen Hostdaten | Derzeit nicht empfehlen |
| Unternehmensbetrieb mit sensiblen Daten | Keine Freigabe |

## 7. Priorisierter Maßnahmenplan

| Priorität | Finding | Maßnahme |
|---|---|---|
| P0 | RH-A01 | MCP-Netzwerkisolation tatsächlich durchsetzen |
| P0 | RH-A03 | Plugin-Sandbox auf Betriebssystemebene erzwingen |
| P0 | RH-A02 | Windows Job-Object-Zuweisung fail-closed machen |
| P1 | RH-A04 | Linux-Prozess- und Ressourcenlimits vervollständigen |
| P1 | RH-A05 | MCP-HTTP-DNS-Prüfung und Pinning |
| P1 | RH-A06 | Vertrauenswürdige MCP-Binärpfade |
| P2 | Zusatz | `/dev`-Freigaben und weitere Sandbox-Grenzen härten |

## 8. Prüfgrenzen und Verifikationsstatus

Dieser Audit ist eine eigenständige statische Quellcodeprüfung des hochgeladenen v0.4.2-Snapshots.

**Tatsächlich durchgeführt:**

- Prüfung der relevanten Rust-Implementierungen.
- Prüfung des Python-Plugin-Shims.
- Verfolgung der Prozessstart- und Sandbox-Pfade.
- Abgleich zwischen Sicherheitskonfiguration und tatsächlicher Verwendung.
- Prüfung der Gateway-Authentifizierungslogik.
- Abgleich mit den dokumentierten Sicherheitsversprechen.
- Abgleich der öffentlichen Versionsinformationen.

**Nicht durchgeführt:**

- Vollständiger Build.
- Ausführung der Rust-Testsuite.
- Dynamische Exploitation.
- Windows-Laufzeittests.
- Live-Test gegen einen MCP-Server.
- Dependency-Audit mit einer aktuellen CVE-Datenbank.
- Prüfung der signierten Release-Binärdateien.

Die Rust-Toolchain (`cargo` und `rustc`) war in der Prüfungsumgebung nicht verfügbar. Deshalb sind die Findings quellcodebasiert bestätigt, aber nicht durch einen erfolgreichen Build oder eine dynamische Exploitation reproduziert.

## 9. Empfehlung für die nächste Entwicklungsphase

Empfohlen wird ein gezielter **Security-Remediation-Zyklus für v0.4.3**.

Die bestehenden Funktionen sollten erhalten bleiben. Jede Korrektur sollte einen eigenen Regressionstest und einen dokumentierten Nachweis erhalten.

Die erste Änderung sollte RH-A01 sein: Die MCP-Netzwerkpolicy muss tatsächlich im Prozessstart durchgesetzt werden. Anschließend sollten Plugin-Sandbox und Windows-Job-Object-Fehlerbehandlung folgen.

**Ziel:** Rainbow Hermes erst dann als sicherheitsgehärtet einstufen, wenn die sechs Trust Boundaries nicht nur dokumentiert, sondern durch reproduzierbare technische Tests nachweislich geschützt sind.

---

## 10. Quellen und Referenzen

- [Rainbow Hermes – Hauptrepository](https://github.com/B1ackbu2n51/Rainbow-Hermes)
- [Security Policy](https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/SECURITY.md)
- [Security Boundary Audit](https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/security-boundary-audit.md)
- [Security Regression Report](https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/security-regression-latest.md)
- [Unsafe Code Audit](https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/unsafe-audit-v0.4.0.md)
- [Cargo Workspace](https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/Cargo.toml)
- [Python `sys.addaudithook` Dokumentation](https://docs.python.org/3/library/sys.html#sys.addaudithook)
