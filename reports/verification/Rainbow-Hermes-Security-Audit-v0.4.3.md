# Unabhängiger Security-Audit – Rainbow Hermes v0.4.3

**Prüfgegenstand:** [Rainbow Hermes](https://github.com/B1ackbu2n51/Rainbow-Hermes)  
**Prüfgrundlage:** Vom Nutzer bereitgestelltes Archiv `Rainbow-Hermes-main(2).zip`  
**Audit-Typ:** Unabhängige statische Zweitprüfung des Quellcode-Snapshots  
**Prüfdatum:** 02.12.2026  
**Archiv-SHA-256:** `9e62b7c10d13f750910fb880760c53e10b41f80c14ce931cfca2bbe2c899d1a5`

> **Wichtige Einordnung:** Dies ist ein quellcodebasierter Security-Review, keine zertifizierte Prüfung durch eine akkreditierte externe Sicherheitsfirma. Es wurden keine dynamischen Penetrationstests, Windows-Laufzeittests oder Live-Angriffe gegen MCP-Server durchgeführt.

## 1. Management Summary

Rainbow Hermes v0.4.3 enthält substanzielle Sicherheitsverbesserungen gegenüber v0.4.2. Mehrere zuvor festgestellte Schwächen wurden im Quellcode nachvollziehbar adressiert:

- MCP-HTTP prüft DNS-Antworten und pinnt die validierten IP-Adressen für die eigentliche HTTP-Verbindung.
- Redirects bei MCP-HTTP sind deaktiviert.
- Windows-Job-Object-Erstellung und -Zuweisung werden an mehreren Stellen fail-closed behandelt.
- Linux prüft die Rückgabewerte von `setpgid`, `getrlimit` und `setrlimit`.
- Die pauschale schreibbare Landlock-Freigabe von `/dev` wurde durch ausgewählte Gerätedateien ersetzt.
- `os.fork` und `os.forkpty` werden im Python-Audit-Hook blockiert.
- Für Windows-Python-Plugins gibt es einen Restricted-Token-Prozessstart.
- MCP-Stdio verfügt über eine explizite Sandbox-Backend-Auswahl.
- MCP-Server starten standardmäßig read-only; private Memory- und Session-Ressourcen sind standardmäßig nicht exponiert.

Die Zweitprüfung zeigt dennoch vier relevante offene beziehungsweise unvollständig geschlossene Sicherheitsrisiken.

**Gesamturteil: Deutlich verbessert, aber noch nicht uneingeschränkt freigabereif für nicht vertrauenswürdige Plugins und MCP-Server.**

## 2. Prüfgegenstand und Trust Boundaries

| Trust Boundary | Prüfschwerpunkt |
|---|---|
| Shell-Ausführung | Prozessstart, Rechte, Argumente, Ressourcenlimits |
| Sandbox | Dateisystem-, Netzwerk- und Prozessisolation |
| MCP | HTTP-SSRF, Stdio-Prozessstart, Tool-Freigaben |
| Plugin-System | Python-Audit-Hook, native Erweiterungen, OS-Isolation |
| Memory | Prompt-Injection, Profiltrennung, Secret-Redaktion |
| Gateway | Authentifizierung, Origin/Host, MCP-Zugriffskontrolle |

Geprüft wurden insbesondere:

- `crates/hermes-tools/src/sandbox.rs`
- `crates/hermes-tools/src/lib.rs`
- `crates/hermes-tools/src/guardrails.rs`
- `crates/hermes-tools/src/code_kernel.rs`
- `crates/hermes-tools/src/process_registry.rs`
- `crates/hermes-gateway/src/mcp.rs`
- `crates/hermes-gateway/src/mcp_security.rs`
- `crates/hermes-gateway/src/mcp_server.rs`
- `crates/hermes-gateway/src/gateway_server/state.rs`
- `crates/hermes-plugins/src/runtime.rs`
- `crates/hermes-plugins/src/manifest.rs`
- `crates/hermes-plugins/python/bridge_shim.py`
- `crates/hermes-agent/src/prompt.rs`

## 3. Neue und verbliebene Findings

### RH43-01 – Bwrap-Sandbox bindet den gesamten Host-Dateibaum lesbar ein

**Priorität:** P1 – Hoch  
**Betroffene Dateien:**
- `crates/hermes-gateway/src/mcp_security.rs`, insbesondere Zeilen 1014–1030
- `crates/hermes-plugins/src/runtime.rs`, insbesondere Zeilen 653–669

**Feststellung:**

Sowohl der MCP-Bwrap-Wrapper als auch der Plugin-Bwrap-Wrapper verwenden:

```rust
"--ro-bind",
"/",
"/",
```

Damit wird der Root-Dateibaum des Hosts lesbar in die Sandbox eingebunden.

Anschließend werden unter anderem `/tmp`, `/root` und `/home` mit temporären Dateisystemen überlagert. Andere Pfade werden jedoch nicht grundsätzlich verborgen.

Nicht explizit ausgeblendet werden beispielsweise:

- `/mnt`
- `/media`
- `/run`
- `/var`
- `/opt`

Welche Dateien tatsächlich lesbar sind, hängt zusätzlich von den Host-Dateirechten und vorhandenen Mounts ab. Der Root-Bind ist jedenfalls keine Least-Privilege-Dateisystemfreigabe.

**Sicherheitsauswirkung:**

Ein nicht vertrauenswürdiger MCP-Prozess läuft nicht mit einem auf die benötigten Systemdateien und Arbeitsverzeichnisse begrenzten Dateisystemblick.

Insbesondere Dateien außerhalb von `/home` und `/root`, die für den ausführenden Benutzer lesbar sind, können innerhalb der Sandbox weiterhin sichtbar sein.

Das ist relevant für:

- WSL-Mounts unter `/mnt`
- benutzerbezogene Dateien unter `/run/user`
- lokal abgelegte Konfigurations- und Dienstdateien
- weitere außerhalb des Home-Verzeichnisses gespeicherte Zugangsdaten

Beim Python-Plugin kommt hinzu, dass der Python-Audit-Hook zwar zusätzliche Dateiprüfungen durchführt, aber keine eigenständige Betriebssystemgrenze darstellt.

**Empfohlene Behebung:**

1. Kein pauschales `--ro-bind / /` für nicht vertrauenswürdige Prozesse.
2. Minimalen Runtime-Dateibaum explizit zusammenstellen.
3. Nur notwendige Verzeichnisse wie Runtime-Bibliotheken und erforderliche Konfigurationen freigeben.
4. `/mnt`, `/media`, `/run`, `/var` und weitere sensible Pfade standardmäßig verbergen.
5. Benötigte Daten explizit und read-only einbinden.
6. Regressionstest mit einer Datei außerhalb von `/home` und `/root` durchführen, die auf dem Host für den Benutzer lesbar ist.

**Bewertung:** Der Bwrap-Modus bietet Netzwerk- und Prozess-Namespace-Isolation, aber die Dateisystemvertraulichkeit ist durch den breiten Root-Bind eingeschränkt.

---

### RH43-02 – MCP-Stdio: `allow_network=false` blockiert nur TCP, nicht UDP

**Priorität:** P1 – Hoch  
**Betroffene Dateien:**
- `crates/hermes-gateway/src/mcp_security.rs`, Zeilen 301–323
- `crates/hermes-tools/src/sandbox.rs`, Zeilen 1623–1626 und 1741–1768
- `crates/hermes-gateway/src/mcp.rs`, Stdio-Prozessstart

**Feststellung:**

Die MCP-Sandbox-Validierung akzeptiert das native OS-Backend auf Linux, wenn Landlock ABI 4 oder höher verfügbar ist und `mcp.allow_network=false` gesetzt wurde.

Die Prüfung lautet sinngemäß:

```rust
let linux_landlock_v4 = cfg!(target_os = "linux")
    && hermes_tools::sandbox::linux_landlock_abi_version()
        .is_some_and(|v| v >= 4);
```

Das Problem liegt im tatsächlichen Umfang der Landlock-Netzwerkrechte.

Die Implementierung definiert:

```rust
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
const ACCESS_NET_TCP_V4: u64 =
    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
```

Damit werden TCP-Bind- und TCP-Connect-Rechte behandelt. UDP wird dadurch nicht gesperrt.

Der MCP-Stdio-Prozess ist ein beliebiges externes Programm. Anders als beim Python-Plugin gibt es dort keinen Python-Audit-Hook, der gewöhnliche UDP-Socket-Aufrufe zusätzlich kontrollieren könnte.

**Mögliches Angriffsszenario:**

Ein MCP-Server erhält Zugriff auf sensible Daten und versucht, diese trotz `mcp.allow_network=false` per UDP nach außen zu übertragen.

Die TCP-Sperre verhindert diesen Übertragungsweg nicht.

**Sicherheitsauswirkung:**

Die Einstellung `mcp.allow_network=false` vermittelt eine stärkere Netzwerkisolation, als das native Linux-OS-Backend tatsächlich bereitstellt.

**Empfohlene Behebung:**

- Für eine vollständige Netzwerkabschaltung ein Netzwerk-Namespace-Backend wie Bwrap oder Docker erzwingen.
- Das native Landlock-TCP-Backend nicht als vollständige Netzwerkisolation deklarieren.
- Eine eigene Konfigurationsoption für reine TCP-Sperre von vollständiger Netzwerkisolation trennen.
- Tests mit TCP, UDP, DNS und IPv6 ergänzen.
- Bei nicht erreichbarer vollständiger Isolation im Strict-Profil den Prozessstart verweigern.

**Wichtig:** Das Strict-Profil lehnt das OS-Backend bereits ab. Der Befund betrifft insbesondere die Standardkonfiguration, in der das native Backend bei Linux Landlock ABI 4 akzeptiert wird.

---

### RH43-03 – Windows: Job-Object-Zuweisung erfolgt bei mehreren Spawn-Pfaden erst nach Prozessstart

**Priorität:** P1 – Hoch  
**Betroffene Dateien:**
- `crates/hermes-tools/src/lib.rs`, Zeilen 612–637
- `crates/hermes-gateway/src/mcp.rs`, Zeilen 1615–1635
- `crates/hermes-tools/src/process_registry.rs`, Zeilen 207–228
- `crates/hermes-tools/src/code_kernel.rs`, Zeilen 157–192

**Feststellung:**

Die Erstellung des Job Objects erfolgt vor dem Prozessstart. Die eigentliche Prozesszuweisung erfolgt in mehreren Pfaden jedoch erst nach `Command::spawn()`.

Beispiel:

```rust
let mut spawned = command.spawn()?;

if !guard.assign_pid(spawned.id()) {
    let _ = spawned.kill();
    let _ = spawned.wait();
    return Err(...);
}
```

Das ist fail-closed bei einem Fehler der Zuweisung, aber nicht automatisch race-frei.

Der Prozess läuft bereits, bevor `assign_pid()` ausgeführt wird.

**Mögliches Angriffsszenario:**

Ein bösartiger MCP-Prozess startet unmittelbar nach seiner Erzeugung einen weiteren Prozess und beendet sich anschließend.

Wenn der Kindprozess vor der Job-Object-Zuweisung erzeugt wurde, ist er nicht automatisch Bestandteil des später zugewiesenen Job Objects.

Dadurch kann er sich unter Umständen den vorgesehenen Prozesslimits und der Prozessbaum-Beendigung entziehen.

Besonders relevant ist das bei:

- MCP-Stdio-Prozessen
- Hintergrundprozessen
- generischen Shell-Prozesspfaden
- Python-Kernel-Prozessen

**Positive Feststellung:**

Der dedizierte Restricted-Token-Pfad in `win_restricted_token` verwendet dagegen `CREATE_SUSPENDED`, weist den Prozess vor `ResumeThread` dem Job Object zu und vermeidet dieses Race Window.

**Empfohlene Behebung:**

1. Auch die übrigen Windows-Prozessstartpfade über einen suspendierten Start implementieren.
2. Prozess zunächst mit `CREATE_SUSPENDED` erstellen.
3. Job Object über den Prozesshandle zuweisen.
4. Zuweisung überprüfen.
5. Erst danach `ResumeThread` aufrufen.
6. Keine sicherheitsrelevante Ausführung vor der erfolgreichen Zuweisung zulassen.

**Bewertung:** Die Job-Object-Fehlerbehandlung wurde verbessert, die Zero-Race-Eigenschaft gilt aber nicht für sämtliche Spawn-Pfade.

---

### RH43-04 – Plugin-Sandbox: Netzwerk-Capability wird im OS-Backend nicht plattformübergreifend auf Betriebssystemebene erzwungen

**Priorität:** P1 – Hoch bei nicht vertrauenswürdigen Plugins  
**Betroffene Dateien:**
- `crates/hermes-plugins/src/runtime.rs`, Zeilen 66–110 und 209–228
- `crates/hermes-plugins/src/runtime.rs`, Zeilen 988–1036 und 1096–1160
- `crates/hermes-plugins/python/bridge_shim.py`, Zeilen 111–131 und 325–416
- `crates/hermes-tools/src/sandbox.rs`, Zeilen 1623–1626

**Feststellung:**

`PluginSandboxPolicy::default()` setzt:

- `enabled = true`
- `allow_network = false`
- `backend = Os`
- `strict_profile = false`
- `use_windows_restricted_token = true`

Die Validierung lehnt das OS-Backend nur ab, wenn das Strict-Profil aktiv ist.

Auf Windows wird der Plugin-Prozess mit einem Restricted Token und einem Job Object gestartet. Diese Maßnahmen beschränken Privilegien und Ressourcen, stellen aber selbst keine Netzwerk-Namespace-Isolation dar.

Der Python-Audit-Hook blockiert übliche Netzwerkereignisse wie:

- `socket.connect`
- `socket.bind`
- `socket.sendto`
- `socket.sendmsg`
- `http.client.connect`

Das ist eine zusätzliche Schutzschicht, aber keine unabhängige Betriebssystemgrenze.

Die Implementierung erlaubt außerdem ausdrücklich das Laden bestimmter Runtime- und Wheel-DLLs. Die native Erweiterungsprüfung konzentriert sich auf `ctypes.dlopen`; sie ist kein allgemeiner Nachweis, dass sämtliche nativen Python-Erweiterungsladepfade unterbunden werden.

Unter Linux beschränkt Landlock ABI 4 die Netzwerkrechte ebenfalls nur für TCP.

**Sicherheitsauswirkung:**

Die Einstellung `allow_network=false` ist im nativen OS-Backend keine vollständige, plattformübergreifende Netzwerksperre.

Besonders bei nicht vertrauenswürdigem Plugin-Code sollte die Sicherheitsentscheidung nicht ausschließlich von einem Python-Audit-Hook abhängen.

**Empfohlene Behebung:**

- Für nicht vertrauenswürdige Plugins standardmäßig Bwrap, WSL-Bwrap, Docker oder Podman verwenden.
- Das native OS-Backend nur für ausdrücklich vertrauenswürdige Plugins zulassen.
- Native Erweiterungen nur über explizit freigegebene, vertrauenswürdige Pakete zulassen.
- Netzwerkisolierung unabhängig von Python auf Betriebssystemebene erzwingen.
- Die tatsächliche Isolationstiefe in der UI deutlich anzeigen.
- Bei einer angeforderten vollständigen Netzwerkisolation den OS-Modus fail-closed ablehnen.

---

## 4. Status der sieben Findings aus v0.4.2

| Vorheriges Finding | Ergebnis v0.4.3 | Bewertung |
|---|---|---|
| RH-A01 – MCP-HTTP DNS-SSRF | DNS-Antworten werden geprüft; IP-Pinning implementiert | Im geprüften Codepfad behoben |
| RH-A02 – Windows Job Object | Fehlerbehandlung verbessert; mehrere Spawn-Pfade bleiben post-spawn | Teilweise behoben |
| RH-A03 – Plugin-Sandbox | Restricted Token und FFI-Schutz ergänzt | Teilweise behoben |
| RH-A04 – MCP-Stdio-Sandbox | Backend-Wrapper und Policy-Prüfung ergänzt; UDP-Lücke | Teilweise behoben |
| RH-A05 – Unix-Ressourcenlimits | Rückgabewerte geprüft; minimale `/dev`-Freigaben | Im geprüften Codepfad behoben |
| RH-A06 – MCP-Allowlist | Kanonische Pfade, Trusted Roots, optionale Hash-Pins | Wesentlich verbessert |
| RH-A07 – DNS-Rebinding | Validierung und IP-Pinning implementiert | Im geprüften Codepfad behoben |

### 4.1 RH-A01 und RH-A07 – positive Verifikation

In `mcp.rs` existieren nun:

- `resolve_and_validate_mcp_http_url_async`
- `build_pinned_mcp_http_client`
- Prüfung sämtlicher übergebener Zieladressen
- Cloud-Metadata-Sperre
- Redirect-Sperre durch `Policy::none()`
- IP-Pinning über `resolve` beziehungsweise `resolve_to_addrs`

In `guardrails.rs` wird die DNS-Auflösung bei Fehlern fail-closed behandelt. Eine leere DNS-Antwort wird ebenfalls abgelehnt.

Die geprüfte Implementierung schließt damit den zuvor beschriebenen DNS-TOCTOU-Pfad im untersuchten MCP-HTTP-Verbindungsweg weitgehend.

Ein Live-DNS-Rebinding-Test wurde nicht ausgeführt.

### 4.2 RH-A05 – positive Verifikation

`apply_unix_rlimits_in_child()` prüft nun:

- `setpgid`
- `getrlimit(RLIMIT_AS)`
- `setrlimit(RLIMIT_AS)`
- `getrlimit(RLIMIT_NPROC)`
- `setrlimit(RLIMIT_NPROC)`

Fehler werden zurückgegeben, statt still ignoriert zu werden.

Die Linux-Landlock-Freigaben für `/dev` sind auf ausgewählte Gerätedateien beschränkt.

Der Python-Shim blockiert außerdem `os.fork` und `os.forkpty`.

### 4.3 RH-A06 – positive Verifikation

Die MCP-Command-Allowlist berücksichtigt jetzt:

- kanonische Pfade
- relative und Traversal-Pfade
- untrusted Temp- und Download-Verzeichnisse
- vertrauenswürdige Installationsverzeichnisse
- optionale SHA-256-Pins

Der Hash-Pin ist optional. Die Allowlist ist daher nicht mit einer standardmäßig verpflichtenden Binärsignaturprüfung gleichzusetzen.

## 5. Bewertung der sechs Trust Boundaries

| Bereich | Ergebnis | Begründung |
|---|---|---|
| Shell-Ausführung | Gut, mit Einschränkungen | Prozesslimits und Restricted Token verbessert; Windows-Race in generischen Spawn-Pfaden |
| Sandbox | Verbesserungsbedarf | Bwrap bindet den Root-Dateibaum breit ein |
| MCP | Verbesserungsbedarf | DNS-Schutz gut; native Linux-Netzwerksperre ist TCP-only |
| Plugin-System | Verbesserungsbedarf | Python-Audit-Hook ist keine Betriebssystem-Sandbox |
| Memory | Gut | Profiltrennung, Sanitization und Untrusted-Data-Kennzeichnung |
| Gateway | Gut | MCP-HTTP-Authentifizierung und private Ressourcenfreigabe verbessert |

### 5.1 Memory

Die erneute Prüfung von `hermes-agent/src/prompt.rs` bestätigt:

- profilbezogene Memory-Auflösung
- keinen stillen Fallback benannter Profile auf das globale Gedächtnis
- Sanitization von Memory-Inhalten
- Redaktionsstufe für erkannte Secrets
- Quarantäne erkannter manipulativer Inhalte

In den untersuchten Pfaden wurde kein neuer bestätigter Cross-Profile-Leak festgestellt.

### 5.2 Gateway und MCP-Server

Positive Feststellungen:

- `/api/mcp/serve` verlangt Gateway-Authentifizierung auch bei Loopback-Zugriffen.
- `McpServerOptions::default()` setzt `read_only = true`.
- Private Memory- und Session-Ressourcen sind standardmäßig nicht freigegeben.
- `prompts/get`, `resources/read` und `tools/call` verwenden die zentrale MCP-Ausgaberedaktion.
- Mutierende MCP-Werkzeuge benötigen eine explizite Schreibfreigabe.

In den geprüften Pfaden wurde kein offensichtlicher Authentifizierungs-Bypass identifiziert.

## 6. Projektinterne Test- und Qualitätsnachweise

Das Archiv enthält `reports/verification/security-regression-latest.md` und die dazugehörige JSON-Datei.

Der Projektbericht behauptet:

- Workspace-Version `0.4.3`
- Git-SHA `7771f500a9`
- 5.718 literale Rust-Tests
- 0 Test-generierende Makros
- 0 fehlgeschlagene Gates
- `ALL GATES PASSED`
- 0 Clippy-Warnungen laut Changelog

Diese Angaben sind **projektinterne Nachweise**. Sie wurden in dieser Prüfungsumgebung nicht unabhängig reproduziert.

### Tatsächlich in dieser Prüfung durchgeführt

- ZIP-Archiv gelesen und SHA-256 berechnet.
- Versionsangabe in `Cargo.toml` geprüft.
- Changelog v0.4.3 geprüft.
- Relevante Rust- und Python-Dateien statisch untersucht.
- Prozessstart- und Sandbox-Pfade verfolgt.
- Konfigurationswerte mit ihrer tatsächlichen Durchsetzung abgeglichen.
- Python-Syntaxprüfung von `bridge_shim.py` erfolgreich durchgeführt.

### Nicht durchgeführt

- Rust-Build
- `cargo test`
- `cargo clippy`
- Windows-Laufzeittests
- dynamische Sandbox-Escape-Tests
- tatsächliche UDP-Exfiltrationstests
- MCP-Live-Server-Tests
- dynamische DNS-Rebinding-Tests
- Dependency-Audit mit einer aktuellen CVE-Datenbank
- Prüfung signierter Release-Binärdateien

`cargo`, `rustc` und `clippy-driver` waren in der Prüfungsumgebung nicht verfügbar.

## 7. Priorisierter Maßnahmenplan

| Priorität | Finding | Empfohlene Korrektur |
|---|---|---|
| P0 | RH43-01 | Bwrap-Dateisystem auf minimale Mounts umstellen |
| P0 | RH43-02 | Vollständige Netzwerkisolation für MCP-Stdio erzwingen |
| P0 | RH43-03 | Windows-Prozessstart an allen relevanten Stellen suspendiert durchführen |
| P1 | RH43-04 | Plugin-Netzwerkpolicy auf OS-Ebene durchsetzen |
| P1 | Ergänzung | Native Python-Erweiterungsladepfade systematisch absichern |
| P2 | Ergänzung | Dynamische Regressionstests für alle sechs Trust Boundaries |

## 8. Einsatzempfehlung

| Szenario | Empfehlung |
|---|---|
| Lokale Entwicklung | Vertretbar |
| Kontrollierte Testumgebung | Vertretbar |
| Eigene vertrauenswürdige Plugins | Mit Einschränkungen |
| Fremde MCP-Server mit Bwrap | Nur mit zusätzlicher Dateisystemhärtung |
| Fremde MCP-Server mit Docker/Podman | Bevorzugt, trotzdem testen |
| Nicht vertrauenswürdige Plugins mit OS-Backend | Nicht empfehlen |
| Autonome Shell-Ausführung mit sensiblen Hostdaten | Nur mit gehärtetem Backend |
| Unternehmensbetrieb mit sensiblen Daten | Noch keine uneingeschränkte Freigabe |

## 9. Abschließendes Audit-Urteil

Rainbow Hermes v0.4.3 ist gegenüber v0.4.2 sicherheitstechnisch klar weiterentwickelt worden.

Die DNS-Validierung, das IP-Pinning, die Ressourcenfehlerbehandlung, die MCP-Read-only-Defaults und die Windows-Restricted-Token-Integration sind nachvollziehbare Verbesserungen.

Die vier offenen Befunde zeigen jedoch, dass die tatsächliche Isolation noch nicht überall mit der erwarteten Sicherheitsgrenze übereinstimmt.

Die wichtigsten verbleibenden Risiken sind:

1. Zu breite Dateisystem-Sichtbarkeit in Bwrap.
2. Unvollständige Netzwerkisolation bei MCP-Stdio.
3. Race Conditions bei Windows-Job-Object-Zuweisungen.
4. Unvollständige OS-Durchsetzung der Plugin-Capabilities.

**Endgültige Empfehlung:** v0.4.3 ist für kontrollierte Entwicklung und Tests geeignet. Für den produktiven Einsatz mit nicht vertrauenswürdigem Fremdcode sollte zunächst ein Remediation-Zyklus für RH43-01 bis RH43-04 erfolgen und anschließend eine dynamische Sicherheitsprüfung durchgeführt werden.

---

## 10. Primärquellen

Alle folgenden Dateien stammen aus dem bereitgestellten v0.4.3-Archiv:

- `Cargo.toml`
- `CHANGELOG.md`
- `SECURITY.md`
- `crates/hermes-tools/src/sandbox.rs`
- `crates/hermes-tools/src/lib.rs`
- `crates/hermes-tools/src/guardrails.rs`
- `crates/hermes-tools/src/code_kernel.rs`
- `crates/hermes-tools/src/process_registry.rs`
- `crates/hermes-gateway/src/mcp.rs`
- `crates/hermes-gateway/src/mcp_security.rs`
- `crates/hermes-gateway/src/mcp_server.rs`
- `crates/hermes-gateway/src/gateway_server/state.rs`
- `crates/hermes-plugins/src/runtime.rs`
- `crates/hermes-plugins/src/manifest.rs`
- `crates/hermes-plugins/python/bridge_shim.py`
- `crates/hermes-agent/src/prompt.rs`
- `reports/verification/security-regression-latest.md`
- `reports/verification/security-regression-latest.json`

Externe technische Referenz:
- [Python-Dokumentation: `sys.addaudithook`](https://docs.python.org/3/library/sys.html#sys.addaudithook)
