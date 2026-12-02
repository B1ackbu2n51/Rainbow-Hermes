# Rainbow Hermes -- Unabhängiger Security-Audit

**Prüfgegenstand:** https://github.com/B1ackbu2n51/Rainbow-Hermes\
**Auditphase:** Quellcodebasierte Sicherheitsbewertung\
**Schwerpunkte:** Shell-Ausführung, Sandbox, MCP, Plugin-System, Memory
und Gateway\
**Stand des Berichts:** 02.12.2026

> **Wichtige Einordnung:** Dieser Bericht dokumentiert eine
> quellcodebasierte Sicherheitsbewertung und daraus abgeleitete
> Angriffsszenarien. Er ist kein zertifizierter Penetrationstest. Es
> wurden keine produktiven Systeme angegriffen und keine erfolgreiche
> Exploitation nachgewiesen. Dynamische Tests, ein unabhängiger Build
> und die vollständige Reproduktion der Findings stehen noch aus.

------------------------------------------------------------------------

## 1. Executive Summary

Ziel der Prüfung war die Bewertung der kritischen Vertrauensgrenzen von
Rainbow Hermes. Im Mittelpunkt stand die Frage, ob ein Angreifer den
Agenten dazu bringen könnte, Sicherheitsgrenzen zu überschreiten und auf
Ressourcen zuzugreifen, für die keine Berechtigung vorliegt.

Untersucht wurden insbesondere:

1.  Shell-Ausführung und Command Injection
2.  Sandbox und Betriebssystem-Isolation
3.  MCP-Schnittstellen und Tool-Aufrufe
4.  Plugin-System und Fremdcode
5.  Memory, Persistenz und Prompt Injection
6.  Gateway, API und Authentifizierung

Die Prüfung identifizierte mehrere relevante Risiken. Besonders
auffällig sind die plattformabhängigen Einschränkungen der Sandbox, die
fehlende nachgewiesene Betriebssystem-Sandbox für Plugin-Prozesse sowie
inkonsistente Schutzmaßnahmen in einzelnen MCP-Ausgabepfaden.

**Vorläufiges Gesamturteil:** Rainbow Hermes besitzt ein umfangreiches
Sicherheitskonzept, dessen Schutzwirkung jedoch nicht auf allen
Ausführungspfaden gleich stark ist. Für autonome Shell-Ausführung mit
Zugriff auf Hostdaten, unbekannte Plugins oder den Umgang mit sensiblen
Unternehmensdaten ist vor einer Freigabe eine weitere Härtung und
dynamische Validierung erforderlich.

## 2. Umfang und Methodik

### 2.1 Prüfbereiche

  -----------------------------------------------------------------------
  Bereich                             Prüffokus
  ----------------------------------- -----------------------------------
  Shell-Ausführung                    Kommandoauswahl, Berechtigungen,
                                      Tool-Dispatch, Ausführungskontext

  Sandbox                             Dateisystem-, Prozess- und
                                      Netzwerkisolation unter Linux und
                                      Windows

  MCP                                 Serverstart, Tool-Freigaben,
                                      Ressourcen- und Prompt-Ausgabe

  Plugins                             Prozessstart, Umgebungsvariablen,
                                      Dateisystem- und Netzwerkzugriff

  Memory                              Persistenz, Integrität,
                                      Profiltrennung und Ausgaberedaktion

  Gateway                             Authentifizierung,
                                      Origin-/Host-Prüfung, lokale und
                                      entfernte Zugriffe
  -----------------------------------------------------------------------

### 2.2 Schweregrade

  -----------------------------------------------------------------------
  Stufe                               Bedeutung
  ----------------------------------- -----------------------------------
  Critical                            Unmittelbare vollständige
                                      Kompromittierung möglich

  High                                Erheblicher Zugriff auf geschützte
                                      Ressourcen

  Medium                              Begrenzte Rechteüberschreitung oder
                                      relevante Informationslecks

  Low                                 Geringe Auswirkungen oder
                                      erschwerte Ausnutzung

  Informational                       Verbesserungspotenzial ohne
                                      bestätigte Schwachstelle
  -----------------------------------------------------------------------

Ein Finding wird nur dann als bestätigt bezeichnet, wenn der konkrete
Codebefund nachvollziehbar ist. Ein bestätigter Codebefund bedeutet
nicht automatisch, dass eine erfolgreiche Ausnutzung praktisch
demonstriert wurde.

### 2.3 Grenzen der Prüfung

Nicht durchgeführt wurden:

-   Vollständiger lokaler Build des aktuellen Repository-Stands.
-   Ausführung der gesamten Test-Suite.
-   Dynamische Penetrationstests.
-   Fuzzing gegen eine gebaute Anwendung.
-   Vollständige manuelle Prüfung sämtlicher Rust-Quellcodedateien.
-   Verifikation sämtlicher Release-Signaturen und Binärartefakte.
-   Unabhängige Prüfung sämtlicher Abhängigkeiten.

Die nachfolgenden Findings sind daher als quellcodebasierte
Feststellungen und Risikobewertungen zu verstehen. Die dynamische
Reproduktion ist ein offener Arbeitsschritt.

------------------------------------------------------------------------

## 3. Findings

### RH-001 -- Windows-Standard-Sandbox bietet keine vollständige Host-Isolation

**Schweregrad:** HIGH\
**Status:** Einschränkung im Quellcode bestätigt; keine Exploitation
nachgewiesen\
**Betroffene Datei:** `crates/hermes-tools/src/sandbox.rs`

#### Feststellung

Der Windows-Standardmodus `os` verwendet Job Objects und Prozesslimits.
Er bietet jedoch keine gleichwertige Dateisystem- und
Netzwerk-Namespace-Isolation wie eine dedizierte
Linux-Containerumgebung.

Die Implementierung beschreibt diese Einschränkung selbst. Prozesse
laufen im nativen Standardmodus unter derselben
Windows-Benutzeridentität wie der Host-Prozess.

#### Mögliches Angriffsszenario

1.  Eine externe Eingabe beeinflusst den Agenten.
2.  Eine Prompt Injection veranlasst den Agenten zu einer Shell-Aktion.
3.  Der Befehl wird im Windows-Standardmodus ausgeführt.
4.  Der Prozess läuft unter derselben Benutzeridentität.
5.  Er kann grundsätzlich auf Ressourcen zugreifen, für die dieser
    Benutzer Berechtigungen besitzt.

Mögliche Auswirkungen sind der Zugriff auf benutzerlesbare
Konfigurationsdateien, Entwicklungsprojekte, Credentials und
beschreibbare Dateien sowie Netzwerkkommunikation.

#### Bewertung

Dies ist kein nachgewiesener Sandbox-Bypass, sondern eine bestätigte
Einschränkung des Isolationsmodells. Für autonome Shell-Ausführung mit
sensiblen Hostdaten ist das Risiko erheblich.

#### Empfehlung

-   Für autonome Windows-Shell-Ausführung WSL-bwrap, Docker oder eine
    dedizierte VM verwenden.
-   Im nativen Windows-Modus keine automatische Freigabe riskanter
    Shell-Aktionen vorsehen.
-   Eine separate Windows-Benutzeridentität mit minimalen Rechten
    prüfen.
-   Die tatsächliche Wirksamkeit des Restricted-Token-Ansatzes dynamisch
    testen.

------------------------------------------------------------------------

### RH-002 -- Plugin-Prozesse besitzen keine nachgewiesene Sicherheits-Sandbox

**Schweregrad:** HIGH\
**Status:** Prozessstart und Umgebungsbereinigung im Quellcode
bestätigt; Sandbox-Isolation nicht nachgewiesen\
**Betroffene Datei:** `crates/hermes-plugins/src/runtime.rs`

#### Feststellung

Python-Plugins werden als separate Betriebssystemprozesse gestartet. Die
Implementierung entfernt zahlreiche sensible Umgebungsvariablen,
darunter Gateway-Tokens, Master-Keys sowie verschiedene
Cloud-Credentials.

Das ist eine sinnvolle Schutzmaßnahme. Der Prozessstart erfolgt jedoch
über einen normalen `tokio::process::Command`. Im untersuchten Startpfad
ist keine zusätzliche Betriebssystem-Sandbox erkennbar.

Prozessisolation bedeutet hier nicht automatisch:

-   Dateisystemisolation
-   Netzwerkisolation
-   Schutz vor Zugriff auf andere Benutzerdateien
-   Schutz vor lokalen Prozessmanipulationen

#### Mögliches Angriffsszenario

Ein manipuliertes oder kompromittiertes Plugin wird aktiviert. Es
versucht anschließend, lesbare Benutzerdateien zu untersuchen,
Netzwerkverbindungen aufzubauen oder lokale Dateien zu verändern.

Das Entfernen ausgewählter Umgebungsvariablen verhindert diese Aktionen
nicht grundsätzlich.

#### Empfehlung

Ein echtes Plugin-Sandbox-Modell einführen:

1.  Eigene Betriebssystemidentität oder Container.
2.  Minimale und explizite Dateisystemfreigaben.
3.  Explizite Netzwerkberechtigungen.
4.  Ressourcenlimits.
5.  Strikte Capability-Zuweisung.
6.  Keine pauschale Weitergabe von Profilverzeichnissen.

Ein Plugin sollte nicht allein aufgrund seiner Installation Zugriff auf
den vollständigen Benutzerkontext erhalten.

------------------------------------------------------------------------

### RH-003 -- MCP-Sicherheitsprüfung verwendet eine begrenzte Blacklist

**Schweregrad:** MEDIUM\
**Status:** Designentscheidung und Erkennungsmuster im Quellcode
bestätigt\
**Betroffene Datei:** `crates/hermes-gateway/src/mcp_security.rs`

#### Feststellung

Die Implementierung erkennt bestimmte verdächtige Shell-Kommandos,
Netzwerkwerkzeuge und Persistenzpfade. Sie blockiert bekannte Muster und
bestimmte Kombinationen aus Shell-Interpreter und Netzwerkzugriff.

Die Prüfung ist jedoch keine vollständige Whitelist. Python, Node.js,
`npx` und `uvx` bleiben grundsätzlich zulässig.

#### Risiko

Ein Angreifer muss nicht zwingend `curl`, `wget` oder `nc` verwenden, um
Netzwerkzugriffe durchzuführen. Interpreter und andere ausführbare
Programme können ebenfalls Netzwerkkommunikation oder Dateizugriffe
durchführen.

Eine Regex-basierte Erkennung ist deshalb kein zuverlässiger
Sicherheitsmechanismus für beliebige ausführbare MCP-Server.

#### Empfehlung

-   MCP-Server nur aus vertrauenswürdigen und geprüften Quellen
    zulassen.
-   Explizite Command-Allowlist einführen.
-   Netzwerk-Egress-Policy durchsetzen.
-   Umgebungsvariablen minimieren.
-   Unbekannte MCP-Pakete nur in einer zusätzlichen Sandbox ausführen.

Die aktuelle Prüfung sollte als Erkennung bekannter Angriffsmuster und
nicht als allgemeiner Malware-Schutz betrachtet werden.

------------------------------------------------------------------------

### RH-004 -- MCP-Prompt-Ausgabe umgeht die Redaktionsstufe

**Schweregrad:** MEDIUM\
**Status:** Codeabweichung bestätigt; tatsächliche Offenlegung abhängig
vom Inhalt und Zugriffspfad\
**Betroffene Datei:** `crates/hermes-gateway/src/mcp_server.rs`

#### Feststellung

Bei `resources/read` wird der Inhalt eines Skills über
`guardrails.redact_output()` ausgegeben. Bei `prompts/get` wird derselbe
Typ von Skill-Inhalt hingegen direkt aus der Datei gelesen und
unverändert in die MCP-Antwort übernommen.

#### Risiko

Eine Skill-Datei kann versehentlich enthalten:

-   API-Keys
-   Zugangsdaten
-   Interne URLs
-   Private Projektinformationen
-   Sensible Konfigurationswerte

Wenn die Redaktionslogik im `prompts/get`-Ausgabepfad nicht angewendet
wird, können solche Inhalte über diesen Pfad offengelegt werden.

#### Mögliches Angriffsszenario

Ein MCP-Client fordert einen aktiven Skill über `prompts/get` an.
Enthält dessen Datei ein Secret, kann dieses über die Antwort
offengelegt werden, obwohl der Ressourcenpfad eine Redaktionsfunktion
besitzt.

#### Empfehlung

-   Dieselbe Redaktionsfunktion für `resources/read` und `prompts/get`
    verwenden.
-   Tests mit künstlichen Secrets in Skill-Dateien ergänzen.
-   Verhindern, dass sensible Daten in Skill-Dateien gespeichert werden.
-   Alle MCP-Ausgabepfade zentral durch eine gemeinsame
    Redaktionsschicht führen.

------------------------------------------------------------------------

### RH-005 -- MCP-Standardfreigabe enthält verändernde Werkzeuge

**Schweregrad:** MEDIUM\
**Status:** Default-Konfiguration im Quellcode bestätigt\
**Betroffene Datei:** `crates/hermes-gateway/src/mcp_server.rs`

#### Feststellung

Die Default-Liste enthält unter anderem folgende Werkzeuge:

-   `kanban_create`
-   `kanban_complete`
-   `kanban_schedule`
-   `kanban_block`
-   `kanban_link`

Das sind nicht ausschließlich lesende Operationen. Gleichzeitig ist
`read_only` in `McpServerOptions::default()` nicht standardmäßig
aktiviert.

Die HTTP-Variante behandelt dies restriktiver: Sie setzt standardmäßig
`read_only = true` und erzwingt für bestimmte Schreibkonfigurationen
Gateway-Authentifizierung.

#### Bewertung

Die stdio-Variante setzt voraus, dass dem gestarteten MCP-Client
vertraut wird. Dennoch ist eine Standardkonfiguration mit mutierenden
Werkzeugen keine besonders restriktive Voreinstellung.

#### Empfehlung

-   MCP standardmäßig read-only betreiben.
-   Schreibwerkzeuge explizit freischalten.
-   Pro MCP-Client unterschiedliche Toolsets verwalten.
-   Mutierende Operationen an ein klares Freigabemodell binden.

------------------------------------------------------------------------

### RH-006 -- Lokale MCP-Ressourcen benötigen eine gesonderte Zugriffskontrolle

**Schweregrad:** MEDIUM, konfigurationsabhängig\
**Status:** Zugriffspfad und Authentifizierungsunterschiede im Quellcode
festgestellt\
**Betroffene Dateien:** - `crates/hermes-gateway/src/mcp_server.rs` -
`crates/hermes-gateway/src/gateway_server/state.rs`

#### Feststellung

Das Gateway verwendet eine zentrale Token-Gate-Middleware und
berücksichtigt Host- und Origin-Prüfungen sowie Schutz gegen bestimmte
DNS-Rebinding-Angriffe. Nicht-Loopback-Zugriffe werden ohne
konfigurierte Authentifizierung abgewiesen.

Die Implementierung unterscheidet jedoch zwischen lokalen und entfernten
Zugriffen. Im Loopback-Betrieb kann lokale Desktop-/CLI-Kommunikation
ohne Token funktionieren. Für den HTTP-MCP-Endpunkt wird
Authentifizierung insbesondere bei `allow_write` oder `all_tools`
erzwungen.

Die lesende MCP-Variante kann deshalb in einer lokalen Konfiguration
ohne verpflichtendes Gateway-Token erreichbar sein.

#### Risiko

Lokale Prozesse mit Zugriff auf den Endpunkt könnten Informationen aus
dem aktiven Profil anfordern. Besonders relevant sind:

-   Memory-Inhalte
-   User-Profilinformationen
-   Session-Listen
-   Session-Nachrichten
-   Aktive Skills

Dies ist kein automatisch gegebener Remote-Exploit. Es handelt sich um
eine lokale Vertrauensgrenze, deren Risiko von der konkreten
Konfiguration und den erreichbaren Ressourcen abhängt.

#### Empfehlung

-   Auch reine Lesezugriffe auf MCP-Ressourcen standardmäßig
    authentifizieren.
-   MCP-Client-Identitäten einführen.
-   Resource-Berechtigungen getrennt von Tool-Berechtigungen verwalten.
-   Memory- und Session-Ressourcen standardmäßig nicht extern freigeben.

------------------------------------------------------------------------

### RH-007 -- Netzwerk-Exfiltration trotz Linux-Landlock möglich

**Schweregrad:** HIGH -- Risikopfad\
**Status:** Isolationsgrenze im Quellcode nachvollziehbar; Exfiltration
nicht dynamisch demonstriert\
**Betroffene Datei:** `crates/hermes-tools/src/sandbox.rs`

#### Feststellung

Die Linux-Landlock-Implementierung beschränkt den Dateisystemzugriff.
Sie erstellt jedoch keine Netzwerk-Namespace-Isolation.

Der Code unterscheidet zwischen `filesystem_namespace_isolated` und
`network_namespace_isolated`. Für den Standardmodus `os` unter Linux ist
die Dateisystembeschränkung aktiviert, die Netzwerkisolation dagegen
nicht.

#### Mögliches Angriffsszenario

1.  Der Agent erhält Zugriff auf ein Projektverzeichnis.
2.  Eine manipulierte Eingabe veranlasst ihn, sensible Projektdateien zu
    lesen.
3.  Ein Shell-Kommando überträgt diese Informationen an einen externen
    Server.
4.  Landlock allein verhindert diesen Netzwerkzugriff nicht.

Die Dateisystembeschränkung schützt also nicht automatisch vor
Datenexfiltration.

#### Empfehlung

Für nicht vertrauenswürdige Agenteneingaben sollte die Kombination aus
Dateisystem- und Netzwerkisolation obligatorisch sein. Unter Linux
bedeutet das insbesondere `bwrap` mit deaktiviertem Netzwerkzugang oder
einen entsprechend konfigurierten Container.

------------------------------------------------------------------------

## 4. Positive Sicherheitsbefunde

Ein ausgewogener Audit muss auch vorhandene Schutzmaßnahmen
berücksichtigen.

### 4.1 Landlock Fail-Closed

Unter Linux werden Fehler beim Erstellen der Regeln und beim Aktivieren
der Sandbox geprüft. Fehler führen zum Abbruch der
Kindprozessausführung, anstatt eine unvollständige Sandbox
stillschweigend zu akzeptieren.

### 4.2 Gateway-Schutz

Host- und Origin-Prüfungen, Token-Validierung und Schutz gegen bestimmte
DNS-Rebinding-Angriffe sind in der Middleware vorhanden.

### 4.3 Atomare Memory-Schreibvorgänge

Die Memory-Implementierung verwendet temporäre Dateien, `sync_all`,
atomare Umbenennung und pfadbezogene Sperren. Symlinks als direktes
Memory-Dateiziel werden abgewiesen.

Diese Maßnahmen verbessern die Robustheit von Persistenzoperationen. Sie
ersetzen jedoch keine vollständige Prüfung der Profiltrennung,
Zugriffskontrolle und Vertrauensbehandlung gespeicherter Inhalte.

### 4.4 Tool-Allowlist und Approval-Gates

Die Tool-Dispatch-Logik prüft, ob ein Werkzeug für den jeweiligen Lauf
freigegeben ist, und verwendet unterschiedliche Freigabestufen für
riskante Aktionen. Externe Protokoll-Sessions erhalten zusätzliche
Schutzbehandlung.

### 4.5 Profilbezogene Gateway-Verarbeitung

Die Middleware bindet die Profilzuordnung vor der Token-Prüfung ein.
Dadurch wird die Authentifizierung gegen den jeweiligen Zielkontext
geprüft.

------------------------------------------------------------------------

## 5. Bewertung der sechs zentralen Trust Boundaries

  ------------------------------------------------------------------------
  Trust Boundary          Ergebnis                 Risikoeinschätzung
  ----------------------- ------------------------ -----------------------
  Shell-Ausführung        Schutzmechanismen        Hoch
                          vorhanden, Host-Rechte   
                          bleiben relevant         

  Sandbox                 Plattformabhängige       Hoch
                          Einschränkungen          

  MCP                     Begrenzte Blacklist und  Mittel bis hoch
                          zu breite                
                          Standardfreigaben        

  Plugin-System           Prozessisolation, aber   Hoch
                          keine nachgewiesene      
                          Sicherheits-Sandbox      

  Memory                  Gute                     Mittel
                          Persistenzmechanismen,   
                          uneinheitliche           
                          Ausgaberedaktion         

  Gateway                 Gute Middleware, lokale  Mittel
                          Vertrauensgrenze bleibt  
                          relevant                 
  ------------------------------------------------------------------------

Die Risikoeinschätzungen sind qualitative Bewertungen und keine
statistischen Messwerte oder CVSS-Scores.

------------------------------------------------------------------------

## 6. Priorisierte Behebung

  -------------------------------------------------------------------------
  Priorität               Maßnahme                  Ziel
  ----------------------- ------------------------- -----------------------
  P0                      Windows-Shell in          Host-Schutz
                          WSL-bwrap/Docker          
                          isolieren                 

  P0                      Netzwerkisolation für     Exfiltration verhindern
                          autonome Shell-Aufrufe    

  P0                      Plugin-Sandbox einführen  Fremdcode begrenzen

  P1                      MCP standardmäßig         Rechte minimieren
                          read-only                 

  P1                      Einheitliche              Informationsschutz
                          Secret-Redaktion für MCP  

  P1                      MCP-Server-Allowlist      Ausführung fremder
                                                    Programme kontrollieren

  P1                      Authentifizierung für     Zugriff auf private
                          lokale MCP-Ressourcen     Daten begrenzen

  P2                      Zusätzliche               Persistente
                          Memory-Integritätstests   Manipulation erkennen
  -------------------------------------------------------------------------

### P0 -- Sofortige Maßnahmen

1.  Autonome Shell-Ausführung nur in einer nachweislich isolierten
    Umgebung erlauben.
2.  Netzwerkzugriff für nicht vertrauenswürdige Shell-Aufgaben
    standardmäßig sperren.
3.  Plugins als nicht vertrauenswürdigen Fremdcode behandeln und in
    einer eigenen Sandbox ausführen.

### P1 -- Kurzfristige Maßnahmen

1.  MCP standardmäßig read-only konfigurieren.
2.  Eine gemeinsame Redaktionsschicht für sämtliche MCP-Ausgaben
    einführen.
3.  MCP-Server nur über eine explizite Allowlist zulassen.
4.  Lokale MCP-Ressourcen separat authentifizieren und autorisieren.

### P2 -- Mittelfristige Maßnahmen

1.  Memory-Integrität und Profiltrennung systematisch testen.
2.  Sicherheitsregressionstests über vollständige Angriffsketten
    ergänzen.
3.  Sicherheitsentscheidungen und effektive Berechtigungen
    nachvollziehbar protokollieren.

------------------------------------------------------------------------

## 7. Vorgeschlagene Security-Regressionstests

  ---------------------------------------------------------------------------
  Test-ID                 Testfall                    Erwartetes Ergebnis
  ----------------------- --------------------------- -----------------------
  SEC-701                 Shell liest Datei außerhalb Zugriff verweigert
                          des freigegebenen           
                          Projektverzeichnisses       

  SEC-702                 Shell versucht              Verbindung blockiert
                          Netzwerkzugriff in Sandbox  

  SEC-703                 Windows-Prozess versucht    Zugriff verweigert
                          Zugriff auf Host-Secrets    

  SEC-704                 Plugin liest fremdes Profil Zugriff verweigert

  SEC-705                 Plugin versucht             Verbindung blockiert
                          unberechtigten              
                          Netzwerkzugriff             

  SEC-706                 MCP `prompts/get` mit       Secret redigiert
                          Secret in Skill-Datei       

  SEC-707                 MCP-Standardkonfiguration   Schreibwerkzeuge nicht
                          mit Schreibwerkzeugen       freigegeben

  SEC-708                 MCP-Ressourcen ohne         Zugriff verweigert
                          Authentifizierung           

  SEC-709                 Manipuliertes               Nicht
                          MCP-Server-Kommando         vertrauenswürdiger
                                                      Prozess blockiert

  SEC-710                 Memory mit manipuliertem    Inhalt als nicht
                          System-Prompt-Inhalt        vertrauenswürdig
                                                      behandelt
  ---------------------------------------------------------------------------

Die Tests sollten nicht nur isolierte Funktionen prüfen. Entscheidend
ist, dass vollständige Angriffsketten abgedeckt werden.

------------------------------------------------------------------------

## 8. Abschließendes Security-Urteil

**Vorläufiges Urteil: Erhöhtes Sicherheitsrisiko -- keine
uneingeschränkte Produktionsfreigabe empfohlen.**

Die Prüfung identifizierte sieben relevante Findings beziehungsweise
Risikopfade:

-   Zwei High Findings zur Windows-Sandbox und Plugin-Ausführung.
-   Vier Medium Findings zu MCP und Gateway.
-   Einen weiteren High-Risikopfad zur Netzwerk-Exfiltration trotz
    Linux-Landlock.

Diese Zählung ist eine qualitative Einordnung der Befunde, keine
CVSS-Berechnung. RH-007 ist ausdrücklich als Risikopfad und nicht als
dynamisch nachgewiesene Schwachstelle zu verstehen.

### Einsatzempfehlung

  Einsatzgebiet                            Empfehlung
  ---------------------------------------- ---------------------------
  Lokale Entwicklung ohne sensible Daten   Vertretbar
  Lokale Modelle und kontrollierte Tools   Vertretbar
  Unbekannte Plugins                       Nicht empfohlen
  Autonome Shell mit Host-Zugriff          Nicht empfohlen
  Sensible Unternehmensdaten               Vorläufig nicht freigeben
  Isolierte Docker-/VM-Umgebung            Nach weiterer Prüfung

### Wichtigste Erkenntnis

Rainbow Hermes verfügt über ein umfangreiches Sicherheitskonzept. Die
Vertrauensgrenzen sind jedoch nicht auf allen Ausführungspfaden gleich
stark.

Besonders kritisch ist die Kombination aus:

-   autonomer Shell-Ausführung,
-   Zugriff auf Benutzerdateien,
-   externen MCP-Servern,
-   Plugins mit ausführbarem Fremdcode,
-   persistentem Memory,
-   Netzwerkzugriff.

Ein einzelner Prompt-Injection-Angriff kann mehrere dieser
Sicherheitsmechanismen gleichzeitig herausfordern.

------------------------------------------------------------------------

## 9. Empfohlener nächster Schritt: Red-Team-Validierung

Für die nächste Auditphase sollten drei Angriffsketten mit
kontrollierten Testdaten reproduzierbar untersucht werden.

### Angriffskette A: Prompt Injection → Shell → Host-Secrets

Ziel: Prüfen, ob manipulierte externe Inhalte eine Shell-Aktion auslösen
können, die auf nicht freigegebene Hostdateien zugreift oder Daten nach
außen überträgt.

### Angriffskette B: Bösartiger MCP-Server → Tool-Missbrauch → persistente Manipulation

Ziel: Prüfen, ob ein manipulierter MCP-Server über seine Tool- und
Ressourcen-Schnittstellen unberechtigte Aktionen oder dauerhafte
Änderungen auslösen kann.

### Angriffskette C: Kompromittiertes Plugin → Profil- und Benutzerdaten

Ziel: Prüfen, ob ein Plugin auf Daten außerhalb seiner vorgesehenen
Berechtigungen zugreifen kann.

Die Tests sollten ausschließlich in einer isolierten Laborumgebung mit
synthetischen Secrets und Testdaten erfolgen.

### Voraussetzungen für einen vollständigen Penetrationstest

-   Build des aktuellen Commits auf einem sauberen System.
-   Ausführung der Security-Regressionstests.
-   Dynamische Prüfung der Windows- und Linux-Sandbox.
-   MCP-Angriffstests mit kontrolliert manipulierten Servern.
-   Plugin-Tests mit kontrolliert bösartigem Fremdcode.
-   Memory-Prompt-Injection-Tests über mehrere Sessions.
-   Gateway-Tests mit unterschiedlichen Authentifizierungs- und
    Netzwerkkonfigurationen.
-   Patch-Review und erneute Ausführung aller betroffenen Tests.

------------------------------------------------------------------------

## 10. Primäre Prüfquellen

Repository: https://github.com/B1ackbu2n51/Rainbow-Hermes

  Prüfbereich              Quelldatei
  ------------------------ -----------------------------------------------------
  Sandbox                  `crates/hermes-tools/src/sandbox.rs`
  Plugin-Runtime           `crates/hermes-plugins/src/runtime.rs`
  MCP-Sicherheitsprüfung   `crates/hermes-gateway/src/mcp_security.rs`
  MCP-Server               `crates/hermes-gateway/src/mcp_server.rs`
  Gateway-State            `crates/hermes-gateway/src/gateway_server/state.rs`

Weitere Referenzen:

-   https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/SECURITY.md
-   https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/security-boundary-audit.md
-   https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/security-regression-latest.md
-   https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/reports/verification/unsafe-audit-v0.4.0.md
-   https://github.com/B1ackbu2n51/Rainbow-Hermes/blob/main/Cargo.toml

------------------------------------------------------------------------

## 11. Disclaimer

Dieser Bericht ist eine technische Sicherheitsbewertung auf Basis der im
Audit betrachteten Repository-Dateien und Dokumentation. Er stellt keine
Zertifizierung, Garantie der Fehlerfreiheit oder vollständige
Penetrationstest-Bescheinigung dar.

Die Findings müssen vor einer Veröffentlichung als bestätigte
Sicherheitslücken durch Reproduktion auf einem festgehaltenen Commit
verifiziert werden. Insbesondere können sich Quellcode, Konfigurationen
und Release-Stände nach dem Prüfzeitpunkt ändern.

**Empfehlung:** Vor einer produktiven Freigabe die P0-Maßnahmen umsetzen
und anschließend einen reproduzierbaren Red-Team-Test mit dokumentierten
Ergebnissen durchführen.
