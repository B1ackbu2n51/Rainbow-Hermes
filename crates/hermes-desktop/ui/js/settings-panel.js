// Deklarativer Settings-Katalog (aus index.html modularisiert)
(function (global) {
    'use strict';

    function createSettingsSections(themeCount, lang) {
        const count = Number.isFinite(Number(themeCount)) ? Number(themeCount) : 12;
        const sections = [
            {
                id: 'model', title: 'Modell', icon: '📦',
                subpages: [
                    { id: 'main', title: 'Hauptmodell', easy: true, fields: [
                        { key: 'model', label: 'Standard-Modell', hint: 'Wird für neue Konversationen verwendet.', type: 'text', def: '' },
                        { key: 'model_context_length', label: 'Kontextfenster des Hauptmodells (Überschreibung)', hint: 'Überschreibt das Kontextfenster (0 für automatische Erkennung).', type: 'number', def: '0' },
                        { key: 'agent.max_tokens_sync_context', label: 'Max Tokens an Kontextlänge koppeln (max_tokens = Kontextlänge)', hint: 'Gleicht max_tokens standardmäßig automatisch mit der eingestellten Kontextlänge ab.', type: 'boolean', def: true },
                        { key: 'agent.max_tokens', label: 'Max. Ausgabe-Tokens (agent.max_tokens)', hint: 'Maximale Ausgabe-Tokens pro Turn (wird bei aktiver Kopplung automatisch gleich der Kontextlänge gesetzt).', type: 'number', def: '32768' },
                        { key: 'agent.reasoning_effort', label: 'Denktiefe (Reasoning Effort)', hint: 'Denktiefe für Denkmodelle.', type: 'select', options: ['none', 'low', 'medium', 'high'], def: 'medium' },
                        { key: 'agent.service_tier', label: 'Service-Stufe (Service Tier)', hint: 'Prioritätsstufe beim Anbieter.', type: 'select', options: ['auto', 'default', 'flex'], def: 'auto' }
                    ]},
                    { id: 'fallbacks', title: 'Fallback-Modelle', fields: [
                        { key: 'fallback_providers', label: 'Fallback-Modelle', hint: 'Kommaseparierte Liste von provider:model Backups bei Ausfall.', type: 'text', def: 'local:qwen3.5-9b-evil,ollama:qwen2.5-coder' }
                    ]},
                    { id: 'auxiliary', title: 'Hilfsmodelle', fields: [
                        { key: 'auxiliary.compression.timeout', label: 'Timeout für Komprimierungs-Modell (s)', hint: 'Sekunden Wartezeit für Kontextkomprimierung.', type: 'number', def: '120' }
                    ]},
                    { id: 'moa', title: 'Mixture of Agents (MoA)', fields: [
                        { key: 'moa.enabled', label: 'MoA aktivieren', hint: 'Kombiniert Antworten mehrerer spezialisierter Modelle.', type: 'boolean', def: false },
                        { key: 'moa.reference_models', label: 'Referenz-Modelle (Berater)', hint: 'Kommaseparierte Liste provider:model — werden pro /moa-Turn parallel befragt. Ohne Eintrag bleibt /moa inaktiv.', type: 'text', def: 'local:qwen3.5-9b-evil,ollama:qwen2.5-coder' },
                        { key: 'moa.layers', label: 'MoA Layer-Tiefe', hint: 'Anzahl synthetisierender Schichten.', type: 'number', def: '2' }
                    ]},
                    { id: 'delegation', title: 'Subagenten-Delegation', fields: [
                        { key: 'delegation.model', label: 'Subagent-Modell', hint: 'Modell für delegierte Unteragenten.', type: 'text', def: 'qwen3.5-9b-evil' },
                        { key: 'delegation.provider', label: 'Subagent-Anbieter', hint: 'Anbieter für Unteragenten.', type: 'select', options: ['local', 'anthropic', 'openai', 'custom_endpoint'], def: 'local' },
                        { key: 'delegation.max_iterations', label: 'Max. Schritte pro Subagent', hint: 'Maximale Schritte eines Unteragenten.', type: 'number', def: '25' },
                        { key: 'delegation.max_concurrent_children', label: 'Parallele Subagenten', hint: 'Standard 1 (seriell) schont den lokalen GPU-KV-Cache; nur bei viel VRAM/Cloud erhöhen.', type: 'number', def: '1' },
                        { key: 'delegation.child_timeout_seconds', label: 'Subagent-Timeout (s)', hint: 'Timeout pro Subagent in Sekunden.', type: 'number', def: '300' }
                    ]},
                    { id: 'local-gguf', title: 'Benutzerdefinierte Endpunkte & Lokale Server', easy: true, customRenderer: 'localModelsManagerPanel' }
                ]
            },
            {
                id: 'chat', title: 'Chat', icon: '💬',
                subpages: [
                    {
                        id: 'behavior',
                        title: 'Profile, Persona & Verhalten',
                        easy: true,
                        keywords: 'profile profil soul soul.md agents agents.md user user.md memory memory.md persona persönlichkeit',
                        fields: [
                            { key: 'display.personality', label: 'Persönlichkeit (Stil)', hint: 'Standard-Assistenten-Stil für neue Konversationen.', type: 'select', options: ['Hermes', 'Helpful', 'Concise', 'Curious', 'Academic'], def: 'Hermes' },
                            { key: 'timezone', label: 'Zeitzone', hint: 'IANA-Zeitzone. Leer nutzt System-Zeitzone.', type: 'text', def: 'Europe/Berlin' },
                            { key: 'display.show_reasoning', label: 'Denkblöcke (Reasoning) anzeigen', hint: 'Denkprozesse und CoT-Blöcke im Chat anzeigen.', type: 'boolean', def: true },
                            { key: 'display.group_tool_calls', label: 'Toolcalls als Bereich gruppieren', hint: 'Fasst Tool-Aufrufe pro Antwort in einem einklappbaren Bereich vor dem Ergebnis zusammen.', type: 'boolean', def: true }
                        ]
                    },
                    { id: 'attachments', title: 'Dateianhänge & Bilder', fields: [
                        { key: 'agent.image_input_mode', label: 'Bildanhänge', hint: 'Wie Bildanhänge an das Modell gesendet werden.', type: 'select', options: ['auto', 'native', 'text'], def: 'auto' }
                    ]}
                ]
            },
            {
                id: 'appearance', title: 'Darstellung', icon: '🎨',
                subpages: [
                    { id: 'general', title: 'Allgemein & UI-Skalierung', easy: true, fields: [
                        { key: 'ui.experience_mode', label: 'Benutzermodus (Easy / Developer)', hint: 'Easy-Modus vereinfacht Einstellungen für KI-Einsteiger (ohne Konsole beim Start); Developer-Modus zeigt alle Profi-Optionen.', type: 'select', options: ['easy', 'developer'], def: 'easy' },
                        { key: 'ui.language', label: 'Oberflächensprache (Language)', hint: 'Sprache der Desktop-Oberfläche (Deutsch / Englisch; über Locale-Registry für weitere Sprachen erweiterbar).', type: 'select', options: ['de', 'en'], def: 'de' },
                        { key: 'appearance.mode', label: 'Theme-Modus', hint: 'Farbschema der Desktop-Oberfläche.', type: 'select', options: ['Dark', 'Light', 'System'], def: 'Dark' },
                        { key: 'appearance.vibrancy', label: 'Glass & Vibrancy Transparenz', hint: 'Aero/Mica Fenstertransparenz-Effekt.', type: 'boolean', def: true }
                    ]},
                    { id: 'theme', title: `Design & ${count} Theme-Presets`, easy: true, customRenderer: 'themeGrid' },
                    { id: 'typography', title: 'Typografie & Schriften', fields: [
                        { key: 'appearance.font_sans', label: 'UI-Schriftart', hint: 'System-Schriftart für Menüs.', type: 'text', def: 'Segoe UI, system-ui' },
                        { key: 'appearance.font_mono', label: 'Code-Schriftart', hint: 'Monospace-Schriftart für Terminal & Codeblöcke.', type: 'text', def: 'JetBrains Mono, Consolas' }
                    ]},
                    { id: 'window-layout', title: 'Fenster & Layout', fields: [
                        { key: 'appearance.default_layout', label: 'Standard-Layout', hint: 'Beim Start geladene Fensteranordnung.', type: 'select', options: ['default', 'terminal-deck', 'quad', 'focus'], def: 'default' }
                    ]},
                    { id: 'chat-display', title: 'Chat-Anzeige & User-Bubbles', fields: [
                        { key: 'appearance.compact_mode', label: 'Kompakte Nachrichten', hint: 'Verringert Abstände zwischen Nachrichten.', type: 'boolean', def: false },
                        { key: 'appearance.vibe_hearts', label: 'Vibe Hearts Animationen', hint: 'Zeigt lebendige Reaktions-Herzen.', type: 'boolean', def: true }
                    ]},
                    { id: 'pet', title: 'Begleiter (Pets)', easy: true, fields: [
                        { key: 'pet.enabled', label: 'Desktop Pet anzeigen', hint: 'Zeigt den animierten Begleiter am Bildschirmrand an.', type: 'boolean', def: false },
                        { key: 'pet.species', label: 'Begleiter (Katze)', hint: 'Wähle deinen Begleiter: Kira, Jule, Luna oder Darcy.', type: 'select', options: ['kira', 'jule', 'luna', 'darcy'], def: 'kira' },
                        { key: 'pet.scale', label: 'Pet Größe', hint: 'Skalierung des Begleiters.', type: 'range', min: '0.5', max: '2.0', step: '0.1', def: '1.0' },
                        { key: 'pet.sound', label: 'Interaktions-Feedback', hint: 'Visuelle und akustische Effekte bei Berührung.', type: 'boolean', def: true }
                    ]}
                ]
            },
            {
                id: 'workspace', title: 'Arbeitsbereich', icon: '🖥️',
                subpages: [
                    { id: 'projects', title: 'Projekte & Git-Erkennung', easy: true, fields: [
                        { key: 'terminal.cwd', label: 'Arbeitsverzeichnis', hint: 'Standard-Arbeitsverzeichnis für Terminal & Dateitools (leer = aktuelles Verzeichnis).', type: 'text', def: '' },
                        { key: 'desktop.repo_scan_enabled', label: 'Automatische Git-Repository-Erkennung', hint: 'Sucht lokale Ordner automatisch nach Git-Repositories ab.', type: 'boolean', def: true }
                    ]},
                    { id: 'shell', title: 'Shell-Umgebung & ConPTY', fields: [
                        { key: 'terminal.persistent_shell', label: 'Persistente Shell', hint: 'Variablen und Zustand zwischen Befehlen beibehalten.', type: 'boolean', def: true },
                        { key: 'terminal.env_passthrough', label: 'Umgebungsvariablen weiterreichen', hint: 'An den ConPTY-Runner weiterzureichende Umgebungsvariablen.', type: 'text', def: 'PATH,LOCALAPPDATA,TEMP' }
                    ]},
                    { id: 'files', title: 'Dateien & Ausführungslimits', fields: [
                        { key: 'code_execution.mode', label: 'Code-Ausführungsmodus', hint: 'Sicherheits-Geltungsbereich der Code-Ausführung.', type: 'select', options: ['project', 'strict'], def: 'project' },
                        { key: 'file_read_max_chars', label: 'Dateilese-Limit (Zeichen)', hint: 'Maximale Zeichenzahl pro Leseanforderung.', type: 'number', def: '128000' }
                    ]}
                ]
            },
            {
                id: 'safety', title: 'Sicherheit', icon: '🛡️',
                subpages: [
                    { id: 'effective-security', title: 'Effektive Sicherheitslage', easy: true, keywords: 'ampel security status sandbox floor audit effective', customRenderer: 'effectiveSecurityPanel' },
                    { id: 'approvals', title: 'Freigaben & Approvals', easy: true, fields: [
                        { key: 'approvals.mode', label: 'Freigabemodus (Approvals)', hint: 'Freigabeverhalten für Shell- und Toolbefehle.', type: 'select', options: ['smart', 'manual', 'off'], def: 'smart' },
                        { key: 'approvals.timeout', label: 'Freigabe-Timeout (s)', hint: 'Wartezeit für manuelle Freigaben in Sekunden.', type: 'number', def: '120' },
                        { key: 'command_allowlist', label: 'Befehls-Allowlist', hint: 'Kommaseparierte Liste immer erlaubter Befehle.', type: 'text', def: 'git status, cargo test, dir, ls' }
                    ]},
                    { id: 'privacy', title: 'Datenschutz & Privatsphäre', easy: true, keywords: 'security profile strict standard prompt guard fail_closed fail-closed schutz', fields: [
                        { key: 'security.profile', label: 'Sicherheitsprofil (Prompt Guard Fail-Closed)', hint: 'Zero-Trust CLI-geschützt (`rusty_hermes config set security.profile strict`). Im Profil "strict" sind Prompt Guard Fail-Closed, strenge Allowlist-Sperre und Live-Lease-Schutz dauerhaft aktiv.', type: 'select', options: ['standard', 'strict'], def: 'standard', cliOnly: true },
                        { key: 'security.prompt_guard.fail_closed', label: 'Prompt Guard Fail-Closed (Effektiver Status & CLI-Override)', hint: 'Im Sicherheitsprofil "strict" ist Fail-Closed automatisch aktiv. Das explizite Einzel-Flag ist Zero-Trust CLI-geschützt — nutze das Sicherheitsprofil oben für die bequeme Aktivierung über die Einstellungen.', type: 'boolean', def: false, cliOnly: true },
                        { key: 'security.redact_secrets', label: 'Secrets automatisch maskieren', hint: 'Erkannte API-Keys und Passwörter vor dem Modell maskieren.', type: 'boolean', def: true },
                        { key: 'security.allow_private_urls', label: 'Private/Lokale URLs erlauben', hint: 'Zugriff auf lokale IP-Adressen (127.0.0.1, LAN) gestatten (Zero-Trust: Änderung nur per CLI).', type: 'boolean', def: true, cliOnly: true },
                        { key: 'security.encrypt_secrets', label: 'At-Rest Schlüssel-Verschlüsselung (DPAPI / AEAD + OS-Keyring)', hint: 'Verschlüsselt API-Keys und Vault-Einträge lokal (Zero-Trust: Änderung nur per CLI).', type: 'boolean', def: true, cliOnly: true },
                        { key: 'security.enforce_fresh_deps', label: 'Aktuelle Versionen & CVE-Hinweise aktivieren', hint: 'Weist das Modell im System-Prompt an, aktuelle stabile/LTS-Versionen zu prüfen, auf CVEs hinzuweisen, Konsequenzen abzuwägen und vor Updates immer nachzufragen (kein Auto-Patching).', type: 'boolean', def: true }
                    ]},
                    { id: 'prompt-guard', title: 'Prompt Guard 2 & Stage-2 Shield', customRenderer: 'promptGuardPanel' },
                    { id: 'checkpoints', title: 'Dateisystem-Checkpoints', fields: [
                        { key: 'checkpoints.enabled', label: 'Datei-Checkpoints (Rollback)', hint: 'Automatische Rollback-Snapshots vor Dateiänderungen anlegen.', type: 'boolean', def: true }
                    ]}
                ]
            },
            {
                id: 'browser', title: 'Browser', icon: '🌐',
                subpages: [
                    // WP-8.2b: Echter Real-Profile-Panel (Status + Snapshot Create/Reset) statt Single-Boolean.
                    { id: 'profile', title: 'Browserprofil & Real Logins', customRenderer: 'browserProfilePanel' },
                    { id: 'network', title: 'Lokale & private URLs', fields: [
                        { key: 'browser.allow_private_urls', label: 'Browser-Zugriff auf lokale/private URLs', hint: 'Erlaubt dem Browser-Tool Zugriff auf lokale Webserver (:3000, :8080).', type: 'boolean', def: true },
                        { key: 'browser.auto_local_for_private_urls', label: 'Lokalen Browser für interne URLs nutzen', hint: 'Verwendet immer die lokale Chromium-Instanz für interne URLs.', type: 'boolean', def: true }
                    ]}
                ]
            },
            {
                id: 'permissions', title: 'Berechtigungen & Regeln', icon: '⚖️',
                subpages: [
                    { id: 'approvals', title: 'Smart Approvals & Freigaben', fields: [
                        { key: 'permissions.approval_mode', label: 'Freigabemodus (Live-PC & Host-Ordner)', hint: 'Wann der Agent bei Live-PC-Lease, 1-Shot oder RW-Host-Ordnern um Bestätigung fragen muss.', type: 'select', options: ['smart (kritische Aktionen)', 'immer (jede Aktion)', 'vertrauenswürdig (nur Warnungen)'], def: 'smart (kritische Aktionen)' },
                        { key: 'security.sandbox_approval_mode', label: 'Sandbox-Freigabemodus (2-Zonen)', hint: 'Separater Freigabemodus für echt isolierte Sandbox-Operationen (/sandbox & Container-Befehle ohne Lease). Standard bei Neuinstallation: auto (flüssiges Arbeiten in der Sandbox, während Live-PC/Ordner-Lease streng bleiben; im Profil strict stets deaktiviert).', type: 'select', options: ['auto', 'smart', 'manual', 'inherit'], def: 'inherit' },
                        { key: 'permissions.prompt_gatekeeper_mode', label: 'Chat-Rückfrage-Verhalten (Gatekeeper-Modus)', hint: 'Steuert, ob das Modell vor Tool-Calls zusätzlich im Chat rückfragt (Auto koppelt automatisch an den Freigabemodus: bei Smart/Manual übernimmt das UI-Modal).', type: 'select', options: ['auto', 'delegate_to_ui', 'plan_then_execute', 'chat_first'], def: 'auto' },
                        { key: 'permissions.auto_approve_readonly', label: 'Leseoperationen automatisch erlauben', hint: 'Dateien lesen und Git Status ohne Nachfrage erlauben.', type: 'boolean', def: true },
                        { key: 'permissions.allow_workspace_builds', label: 'Projekt-Builds & Tests automatisch erlauben', hint: 'Erlaubt unverkettete Build-/Test-Befehle (cargo build/test/clippy, npm run build/test, dotnet build/test, pytest) im aktiven Projektordner mit Audit-Protokoll (Standard: aus).', type: 'boolean', def: false },
                        { key: 'permissions.allow_workspace_scripts', label: 'Projekt-Skripte (scripts/*, build*.ps1) erlauben', hint: 'Erlaubt unverkettete Ausführung von Skripten innerhalb des Projektordners (./scripts/*, ./build*.ps1) ohne Symlink-Ausbruch, mit Audit-Protokoll (Standard: aus).', type: 'boolean', def: false },
                        { key: 'permissions.command_allowlist', label: 'Befehls-Whitelist (Kommasepariert)', hint: 'Befehle, die stets ohne Rückfrage ausgeführt werden dürfen.', type: 'text', def: 'git status, git diff, cargo check, cargo test, dir, ls, pwd' }
                    ]},
                    { id: 'sandbox', title: 'Dateisystem & Sandboxing', fields: [
                        { key: 'permissions.sandbox_mode', label: 'Dateisystem-Grenze (Sandbox-Bereich)', hint: 'Legt fest, auf welche Ordner der Agent maximal zugreifen darf (Standard: nur deine freigegebenen Projektordner & deren Unterordner; neue Entwürfe im Sandbox-Modus landen in /sandbox. Hinweis: unter Windows bietet erst wsl_bwrap oder docker/podman echte Container-Isolation — Zero-Trust: Änderung nur per CLI).', type: 'select', options: ['Projektordner & Unterverzeichnisse (Sicher)', 'Benutzerprofil (~)', 'Uneingeschränkt (Lokaler Admin)'], def: 'Projektordner & Unterverzeichnisse (Sicher)', cliOnly: true },
                        { key: 'permissions.sandbox_workspace_readonly', label: 'Projektordner in Sandbox standardmäßig Nur Lesen (RO)', hint: 'Schützt deine echten Projektordner im Sandbox-Modus vor versehentlichen Änderungen: der Agent darf dort lesen, speichert neue Dateien aber in /sandbox. Einzelne Ordner kannst du im Ordner-Dialog gezielt auf ✏️ Schreibbar (RW) schalten oder alle vorübergehend per Stufe-1 Ordner-Lease öffnen (Zero-Trust: globale Deaktivierung nur per CLI).', type: 'boolean', def: true, cliOnly: true },
                        { key: 'terminal.sandbox_always_mount_mode', label: 'Fester Austausch-Ordner / Immer-Mount (/shared)', hint: 'Bindet einen festen Ordner in JEDEM Chat automatisch in die Sandbox unter /shared ein (z. B. für Vorlagen, Daten oder Exporte). Standard: off (Aus); wahlweise ro (Nur Lesen) oder rw (Lesen & Schreiben).', type: 'select', options: ['off', 'ro', 'rw'], def: 'off' },
                        { key: 'terminal.sandbox_always_mount_dir', label: 'Pfad für Austausch-Ordner / Immer-Mount (/shared)', hint: 'Lokaler Ordnerpfad auf deinem PC, der als /shared in jeder Sandbox bereitsteht. Nur aktiv, wenn der Modus oben auf ro oder rw steht.', type: 'text', def: '' },
                        { key: 'permissions.sandbox_backend', label: 'Sandbox-Backend (OS / WSL2 / Container)', hint: 'Ausführungs-Isolation für Shell-Befehle. Hinweis: Windows "os" nutzt nur Job Objects (Prozess-/RAM-Limits) und bietet KEINE Dateisystem- oder Netzwerk-Namespace-Isolation; für untrusted/autonome Shell-Workloads wsl_bwrap (WSL2 Bubblewrap) oder docker/podman verwenden (Zero-Trust: Änderung nur per CLI).', type: 'select', options: ['os', 'bwrap', 'wsl_bwrap', 'docker', 'podman'], def: 'os', cliOnly: true },
                        { key: 'permissions.sandbox_image', label: 'Sandbox Container-Image (docker/podman)', hint: 'Container-Image für das docker-/podman-Sandbox-Backend. Empfohlen: hermes-sandbox:dev (bauen & aktivieren via `rusty_hermes sandbox build-image --activate`; weitere Presets: hermes-sandbox:minimal, python:3.14-slim, node:26-alpine, rust:1-bookworm — Zero-Trust: Änderung nur per CLI).', type: 'text', def: 'alpine:3.23', cliOnly: true },
                        { key: 'permissions.sandbox_max_memory_mb', label: 'Max. Speicher pro Prozess (MB)', hint: 'Speicherlimit für Kindprozesse (0 = deaktiviert).', type: 'number', def: '2048' },
                        { key: 'permissions.sandbox_max_processes', label: 'Max. Kindprozesse (PIDs-Limit)', hint: 'Maximale gleichzeitige Prozesse pro Befehl (Fork-Bomb-Schutz).', type: 'number', def: '64' },
                        { key: 'permissions.blocked_paths', label: 'Gesperrte Pfade', hint: 'Verzeichnisse, auf die der Agent unter keinen Umständen zugreifen darf.', type: 'text', def: 'C:\\Windows, C:\\Program Files, C:\\Users\\*\\.ssh' },
                        { key: 'permissions.prevent_destructive', label: 'Zerstörerische Befehle blockieren', hint: 'Blockiert rm -rf, del /f /s /q, format, diskpart automatisch.', type: 'boolean', def: true },
                        { key: 'permissions.allow_manual_override', label: 'Manuelle 1-Shot-Ausnahmefreigabe für gesperrte Befehle erlauben', hint: 'Wenn aktiv, darf bei blockierten/destruktiven Befehlen, Pfaden außerhalb des Arbeitsbereichs oder deaktivierten Tools interaktiv eine rote Einmal-Freigabe (1-Shot) beim Nutzer angefragt werden. Kritische System-/Credential-Schutzregeln (SSH, Vault, SAM/LSASS, Symlinks) bleiben immer hart gesperrt.', type: 'boolean', def: true }
                    ]},
                    { id: 'guardrails', title: 'Tool Loop & Guardrails', fields: [
                        { key: 'permissions.max_tool_loops', label: 'Maximale Werkzeug-Schritte pro Turn', hint: 'Stoppt Endlosschleifen bei Werkzeugaufrufen.', type: 'number', def: '30' },
                        { key: 'permissions.stagnation_detection', label: 'Loop- & Stagnations-Schutz', hint: 'Erkennt identische Fehler, wiederholte Tool-Aufrufe und Ping-Pong-Schleifen und lenkt das Modell automatisch um.', type: 'boolean', def: true },
                        { key: 'permissions.loop_recovery_attempts', label: 'Automatische Loop-Umlenkungen vor Stopp', hint: 'Wie oft das Modell bei erkannter Schleife automatisch umgelenkt wird, bevor die Ausführung gestoppt wird (0 = sofort stoppen, Standard: 3).', type: 'number', def: '3' },
                        { key: 'permissions.output_clip_chars', label: 'Maximaler Tool-Output (Zeichen)', hint: 'Schneidet Terminal-Ausgaben ab, um Kontextüberlauf zu verhindern.', type: 'number', def: '50000' }
                    ]},
                    { id: 'urls', title: 'URL- & Netzwerk-Regeln', fields: [
                        { key: 'permissions.allow_lan', label: 'LAN- und Intranet-Zugriff', hint: 'Erlaubt Netzwerkzugriffe auf 192.168.*, 10.* und 172.16.*.', type: 'boolean', def: true },
                        { key: 'permissions.allow_localhost', label: 'Localhost & Loopback (:1234, :8080)', hint: 'Erlaubt Verbindungen zu lokalen Servern.', type: 'boolean', def: true },
                        { key: 'permissions.url_domain_whitelist', label: 'Erlaubte externe Web-Domains', hint: 'Leer = Alle öffentlichen Domains erlaubt.', type: 'text', def: '' }
                    ]},
                    { id: 'secrets', title: 'Secret Redaction & Datenschutz', fields: [
                        { key: 'permissions.redact_api_keys', label: 'API-Keys und Tokens maskieren', hint: 'Erkennt sk-..., ghp_..., Bearer Tokens in Logs und maskiert sie.', type: 'boolean', def: true },
                        { key: 'permissions.redact_passwords', label: 'Passwörter in Befehlen maskieren', hint: 'Maskiert Parameter wie -p, --password und Passwörter.', type: 'boolean', def: true }
                    ]}
                ]
            },
            {
                id: 'memory', title: 'Speicher & Kontext', icon: '🧠',
                subpages: [
                    { id: 'persistent', title: 'Dauerhaftes Gedächtnis', fields: [
                        { key: 'memory.memory_enabled', label: 'Dauerhaftes Gedächtnis', hint: 'Speichert wichtige Erkenntnisse dauerhaft für zukünftige Sessions.', type: 'boolean', def: true },
                        { key: 'memory.auto_extract', label: 'Automatischer Hintergrund-Extraktor', hint: 'Extrahiert nach jedem relevanten Chat-Turn automatisch dauerhafte Fakten & Präferenzen im Hintergrund nach MEMORY.md / USER.md.', type: 'boolean', def: true },
                        { key: 'memory.extract_model', label: 'Extraktor-Modell (Optional)', hint: 'Optionales leichtes Modell für die Memory-Extraktion (leer = aktives Hauptmodell).', type: 'text', def: '' },
                        { key: 'memory.user_profile_enabled', label: 'Nutzerprofil (USER.md)', hint: 'Führt ein kompaktes Profil deiner Präferenzen.', type: 'boolean', def: true },
                        { key: 'memory.memory_char_limit', label: 'Gedächtnis-Budget (Zeichen)', hint: 'Maximales Zeichenbudget für Erinnerungen.', type: 'number', def: '32000' }
                    ]},
                    { id: 'context', title: 'Kontext & Komprimierung', fields: [
                        { key: 'context.engine', label: 'Kontext-Engine', hint: 'Strategie: compressor (LLM-Summary), default (Vorschau-Fallback) oder off.', type: 'select', options: ['compressor', 'default', 'off'], def: 'compressor' },
                        { key: 'compression.enabled', label: 'Automatische Komprimierung', hint: 'Komprimiert ältere Nachrichten automatisch bei langem Kontextverlauf.', type: 'boolean', def: true },
                        { key: 'compression.mode', label: 'Komprimierungs-Modus (Fazit / Checkpoint)', hint: 'fazit = fasst ausschließlich sichtbare Antworten zwischen Denkblöcken + kompakte Tool-Ergebnisse zusammen (ohne alte <think>-Blöcke, Prefix-Cache-schonend).', type: 'select', options: ['fazit', 'checkpoint'], def: 'fazit' },
                        { key: 'compression.max_active_tokens', label: 'Max. aktive Tokens / VRAM-Schutzdeckel (0 = Aus)', hint: 'Standardmäßig deaktiviert (0 = Aus). Optional bis 1M+ Tokens setzbar, um die Auto-Compaction-Schwelle bei knappen VRAM-Budgets zu begrenzen.', type: 'number', step: '8192', min: '0', max: '2097152', def: '0' },
                        { key: 'agent.freeze_session_system_prompt', label: 'System-Prompt pro Session einfrieren (KV-Cache)', hint: 'Hält api_messages[0] über die gesamte Session byte-identisch, damit LM Studio, Anthropic, OpenAI & Gemini hohe KV-Cache-Trefferquoten erreichen.', type: 'boolean', def: true },
                        { key: 'agent.reasoning_echo', label: 'Reasoning-Echo im Verlauf (KV-Cache-Präfix)', hint: 'auto = bei lokalen Servern (LM Studio / Qwen4) aktiv, damit <think>-Blöcke byte-identisch im KV-Cache-Präfix bleiben.', type: 'select', options: ['auto', 'true', 'false'], def: 'auto' },
                        { key: 'compression.timeout', label: 'Komprimierungs-Timeout (Sekunden)', hint: 'Maximale Wartezeit für Kontextkomprimierung (synchronisiert mit Hilfsmodell-Timeout).', type: 'number', step: '1', min: '5', def: '120' },
                        { key: 'compression.context_length', label: 'Kontextfenster (Tokens)', hint: 'Kontextfenster des Hauptmodells in Tokens — Basis für das Kompressions-Budget.', type: 'number', step: '1024', min: '1024', def: '32768' },
                        { key: 'compression.threshold_percent', label: 'Komprimierungs-Schwelle (Anteil)', hint: 'Anteil am Kontextfenster, ab dem komprimiert wird (0.1–0.95).', type: 'number', step: '0.05', min: '0.1', max: '0.95', def: '0.5' },
                        { key: 'compression.model', label: 'Komprimierungs-Modell', hint: 'Optionales Modell für die LLM-Zusammenfassung (leer = Hauptmodell).', type: 'text', def: '' },
                        { key: 'compression.micro_compact', label: 'Micro-Compaction aktivieren (Opt-in)', hint: 'Faltet ältere einzelne Exchanges rollierend vor dem Threshold zusammen (kann Provider-Präfix-Caches brechen).', type: 'boolean', def: false },
                        { key: 'compression.micro_compact_every_n_turns', label: 'Micro-Compact Intervall (Turns)', hint: 'Nach wie vielen User-Turns ein Micro-Compaction-Durchlauf prüft.', type: 'number', step: '1', min: '1', def: '1' },
                        { key: 'compression.micro_compact_defrag_threshold_tokens', label: 'Micro-Compact Defrag-Schwelle (Tokens)', hint: 'Ab dieser Größe wird die rollierende Micro-Summary neu defragmentiert.', type: 'number', step: '100', min: '200', def: '2000' },
                        { key: 'agent.kv_cache_affinity', label: 'KV-/Prompt-Cache Slot-Affinität', hint: 'Bindet Sessions über prompt_cache_key / cache_prompt an denselben Server-Cache-Slot.', type: 'boolean', def: true },
                        { key: 'agent.kv_slots', label: 'Parallele Server KV-Slots — Anzahl (llama.cpp)', hint: 'Anzahl paralleler Slots (Slot-IDs sind 0-basiert: 1 = Server-Auto/Slot 0, 2 = id_slot 0..1, 4 = 0..3). Bei LM Studio Unified KV Cache ist 1 (Auto) meist optimal.', type: 'number', step: '1', min: '1', def: '1' }
                    ]}
                ]
            },
            {
                id: 'voice', title: 'Sprache (Voice)', icon: '🎙️',
                subpages: [
                    { id: 'conversation', title: 'Sprachunterhaltung & GPT-Live', fields: [
                        { key: 'voice.voice_chat_mode', label: 'Sprachchat-Modus', hint: 'Chained (STT -> Hermes -> TTS) oder GPT-Live Vollduplex.', type: 'select', options: ['chained', 'gpt-live'], def: 'chained' },
                        { key: 'voice.max_recording_seconds', label: 'Max. Aufnahmedauer (s)', hint: 'Maximale Aufnahmedauer in Sekunden.', type: 'number', def: '60' }
                    ]},
                    { id: 'transcription', title: 'Sprache zu Text (STT)', easy: true, fields: [
                        { key: 'stt.enabled', label: 'Sprache zu Text (STT)', hint: 'Aktiviert Sprachaufnahme im Composer.', type: 'boolean', def: true },
                        { key: 'stt.provider', label: 'STT-Anbieter', hint: 'Transkriptionsdienst.', type: 'select', options: ['local', 'groq', 'openai', 'elevenlabs'], def: 'local' },
                        { key: 'stt.local.model', label: 'Whisper-Modell (Lokal)', hint: 'Modellgröße für lokales faster-whisper (base wird vom Installer vorgeladen).', type: 'select', options: ['tiny', 'base', 'small', 'medium', 'large-v3'], def: 'base' }
                    ]},
                    { id: 'speech', title: 'Text zu Sprache (TTS)', easy: true, fields: [
                        { key: 'voice.auto_tts', label: 'Antworten automatisch vorlesen (TTS)', hint: 'Antworten automatisch vorlesen.', type: 'boolean', def: false },
                        { key: 'tts.provider', label: 'TTS-Anbieter', hint: 'Synthese-Dienst (edge/piper/windows ohne API-Key; piper komplett offline).', type: 'select', options: ['edge', 'piper', 'windows', 'openai', 'elevenlabs'], def: 'edge' }
                    ]}
                ]
            },
            {
                id: 'advanced', title: 'Erweitert', icon: '🔧',
                subpages: [
                    { id: 'desktop', title: 'Desktop & Start', fields: [
                        { key: 'updates.non_interactive_local_changes', label: 'Lokale Git-Änderungen bei Updates', hint: 'Verhalten bei Updates (stash oder discard).', type: 'select', options: ['stash', 'discard'], def: 'stash' }
                    ]},
                    { id: 'runtime', title: 'Agent-Limits & Retries', fields: [
                        { key: 'agent.max_iterations', label: 'Max. Agent-Iterationen (kanonisch)', hint: 'Kanonische Obergrenze der Werkzeug-Iterationen pro Turn.', type: 'number', def: '40' },
                        { key: 'agent.max_turns', label: 'Max. Agent-Schritte (Legacy-Alias)', hint: 'Maximale Werkzeug-Aufrufschritte pro Prompt.', type: 'number', def: '40' },
                        { key: 'agent.api_max_retries', label: 'API-Wiederholungsversuche', hint: 'Wiederholungsversuche bei Verbindungsfehlern.', type: 'number', def: '3' }
                    ]},
                    { id: 'tools', title: 'Tool-Zugriff & Enforcement', fields: [
                        { key: 'toolsets', label: 'Aktivierte Toolsets (Legacy-Override)', hint: 'Leer lassen — Einzelschalter & Presets unter Command Center → Fähigkeiten → Toolsets steuern die aktiven Werkzeuggruppen. Nur bei Bedarf als kommaseparierte Legacy-Liste setzen.', type: 'text', def: '' },
                        { key: 'skills.auto_preload', label: 'Automatische Skill-Vorauswahl (Auto-Preload)', hint: 'Wählt passende Skills anhand von Prompt & Projektpfad automatisch vor dem ersten Modell-Aufruf aus und lädt sie kompakt vor (KV-Cache-schonend).', type: 'boolean', def: true },
                        { key: 'skills.auto_preload_max', label: 'Max. vorgeladene Skills pro Turn', hint: 'Obergrenze automatisch vorgeladener Skills pro Nachricht (0–8, Standard: 3).', type: 'number', min: '0', max: '8', def: '3' }
                    ]},
                    { id: 'terminal', title: 'Terminal-Backend', fields: [
                        { key: 'terminal.backend', label: 'Ausführungs-Backend (Host / Fremd-Container / SSH)', hint: 'Standard: „local“ (nutzt automatisch die lokale Hermes-Sandbox aus Berechtigungen & Regeln). Nur auf docker/ssh/modal/daytona/vercel umstellen, wenn Befehle in einem bestehenden Fremd-Container oder Remote-System laufen sollen (kein stiller lokaler Fallback).', type: 'select', options: ['local', 'docker', 'ssh', 'modal', 'daytona', 'vercel'], def: 'local' },
                        { key: 'terminal.docker_container', label: 'Bestehender Docker-Container für docker exec (nicht Hermes-Sandbox)', hint: 'Pflichtfeld bei Backend „docker“ — Name oder ID eines bereits laufenden Containers (ausgeführt via docker exec -i).', type: 'text', def: '', showWhenBackend: 'docker' },
                        { key: 'terminal.docker_workdir', label: 'Arbeitsverzeichnis im Ziel-Container (docker exec -w)', hint: 'Optionaler Container-Pfad für docker exec -w.', type: 'text', def: '', showWhenBackend: 'docker' },
                        { key: 'terminal.ssh_host', label: 'SSH Zielhost (user@host)', hint: 'Pflichtfeld bei Backend „ssh“ (nicht-interaktives BatchMode=yes).', type: 'text', def: '', showWhenBackend: 'ssh' },
                        { key: 'terminal.ssh_port', label: 'SSH Port', hint: 'Optionaler TCP-Port für SSH-Verbindungen.', type: 'number', def: '22', showWhenBackend: 'ssh' },
                        { key: 'terminal.ssh_identity_file', label: 'SSH Key-Datei (-i)', hint: 'Optionaler Pfad zum privaten SSH-Schlüssel.', type: 'text', def: '', showWhenBackend: 'ssh' }
                    ]},
                    { id: 'output', title: 'Ausgabelimits', fields: [
                        { key: 'tool_output.max_bytes', label: 'Terminal-Ausgabelimit (Bytes)', hint: 'Puffergröße für Terminal-Ausgaben.', type: 'number', def: '100000' }
                    ]}
                ]
            },
            {
                id: 'providers', title: 'Anbieter', icon: '⚡',
                subpages: [
                    { id: 'oauth-portal', title: 'OAuth-Logins & Nous Portal', customRenderer: 'providerOauthPortalPanel' },
                    { id: 'accounts', title: 'Konten & Portal-Profil', fields: [
                        { key: 'providers.active_account', label: 'Aktiver Account', hint: 'Angemeldeter lokaler oder Community-Account.', type: 'text', def: 'Gast (Lokal)' }
                    ]},
                    { id: 'keys', title: 'API-Schlüssel', easy: true, fields: [
                        { key: 'CUSTOM_API_KEY', label: 'Eigener API-Schlüssel (OpenAI-kompatibel)', hint: 'Zugangsschlüssel für lokale Proxies oder Drittanbieter.', type: 'password', def: '' },
                        { key: 'DEEPSEEK_API_KEY', label: 'DeepSeek API Key', hint: 'Zugangsschlüssel für DeepSeek V3 / R1 (api.deepseek.com).', type: 'password', def: '' },
                        { key: 'ANTHROPIC_API_KEY', label: 'Anthropic API Key', hint: 'Claude 3.7 Sonnet / Opus Zugriff.', type: 'password', def: '' },
                        { key: 'OPENAI_API_KEY', label: 'OpenAI API Key', hint: 'Zugangsschlüssel für GPT-4o / o1 / o3-mini.', type: 'password', def: '' },
                        { key: 'GEMINI_API_KEY', label: 'Google Gemini API Key', hint: 'Zugangsschlüssel für Google Gemini 2.0 Flash / Pro.', type: 'password', def: '' },
                        { key: 'OPENROUTER_API_KEY', label: 'OpenRouter API Key', hint: 'Aggregator für Hunderte Cloud-Modelle.', type: 'password', def: '' },
                        { key: 'GROQ_API_KEY', label: 'Groq API Key', hint: 'Ultra-schnelle LPU-Inferenz für Llama 3.3 / DeepSeek.', type: 'password', def: '' },
                        { key: 'MISTRAL_API_KEY', label: 'Mistral AI API Key', hint: 'Zugangsschlüssel für Mistral Large & Codestral.', type: 'password', def: '' },
                        { key: 'TOGETHER_API_KEY', label: 'Together AI API Key', hint: 'Cloud-Hosting für Open-Source Modelle.', type: 'password', def: '' },
                        { key: 'XAI_API_KEY', label: 'xAI API Key', hint: 'Zugangsschlüssel für Grok 2 & Grok 3.', type: 'password', def: '' },
                        { key: 'OLLAMA_BASE_URL', label: 'Ollama REST Basis-URL', hint: 'Lokale REST-URL für Ollama (Standard: http://127.0.0.1:11434/v1).', type: 'text', def: 'http://127.0.0.1:11434/v1' },
                        { key: 'LMSTUDIO_BASE_URL', label: 'LM Studio REST Basis-URL', hint: 'Lokale REST-URL für LM Studio (Standard: http://127.0.0.1:1234/v1).', type: 'text', def: 'http://127.0.0.1:1234/v1' }
                    ]},
                    { id: 'custom-endpoints', title: 'Benutzerdefinierte Endpunkte', customRenderer: 'customEndpoints' },
                    { id: 'local', title: 'Lokale Inferenz-Server (:1234/:11434)', easy: true, customRenderer: 'localInference' }
                ]
            },
            {
                id: 'gateway', title: 'Gateways', icon: '🌐',
                subpages: [
                    { id: 'connection', title: 'Dieses Fenster', fields: [
                        { key: 'gateway.port', label: 'Gateway Port', hint: 'Lokaler Axum-Port für Desktop-Kommunikation (Zero-Trust: Änderung nur per CLI).', type: 'number', def: '8808', cliOnly: true },
                        { key: 'gateway.ws_status', label: 'WebSocket Status', hint: 'Status des internen Nachrichtenbusses.', type: 'text', def: 'Verbunden (127.0.0.1)', cliOnly: true }
                    ]},
                    { id: 'devices', title: 'Gespeicherte Verbindungen', fields: [
                        { key: 'gateway.remote_sync', label: 'Remote-Gateway-Sync (LAN)', hint: 'Erlaubt Zugriff von anderen Geräten im LAN (Zero-Trust: Änderung nur per CLI).', type: 'boolean', def: false, cliOnly: true }
                    ]},
                    { id: 'managed-updates', title: 'Remote-Updates', fields: [
                        { key: 'gateway.auto_restart', label: 'Auto-Neustart bei Update (Deaktiviert)', hint: 'Startet den Dienst nach Updates automatisch neu (Zero-Trust: Änderung nur per CLI).', type: 'boolean', def: false, cliOnly: true }
                    ]}
                ]
            },
            {
                id: 'web-access', title: 'Web-Zugriff (LAN)', icon: '🔗',
                subpages: [
                    { id: 'sharing', title: 'Lokales Netzwerk Freigabe', fields: [
                        { key: 'webaccess.enabled', label: 'Web-App im LAN bereitstellen', hint: 'Erlaubt das Öffnen der UI von Telefon oder Zweit-PC aus.', type: 'boolean', def: false },
                        { key: 'webaccess.port', label: 'Web-Port', hint: 'Lokaler HTTP-Port.', type: 'number', def: '8809' }
                    ]},
                    { id: 'security', title: 'PIN-Authentifizierung & Token', fields: [
                        { key: 'webaccess.pin', label: 'Zugangs-PIN', hint: 'Sicherheits-PIN für LAN-Clients.', type: 'password', def: '' }
                    ]}
                ]
            },
            {
                id: 'notifications', title: 'Benachrichtigungen', icon: '🔔',
                subpages: [
                    { id: 'alerts', title: 'Desktop-Hinweise & Toasts', easy: true, fields: [
                        { key: 'notify.desktop_enabled', label: 'Desktop-Benachrichtigungen', hint: 'Windows-Toast Benachrichtigungen bei Aufgabenvollendung.', type: 'boolean', def: true },
                        { key: 'notify.approval_required', label: 'Hinweis bei Freigabebedarf', hint: 'Benachrichtigt dich sofort, wenn ein Befehl Freigabe benötigt.', type: 'boolean', def: true }
                    ]},
                    { id: 'sounds', title: 'Töne & Feedback', fields: [
                        { key: 'notify.sound_enabled', label: 'Hinweiston abspielen', hint: 'Akustisches Feedback bei wichtigen Ereignissen.', type: 'boolean', def: false }
                    ]}
                ]
            },
            {
                id: 'keybinds', title: 'Tastaturkürzel', icon: '⌨️',
                subpages: [
                    { id: 'shortcuts', title: 'Tastenbelegung', customRenderer: 'keybindsTable' },
                    { id: 'hud-gesture', title: 'HUD-Geste', fields: [
                        { key: 'keybind.hud_modifier', label: 'HUD Aktivator-Taste', hint: 'Taste für das schwebende Schnellzugriffs-HUD.', type: 'select', options: ['Alt', 'Control', 'Meta'], def: 'Alt' }
                    ]},
                    { id: 'screen-capture', title: 'Bildschirmaufnahme', fields: [
                        { key: 'keybind.screenshot', label: 'Screenshot an Chat senden', hint: 'Direktaufnahme des Bildschirms für Bild-Prompts.', type: 'text', def: 'Ctrl+Shift+S' }
                    ]}
                ]
            },
            {
                id: 'vault', title: 'Passwörter & Logins', icon: '🔑',
                subpages: [
                    { id: 'credentials', title: 'Gespeicherte Zugangsdaten', customRenderer: 'vaultCredentials' },
                    { id: 'sources', title: 'Passwortmanager-Quellen', fields: [
                        { key: 'vault.backend', label: 'Aktives Backend', hint: 'At-Rest Secret-Backend (Windows DPAPI / Linux AEAD + OS-Keyring).', type: 'text', def: 'OS Keyring / DPAPI / AEAD' },
                        { key: 'vault.integration', label: 'Manager Synchronisation', hint: 'Abfrage von Secrets aus externem Tresor.', type: 'select', options: ['None', '1Password', 'Bitwarden', 'KeePass'], def: 'None' }
                    ]}
                ]
            },
            {
                id: 'sessions', title: 'Sessions & Archiv', icon: '📁',
                subpages: [
                    { id: 'archived', title: 'Archiv & Aufbewahrung', fields: [
                        { key: 'sessions.retention_days', label: 'Aufbewahrungsdauer (Tage)', hint: 'Tage bis automatische Archivierung greift.', type: 'number', def: '90' },
                        { key: 'sessions.auto_archive', label: 'Automatisch archivieren', hint: 'Inaktive Sessions in das Archiv verschieben.', type: 'boolean', def: true }
                    ]},
                    { id: 'default-directory', title: 'Standard-Projektordner', fields: [
                        { key: 'sessions.default_path', label: 'Basisordner für Sessions', hint: 'Standard-Verzeichnis für neu erstellte Projekte.', type: 'text', def: 'C:\\AI' }
                    ]}
                ]
            },
            {
                id: 'plugins', title: 'Desktop-Plugins', icon: '🧩',
                subpages: [
                    { id: 'installed', title: 'Installierte Plugins', customRenderer: 'pluginsInstalled' },
                    { id: 'marketplace', title: 'Plugin-Marktplatz', customRenderer: 'pluginsMarketplace' },
                    { id: 'developer', title: 'Entwicklermodus', fields: [
                        { key: 'plugins.dev_mode', label: 'Plugin-Entwicklermodus', hint: 'Erlaubt das Laden lokaler unzertifizierter Plugins.', type: 'boolean', def: false },
                        { key: 'plugins.hot_reload', label: 'Hot Reload bei Dateiänderung', hint: 'Lädt Plugin-Code nach Speichern sofort neu.', type: 'boolean', def: true }
                    ]}
                ]
            },
            {
                id: 'about', title: 'Version & Updates', icon: 'ℹ️',
                subpages: [
                    { id: 'updates', title: 'Updates & Version', easy: true, customRenderer: 'updatesDisabledSection' },
                    { id: 'uninstall', title: 'Deinstallieren & Bereinigen', easy: true, customRenderer: 'uninstallSection' }
                ]
            }
        ];
        if (typeof global.localizeSettingsSections === 'function') {
            return global.localizeSettingsSections(sections, lang, count);
        }
        return sections;
    }

    function settingsTxt(key, fallback, vars, lang) {
        if (typeof global.hermesSettingsText === 'function') {
            return global.hermesSettingsText(key, fallback, vars, lang);
        }
        if (vars && typeof vars === 'object') {
            return String(fallback).replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) =>
                Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m
            );
        }
        return fallback;
    }

    function resolveFailClosedStatus(cfg, lang) {
        const map = (cfg && typeof cfg === 'object') ? cfg : {};
        const rawProfile = String(map['security.profile'] || 'standard').trim().toLowerCase();
        const profile = rawProfile === 'strict' ? 'strict' : 'standard';
        const rawExplicit = map['security.prompt_guard.fail_closed'];
        const explicitFailClosed = rawExplicit === true
            || String(rawExplicit || '').trim().toLowerCase() === 'true'
            || String(rawExplicit || '').trim() === '1';
        const effectiveFailClosed = profile === 'strict' || explicitFailClosed;
        const reason = explicitFailClosed && profile === 'strict'
            ? settingsTxt('fc_reason_both', 'Profil "strict" + CLI-Override', null, lang)
            : profile === 'strict'
                ? settingsTxt('fc_reason_strict', 'Sicherheitsprofil "strict"', null, lang)
                : explicitFailClosed
                    ? settingsTxt('fc_reason_cli', 'CLI-Override (security.prompt_guard.fail_closed=true)', null, lang)
                    : settingsTxt('fc_reason_std', 'Standardprofil (Fail-Open)', null, lang);
        return {
            profile,
            explicitFailClosed,
            effectiveFailClosed,
            reason,
        };
    }

    function formatFailClosedBadge(cfg, lang) {
        const st = resolveFailClosedStatus(cfg, lang);
        return st.effectiveFailClosed
            ? {
                active: true,
                text: settingsTxt('fc_badge_active', `🔒 Effektiv: Fail-Closed AKTIV (${st.reason})`, { reason: st.reason }, lang),
                bg: 'rgba(34,197,94,0.16)',
                color: '#4ade80',
                status: st,
            }
            : {
                active: false,
                text: settingsTxt('fc_badge_open', `⚠ Effektiv: Fail-Open (${st.reason})`, { reason: st.reason }, lang),
                bg: 'rgba(245,158,11,0.14)',
                color: '#fbbf24',
                status: st,
            };
    }

    const securitySettingsApi = {
        resolveFailClosedStatus,
        formatFailClosedBadge,
    };

    global.createSettingsSections = createSettingsSections;
    global.HermesSecuritySettings = securitySettingsApi;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = { createSettingsSections, HermesSecuritySettings: securitySettingsApi };
    }
})(typeof window !== 'undefined' ? window : globalThis);
