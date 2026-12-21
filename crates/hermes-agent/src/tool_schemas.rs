use crate::{AgentLoop, RunToolSelection};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::HashMap;

impl AgentLoop {
    /// Werkzeugdefinitionen für OpenAI-kompatible Funktionsaufrufe
    pub fn get_tools_schema() -> Vec<Value> {
        let mut tools = vec![
            json!({
                "type": "function",
                "function": {
                    "name": "terminal_exec",
                    "description": if cfg!(target_os = "windows") {
                        "Führt `cmd` im Host-/OS-Modus direkt in Windows PowerShell 5.1 (UTF-8) aus (KEIN äußeres `powershell -Command`, KEIN `&&`/`||`, KEIN `/dev/null`, KEIN `head`/`df`/`find`, KEIN `/workspace` — nutze `;`, `$null`, `Select-Object -First`; bei aktivem Docker-/WSL-Sandbox-Backend siehe Laufzeit-Block im System-Prompt). Bevorzuge für reines Datei-Lesen/Suchen immer `fs_read`/`fs_list`/`search_files` (spart Live-PC-Freigaben!). Mit background=true startet der Befehl im Hintergrund."
                    } else {
                        "Führt `cmd` direkt in `bash -c` (UTF-8) auf diesem Unix/Linux-System aus, um Systeminformationen abzufragen, Dateien zu zählen oder Tests zu starten. Mit background=true startet der Befehl im Hintergrund (liefert Job-ID statt Ausgabe)."
                    },
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "cmd": {
                                "type": "string",
                                "description": if cfg!(target_os = "windows") {
                                    "Der direkt auszuführende PowerShell-5.1-Befehl (im Host-Modus: z. B. '(Get-ChildItem -Path D:\\proj -File).Count', KEIN &&/||/head/df) bzw. POSIX-Befehl bei aktivem Docker/WSL-Sandbox-Backend"
                                } else {
                                    "Der direkt auszuführende Bash-Befehl (z. B. 'ls -la' oder 'find . -maxdepth 2 -type f | wc -l')"
                                }
                            },
                            "background": {
                                "type": "boolean",
                                "description": "true: Befehl im Hintergrund starten (liefert Job-ID; nur für Daemons/Endlos-Prozesse — bei Befehlen unter 60s wie 15s-Captures bevorzugt background=false nutzen oder direkt danach process_manage(action=wait) aufrufen)"
                            },
                            "execution_target": {
                                "type": "string",
                                "enum": ["sandbox", "live_host"],
                                "description": "Standard: 'sandbox' (isoliert auf Workspace + Scratch). 'live_host' führt einen Befehl auf dem echten Host-PC aus — erfordert vorherige Aktivierung von '⚡ Live-PC' durch den Nutzer in der Chat-Leiste plus explizite 1-Shot-Freigabe. Bei Sandbox-Blockade KEINE Workarounds probieren, sondern direkt um Freigabe bitten."
                            }
                        },
                        "required": ["cmd"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "process_manage",
                    "description": "Verwaltet Hintergrund-Jobs (gestartet mit terminal_exec background=true). Aktionen: list, poll (Status + neue Ausgabe), wait (blockiert bis fertig oder Timeout), kill, log (komplette Ausgabe).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["list", "poll", "wait", "kill", "log"],
                                "description": "Die durchzuführende Aktion"
                            },
                            "id": {
                                "type": "string",
                                "description": "Job-ID (z. B. 'job_1a2b3c4d'), erforderlich für poll/wait/kill/log"
                            },
                            "timeout_secs": {
                                "type": "integer",
                                "description": "Maximale Wartezeit in Sekunden, nur für action=wait (Standard 60, max. 300)"
                            }
                        },
                        "required": ["action"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "fs_list",
                    "description": "Listet Dateien und Verzeichnisse in einem lokalen Pfad auf.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Der Verzeichnispfad (z. B. 'G:\\med' oder 'C:\\AI')"
                            }
                        },
                        "required": ["path"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "fs_read",
                    "description": "Liest den Textinhalt einer lokalen Datei und liefert immer 1-basierte Zeilennummern (N|...). Standard ohne limit: 400 Zeilen (mit explizitem limit bis 2000 Zeilen). Für sehr große/generierte Dateien erst search_files nutzen.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Pfad zur Datei"
                            },
                            "offset": {
                                "type": "integer",
                                "description": "Startzeile, 1-basiert (Standard: 1)"
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximale Anzahl Zeilen (Standard ohne Angabe: 400; explizit bis 2000)"
                            }
                        },
                        "required": ["path"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "fs_write",
                    "description": "Schreibt oder modifiziert eine lokale Datei. Alternativ zu `content` kopiert `source_path` (z. B. `/sandbox/datei.cs` oder `/attachments/datei.cs`) Rohbytes verlustfrei 1:1 inkl. UTF-8-BOM & CRLF.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Zielpfad der Datei" },
                            "content": { "type": "string", "description": "Zu schreibender Textinhalt (erforderlich, sofern `source_path` nicht gesetzt ist)" },
                            "source_path": { "type": "string", "description": "Optionaler Quellpfad für verlustfreies 1:1-Byte-Kopieren (z. B. '/sandbox/out.cs' -> Projektordner) ohne `content` neu zu generieren" }
                        },
                        "required": ["path"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "git_status",
                    "description": "Zeigt den aktuellen Git-Status (geänderte, hinzugefügte oder ungetrackte Dateien) eines Repositories an.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Pfad zum Git-Repository (Standard: '.')"
                            }
                        }
                    }
                }
            }),
            // WP-1.2: Upstream-format schema (tools/todo_tool.py) — see hermes_tools::tool_schemas.
            json!({
                "type": "function",
                "function": hermes_tools::tool_schemas::todo_list_schema()
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "search_files",
                    "description": "Sucht in Dateien: target=content (Regex-Suche im Dateiinhalt, optional mit file_glob-Filter) oder target=files (Dateinamen-Glob wie *.rs). Überspringt Build-/Junk-Verzeichnisse.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pattern": {
                                "type": "string",
                                "description": "Regex (target=content) oder Dateiname-Glob (target=files, z. B. '*.rs')"
                            },
                            "target": {
                                "type": "string",
                                "enum": ["content", "files"],
                                "description": "Suchmodus: 'content' = Dateiinhalte, 'files' = Dateinamen"
                            },
                            "path": {
                                "type": "string",
                                "description": "Basisverzeichnis (Standard '.')"
                            },
                            "file_glob": {
                                "type": "string",
                                "description": "Optional: nur Dateien mit passendem Namen durchsuchen (z. B. '*.py'), nur bei target=content"
                            },
                            "exclude": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optionale Ausschluss-Globs für Ordner/Dateien (z. B. ['Deploy/**', '_backup_*', '*.min.js'])"
                            },
                            "case_insensitive": {
                                "type": "boolean",
                                "description": "Optional (nur target=content): true ignoriert Groß-/Kleinschreibung im Regex-Pattern (Standard: false)."
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximale Trefferzahl (Standard 50)"
                            }
                        },
                        "required": ["pattern", "target"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "patch",
                    "description": "Findet und ersetzt Text in einer Datei (fuzzy: Whitespace-Toleranz). Erhält bestehende Zeilenenden (CRLF/LF) und UTF-8-BOM automatisch — kein Python-Workaround nötig. old_string muss eindeutig sein, sonst Fehler — dann mehr Kontext liefern. Für komplette Neuschreibungen fs_write nutzen.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Pfad der zu ändernden Datei"
                            },
                            "old_string": {
                                "type": "string",
                                "description": "Der exakte (oder whitespace-normalisierte) Text, der ersetzt werden soll"
                            },
                            "new_string": {
                                "type": "string",
                                "description": "Der ersetzende Text"
                            },
                            "replace_all": {
                                "type": "boolean",
                                "description": "true: alle Vorkommen ersetzen (Standard false = genau 1 erwartet)"
                            }
                        },
                        "required": ["path", "old_string", "new_string"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "web_search",
                    "description": "Sucht im Web (SearXNG, Tavily, Exa, Brave, Firecrawl, Perplexity, Parallel oder Keyless-Fallback) und liefert Titel, URLs und Snippets.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Die Suchanfrage"
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximale Trefferzahl (Standard 5, max. 20)"
                            },
                            "backend": {
                                "type": "string",
                                "description": "Optionales Such-Backend (auto, searxng, tavily, exa, brave, firecrawl, perplexity, parallel, keyless)"
                            }
                        },
                        "required": ["query"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "web_extract",
                    "description": "Ruft eine oder mehrere Web-Seiten ab und liefert den Inhalt als lesbaren Text (API-Extraktion oder HTML-zu-Text).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "Einzelne abzurufende URL"
                            },
                            "urls": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Alternativ mehrere abzurufende URLs"
                            },
                            "char_limit": {
                                "type": "integer",
                                "description": "Maximale Zeichenanzahl (Standard 15000)"
                            }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "execute_code",
                    "description": "Führt Python-Code in einem persistenten lokalen Host-Python-Kernel aus (NICHT im Docker-/WSL-Container!). Für `/sandbox`- oder `/attachments`-Dateien in Python immer `os.environ['HERMES_SANDBOX_DIR']` bzw. `os.environ['HERMES_ATTACHMENTS_DIR']` nutzen (nicht literal '/sandbox') — oder direkt `fs_read`/`fs_write(source_path=...)` verwenden. Mit reset=true startet der Kernel frisch.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "code": {
                                "type": "string",
                                "description": "Der auszuführende Python-Code"
                            },
                            "reset": {
                                "type": "boolean",
                                "description": "true: Kernel vorher zurücksetzen (frischer Interpreter, Zustand verworfen)"
                            }
                        },
                        "required": ["code"]
                    }
                }
            }),
            // WP-1.2: Upstream-format schema (tools/session_search_tool.py) — see hermes_tools::tool_schemas.
            json!({
                "type": "function",
                "function": hermes_tools::tool_schemas::session_search_schema()
            }),
            // Built-in persistent memory tool (`MEMORY.md` / `USER.md`).
            json!({
                "type": "function",
                "function": hermes_tools::memory_schema()
            }),
            // On-Demand Skill-Katalog & Skill-Loader (ersetzt blindes Lesen per fs_read und emittiert skill_loaded)
            json!({
                "type": "function",
                "function": {
                    "name": "skills_list",
                    "description": "Listet aktive, installierte Skills inkl. Gruppe, Typ (`group`/`definition`/`design`/`workflow`), eingebundener Sub-Skills (`includes`) und Pfad auf (optional gefiltert nach query, group oder kind).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Optionaler Suchbegriff (Name, Beschreibung oder Gruppe)"
                            },
                            "group": {
                                "type": "string",
                                "description": "Optionaler Gruppen-Präfix (z. B. 'design' oder 'definitions')"
                            },
                            "kind": {
                                "type": "string",
                                "description": "Optionaler Skill-Typ ('group', 'definition', 'design', 'workflow')"
                            }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "skill_view",
                    "description": "Lädt die vollständige SKILL.md-Anleitung eines aktiven Skills gezielt in den Kontext. Bei Gruppen-/Meta-Skills mit `includes` werden alle eingebundenen Sub-Skills rekursiv und zyklussicher mitgeladen.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "name": {
                                "type": "string",
                                "description": "Exakter oder eindeutiger Name des Skills (z. B. 'skill-creator' oder ein Gruppen-Skill)"
                            },
                            "include_subskills": {
                                "type": "boolean",
                                "description": "Standard true: lädt referenzierte `includes`-Sub-Skills automatisch rekursiv mit."
                            }
                        },
                        "required": ["name"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "skill_manage",
                    "description": "Erstellt, bearbeitet, patcht, prüft (skills_guard) oder löscht lokale Skills sowie verschachtelbare Skill-Gruppen inkl. mehrerer Sub-Skills (`action='create_group'`) unter dem Skill-Stammverzeichnis.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["create", "create_group", "edit", "patch", "write_file", "remove_file", "rename", "delete", "scan"],
                                "description": "Auszuführende Skill-Aktion (`create_group` legt Gruppen-Skill samt Sub-Skills an; `rename` benennt einen bestehenden Skill inkl. Frontmatter sicher um)"
                            },
                            "name": {
                                "type": "string",
                                "description": "Name des Skills bzw. der Skill-Gruppe (z. B. 'design-system')"
                            },
                            "new_name": {
                                "type": "string",
                                "description": "Neuer Skill-Name (nur für action='rename')"
                            },
                            "content": {
                                "type": "string",
                                "description": "Vollständiger Inhalt (für create / create_group / edit / write_file)"
                            },
                            "old_string": {
                                "type": "string",
                                "description": "Zu ersetzender Text (für patch)"
                            },
                            "new_string": {
                                "type": "string",
                                "description": "Neuer Text (für patch)"
                            },
                            "file_path": {
                                "type": "string",
                                "description": "Relativer Dateipfad innerhalb des Skill-Ordners (Default: SKILL.md)"
                            },
                            "category": {
                                "type": "string",
                                "description": "Optionaler Gruppen-/Ordnerpfad (Alias für `group`, z. B. 'design/ui')"
                            },
                            "group": {
                                "type": "string",
                                "description": "Optionaler verschachtelter Gruppenpfad (bis Tiefe 3, z. B. 'design/ui' oder 'definitions')"
                            },
                            "kind": {
                                "type": "string",
                                "description": "Optionaler Skill-Typ ('group', 'definition', 'design', 'workflow')"
                            },
                            "includes": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optionale Liste von Sub-Skill-Namen, die beim Laden automatisch mitgeladen werden"
                            },
                            "children": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "name": { "type": "string" },
                                        "kind": { "type": "string" },
                                        "content": { "type": "string" },
                                        "includes": { "type": "array", "items": { "type": "string" } }
                                    },
                                    "required": ["name", "content"]
                                },
                                "description": "Sub-Skills für action='create_group' (max. 16; werden alle per skills_guard geprüft und automatisch in `includes` eingetragen)"
                            },
                            "force": {
                                "type": "boolean",
                                "description": "Optional: erzwingt Speicherung nach Review bei Agent-Created-Guard-Funden"
                            }
                        },
                        "required": ["action", "name"]
                    }
                }
            }),
            // WP-1.2: Desktop Projects (upstream tools/project_tools.py).
            json!({
                "type": "function",
                "function": hermes_tools::tool_schemas::desktop_project_schema()
            }),
            // WP-1.2: Connector management — local registry scope (upstream tools/connectors/tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::tool_schemas::manage_connections_schema()
            }),
            // ── WP-1.3a: Tools Batch B — Upstream-format schemas from the hermes-tools modules ──
            // Vision (upstream tools/vision_tools.py).
            json!({
                "type": "function",
                "function": hermes_tools::vision::vision_analyze_schema()
            }),
            // Image generation (upstream tools/image_generation_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::image_generation::image_generate_schema()
            }),
            // Video generation (upstream tools/video_generation_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::video_generation::video_generate_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::video_generation::xai_video_edit_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::video_generation::xai_video_extend_schema()
            }),
            // Text-to-speech (upstream tools/tts_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::tts::text_to_speech_schema()
            }),
            // X (Twitter) search via xAI Responses API (upstream tools/x_search_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::x_search::x_search_schema()
            }),
            // Desktop control via cua-driver (upstream tools/computer_use_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::computer_use::computer_use_schema()
            }),
            // Discord bot tools (upstream tools/discord_tool.py) — core + admin.
            json!({
                "type": "function",
                "function": hermes_tools::discord::discord_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::discord::discord_admin_schema()
            }),
            // Feishu/Lark document + drive comment tools (upstream feishu_doc_tool.py / feishu_drive_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::feishu::feishu_doc_read_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::feishu::feishu_drive_list_comments_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::feishu::feishu_drive_list_replies_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::feishu::feishu_drive_reply_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::feishu::feishu_drive_add_comment_schema()
            }),
            // Yuanbao platform tools (upstream tools/yuanbao_tools.py).
            json!({
                "type": "function",
                "function": hermes_tools::yuanbao::yb_query_group_info_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::yuanbao::yb_query_group_members_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::yuanbao::yb_send_dm_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::yuanbao::yb_search_sticker_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::yuanbao::yb_send_sticker_schema()
            }),
            // Desktop GUI affordances (upstream tools/desktop_ui.py + preview/drive/tour/tip/theme tools).
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::desktop_preview_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::drive_preview_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::read_terminal_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::set_theme_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::annotate_preview_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::read_window_below_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::focus_pane_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::show_tip_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::gui_tour_schema()
            }),
            json!({
                "type": "function",
                "function": hermes_tools::desktop_ui::close_terminal_schema()
            }),
            // ── WP-1.3b (run B): Browser tool suite — Upstream-format schemas (upstream canonical names) ──
            // browser_exec: headless Chrome via CDP, action dispatch (fork variant of upstream's Python-over-CDP tool).
            json!({
                "type": "function",
                "function": hermes_tools::browser::browser_exec_schema()
            }),
            // browser_cdp: raw CDP escape hatch (upstream tools/browser_cdp_tool.py, single-session variant).
            json!({
                "type": "function",
                "function": hermes_tools::browser::browser_cdp_schema()
            }),
            // browser_dialog: accept/dismiss native JS dialogs (upstream tools/browser_dialog_tool.py).
            json!({
                "type": "function",
                "function": hermes_tools::browser::browser_dialog_schema()
            }),
            // browser_vault: fill stored credentials from hermes-auth into the current page (upstream tools/browser_vault_tool.py, pool-backed variant).
            json!({
                "type": "function",
                "function": hermes_tools::browser::browser_vault_schema()
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "clarify",
                    "description": "Stellt dem Nutzer 1-5 strukturierte Fragen (Multiple-Choice oder Open-Ended) und wartet auf die Antwort. choices: max. 4 Labels pro Frage (die erste wird als empfohlen markiert); multi_select=true erlaubt mehrere Antworten; ohne choices = Freitext-Frage.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "questions": {
                                "type": "array",
                                "description": "1-5 Fragen. Jede: {question (Pflicht), choices? (max. 4 Strings, erste = empfohlen), multi_select? (bool)}",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "question": {"type": "string"},
                                        "choices": {"type": "array", "items": {"type": "string"}},
                                        "multi_select": {"type": "boolean"}
                                    },
                                    "required": ["question"]
                                }
                            }
                        },
                        "required": ["questions"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "delegate_task",
                    "description": "Delegiert eine unabhängige Teilaufgabe an einen isolierten Subagenten (eigene Agent-Instanz + eigene Session). WICHTIG: Standardlimit ist 1 aktiv laufender Subagent zum Schutz des lokalen GPU-KV-Caches — mehrere asynchrone Aufrufe (`wait=false`) werden automatisch seriell in die Warteschlange eingereiht und nacheinander ausgeführt. ACHTUNG zu Rollen: `role=\"lesen\"` / `\"readonly\"` hat KEIN `terminal_exec` / keine Shell (nur `fs_read`, `fs_list`, `search_files`, `skills`) — nutze für Shell-/Git-/Build-Aufgaben `role=\"coding\"` oder führe kurze Host-Kommandos direkt aus. Für lange Subagent-Berichte (>16k Zeichen) nutze action='result' mit offset/limit. Aktionen: spawn, status, wait, result, list, stop.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": {"type": "string", "description": "spawn (Default) | status | wait | result | list | stop"},
                            "goal": {"type": "string", "description": "Selbstständige, vollständige Aufgabenbeschreibung für den Subagenten (Pflicht bei spawn)."},
                            "context": {"type": "string", "description": "Hintergrund, den der Subagent braucht: Pfade, Fehlermeldungen, Constraints, erwartetes Ausgabeformat."},
                            "role": {"type": "string", "description": "Optionale Aufgaben-Rolle aus der Subagenten-Matrix ('lesen' = NUR Dateilesen/Suche ohne Shell; 'analyse'/'review' = Read-Only; 'coding' = inkl. Shell/Patch/Edit; 'web' = Web-Recherche)."},
                            "cwd": {"type": "string", "description": "Optionales Start-Arbeitsverzeichnis für den Subagenten (muss innerhalb der für den Subagenten erlaubten Lese-Ordner liegen, z. B. ein konfiguriertes Projekt-/Arbeitsverzeichnis)."},
                            "profile": {"type": "string", "description": "Optionales Ziel-Profil für diesen Subagenten (überschreibt Matrix-Zuordnung; z. B. 'default' oder ein angelegtes Profil)."},
                            "id": {"type": "string", "description": "Delegation-ID (für status/wait/result/stop)."},
                            "wait": {"type": "boolean", "description": "Empfohlen bei spawn (seriell): wartet synchron bis zu wait_seconds auf das Subagent-Ergebnis."},
                            "wait_seconds": {"type": "integer", "description": "Wartezeit in Sekunden für action=wait oder spawn mit wait=true (1-300, Default 180 bei spawn wait=true)."},
                            "offset": {"type": "integer", "description": "Zeichen-Offset für action=result (Standard: 0)."},
                            "limit": {"type": "integer", "description": "Max. Zeichen für action=result (1-32000, Standard: 16000)."}
                        }
                    }
                }
            }),
            // Phase 3: Chat-Plattform-Tools (Telegram/Discord/Slack)
            json!({
                "type": "function",
                "function": {
                    "name": "send_message",
                    "description": "Sendet eine Nachricht an eine aktive Chat-Plattform (telegram, discord oder slack). Nutze es, um den Nutzer proaktiv in seinem Chat zu informieren. Liefert die plattformspezifische Message-ID zurück.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "platform": {"type": "string", "description": "Ziel-Plattform: telegram, discord oder slack"},
                            "chat_id": {"type": "string", "description": "Ziel-Chat-ID auf der Plattform (z. B. Telegram-Chat-ID)"},
                            "content": {"type": "string", "description": "Nachrichtentext"}
                        },
                        "required": ["platform", "chat_id", "content"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "react_to_message",
                    "description": "Setzt eine Emoji-Reaction auf eine Nachricht einer aktiven Chat-Plattform (z. B. 👍, ✅). Nicht alle Plattformen unterstützen Reactions.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "platform": {"type": "string", "description": "Ziel-Plattform: telegram, discord oder slack"},
                            "message_id": {"type": "string", "description": "ID der Ziel-Nachricht (z. B. aus send_message)"},
                            "chat_id": {"type": "string", "description": "Chat-/Channel-ID, in dem die Nachricht liegt (von discord und slack benötigt)"},
                            "emoji": {"type": "string", "description": "Emoji als Reaction (z. B. 👍)"}
                        },
                        "required": ["platform", "message_id", "emoji"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "send_session_message",
                    "description": "Sendet eine direkte Nachricht (Inter-Agent-DM) an eine andere Session oder einen laufenden Subagenten. Ist die Ziel-Session aktiv, wird sie live gesteuert; andernfalls landet die Nachricht in ihrer persistenten Inbox.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "target_session_id": {"type": "string", "description": "ID der Ziel-Session (z. B. child_session_id einer Delegation)"},
                            "message": {"type": "string", "description": "Nachrichtentext an die Ziel-Session"},
                            "interrupt": {"type": "boolean", "description": "Optional: true bricht laufendes LLM-Streaming der Ziel-Session sofort zugunsten dieser Nachricht ab."}
                        },
                        "required": ["target_session_id", "message"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "goal_manage",
                    "description": "Verwaltet autonome Langzeit-Ziele (Goals) mit Budget-Grenzen, Verifikationsbefehl und zeit-/eventgesteuertem Wakeup. Aktionen: list, get, create, complete, pause, resume, wake, cancel.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["list", "get", "create", "complete", "pause", "resume", "wake", "cancel"],
                                "description": "Auszuführende Goal-Aktion"
                            },
                            "goal_id": {"type": "string", "description": "Ziel-ID (für get, complete, pause, resume, wake, cancel)"},
                            "status": {"type": "string", "description": "Optionaler Status-Filter für list (z. B. active, paused, achieved)"},
                            "title": {"type": "string", "description": "Kurztitel des Ziels (für create)"},
                            "objective": {"type": "string", "description": "Konkrete Zielbeschreibung (für create)"},
                            "definition_of_done": {"type": "string", "description": "Abnahmekriterien (optional für create)"},
                            "verify_command": {"type": "string", "description": "Optionaler Shell-Verifikationsbefehl (läuft durch Guardrails + Sandbox)"},
                            "worktree_path": {"type": "string", "description": "Optionales Arbeitsverzeichnis für verify_command"},
                            "max_steps": {"type": "integer", "description": "Maximale Zyklen (1–500, Standard: 25)"},
                            "max_tokens": {"type": "integer", "description": "Token-Budget (1000–10000000, Standard: 500000)"},
                            "max_duration_secs": {"type": "integer", "description": "Maximale Laufzeit in Sekunden (30–86400)"},
                            "wake_in_secs": {"type": "integer", "description": "Optional: Wakeup in N Sekunden planen (für create/wake)"},
                            "wake_event": {"type": "string", "description": "Optional: Event-Name für Wakeup (z. B. webhook:ci)"}
                        },
                        "required": ["action"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "email_send",
                    "description": "Sendet eine E-Mail per SMTP (Opt-in über Toolset `email`/`hermes-email`).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "to": {"type": "string", "description": "Empfänger-E-Mail-Adresse"},
                            "subject": {"type": "string", "description": "Betreffzeile"},
                            "body": {"type": "string", "description": "Textinhalt der E-Mail"},
                            "in_reply_to": {"type": "string", "description": "Optionale Message-ID für Antworten"}
                        },
                        "required": ["to", "subject", "body"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "email_read",
                    "description": "Liest Nachrichten aus dem konfigurierten IMAP-Postfach (Opt-in über Toolset `email`/`hermes-email`).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "folder": {"type": "string", "description": "IMAP-Ordner (Standard: INBOX)"},
                            "limit": {"type": "integer", "description": "Maximale Anzahl (1–20, Standard: 10)"},
                            "unseen_only": {"type": "boolean", "description": "Nur ungelesene Nachrichten laden (Standard: true)"}
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "sms_send",
                    "description": "Sendet eine SMS über Twilio, Vonage oder konfigurierten Webhook (Opt-in über Toolset `sms`/`hermes-sms`).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "to": {"type": "string", "description": "Ziel-Telefonnummer im E.164-Format (z. B. +49151...)"},
                            "body": {"type": "string", "description": "Nachrichtentext"}
                        },
                        "required": ["to", "body"]
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "markdown_doc_write",
                    "description": "Dokumentiert größere Arbeitsschritte, Analysen, Pläne, Entscheidungen und Fortschritts-Checklisten strukturiert als Markdown (.md). Schreibt automatisch in das beschreibbare Projekt-/Arbeitsverzeichnis (bei Programmierung unter `.hermes-docs/` bzw. relativem `.md`-Pfad), ansonsten in einen schreibbaren Immer-Mount (`/shared`) oder isoliert nach `/sandbox/.hermes-docs/`. Schützt System-/Instruktionsdateien (AGENTS.md/CLAUDE.md/SOUL.md).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "kind": {
                                "type": "string",
                                "enum": ["plan", "analysis", "progress", "handoff", "debug", "note"],
                                "description": "Dokumenttyp: plan (Umsetzungsplan), analysis (Analyse/Erkenntnisse), progress (Fortschritts-Log/Checkliste), handoff (Übergabe-Protokoll für nächste Session/Subagent), debug (Fehlerdiagnose, verworfene Sackgassen & Fixes für spätere Fehlersuche), note (Architektur-Notiz)."
                            },
                            "title": {
                                "type": "string",
                                "description": "Kurzer, klarer Titel (wird auch als Dateiname genutzt, falls `path` leer ist)."
                            },
                            "content": {
                                "type": "string",
                                "description": "Markdown-Inhalt mit nachvollziehbarem Stand, Checklisten (`- [x]` / `- [ ]`), Erkenntnissen und nächsten Schritten."
                            },
                            "mode": {
                                "type": "string",
                                "enum": ["overwrite", "append", "list", "read"],
                                "description": "overwrite (Standard: vollständigen Stand schreiben), append (zeitgestempelten Fortschrittsabschnitt an bestehendes Dokument anhängen), list (vorhandene `.hermes-docs/*.md` auflisten, nur lesend) oder read (ein Dokument lesen, nur lesend)."
                            },
                            "path": {
                                "type": "string",
                                "description": "Optionaler relativer `.md`-Pfad innerhalb des Zielordners (Standard: `.hermes-docs/<kind>-<slug>.md`)."
                            },
                            "scope": {
                                "type": "string",
                                "enum": ["auto", "project", "shared", "sandbox"],
                                "description": "Zielbereich: auto (Standard: Projektordner wenn schreibbar, sonst RW /shared, sonst /sandbox)."
                            },
                            "target_dir": {
                                "type": "string",
                                "description": "Optionaler expliziter Ziel-Projektordner (z. B. Kunden-Repo), wenn der aktive Standard-Workspace davon abweicht."
                            }
                        },
                        "required": []
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "folder_memory",
                    "description": "Verwaltet das ordner-/projektspezifische Gedächtnis (`FOLDER_MEMORY.md`) für ALLE repo-/kundenspezifischen Details (Architektur, Dateipfade, Klassen, Build-/Test-Eigenheiten, gelöste Bugs, aktueller Stand — diese gehören NICHT ins globale `MEMORY.md`!). Stil: knapp, faktenbasiert, Telegramm-Stichpunkte (<= 300 Zeichen/Punkt). Aktionen: `read`, `upsert`, `append`, `list`.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": ["read", "upsert", "append", "list"],
                                "description": "Aktion auf FOLDER_MEMORY.md (Standard: read)."
                            },
                            "section": {
                                "type": "string",
                                "description": "Abschnittsüberschrift für `upsert`/`append` (z. B. 'Architektur & Einstiegspunkte', 'Konventionen & Fallstricke', 'Aktueller Stand & Nächste Schritte', 'Wichtige Entscheidungen')."
                            },
                            "content": {
                                "type": "string",
                                "description": "Knapper Telegramm-Inhalt für `upsert` oder `append` (prägnant, verifizierte Fakten, keine Prosa)."
                            },
                            "scope": {
                                "type": "string",
                                "enum": ["auto", "project", "shared", "sandbox"],
                                "description": "Zielbereich zum Schreiben: auto (Standard: Projektordner wenn schreibbar, sonst RW /shared, sonst /sandbox)."
                            },
                            "target_dir": {
                                "type": "string",
                                "description": "Optionaler expliziter schreibbarer Ziel-Projektordner (z. B. Kunden-Repo), wenn der aktive Standard-Workspace davon abweicht."
                            }
                        },
                        "required": ["action"]
                    }
                }
            }),
        ];
        // ── WP-1.4: Kanban tool suite — Upstream-format schemas (upstream canonical names) ──
        for s in hermes_tools::all_kanban_tool_schemas() {
            tools.push(json!({ "type": "function", "function": s }));
        }
        // ── v0.5.21: Bidirektionale Langflow Workflow-Bridge (Opt-in Toolset `langflow`) ──
        tools.push(json!({ "type": "function", "function": hermes_tools::langflow_list_flows_schema() }));
        tools.push(json!({ "type": "function", "function": hermes_tools::langflow_run_schema() }));
        tools
    }

    /// Gemeinsame Auswertung für `memory.memory_enabled` (trimmed, case-insensitiv) für Agent & Gateway.
    pub fn is_memory_globally_enabled(configs: &HashMap<String, String>) -> bool {
        configs
            .get("memory.memory_enabled")
            .map(|v| {
                let t = v.trim();
                !t.eq_ignore_ascii_case("false") && t != "0"
            })
            .unwrap_or(true)
    }

    /// Assembles the per-run tool list from config (M-07 + WP-1.1).
    ///
    /// M-07: the `toolset.*` toggles filter the static schema — unchanged behavior.
    /// WP-1.1: an optional configured Upstream-Toolset (config key `toolset`, env override
    /// RUSTY_HERMES_TOOLSET) adds a set-membership layer ON TOP of the toggles: only tools
    /// whose canonical upstream name is in the resolved list survive (see
    /// [`hermes_tools::toolsets::fork_tool_upstream_name`]). No toolset configured → exactly
    /// the pre-WP-1.1 behavior (toggles only), so the default run is byte-for-byte unchanged.
    pub fn select_run_tools(configs: &HashMap<String, String>) -> Result<RunToolSelection> {
        // M-07: Toolset-Toggles aus den Einstellungen werden jetzt wirksam (früher nur UI-Deko)
        let ts_enabled = |key: &str| {
            let id = key.strip_prefix("toolset.").unwrap_or(key);
            hermes_tools::toolsets::is_toolset_toggle_enabled(configs, id)
        };
        let memory_globally_enabled = Self::is_memory_globally_enabled(configs);
        let mut allowed_tools: std::collections::HashSet<String> = Self::get_tools_schema()
            .iter()
            .filter(|t| match t["function"]["name"].as_str() {
                Some("terminal_exec") => ts_enabled("toolset.terminal"),
                Some("git_status") => ts_enabled("toolset.git"),
                // Phase 1: neue Kern-Tools (config-gated, Default an)
                Some("todo_list") => ts_enabled("toolset.todos"),
                Some("markdown_doc_write") | Some("folder_memory") => {
                    ts_enabled("toolset.markdown_docs")
                }
                Some("search_files") => ts_enabled("toolset.search"),
                Some("patch") => ts_enabled("toolset.edit"),
                Some("web_search") | Some("web_extract") => ts_enabled("toolset.web"),
                Some("process_manage") => ts_enabled("toolset.process"),
                Some("execute_code") => ts_enabled("toolset.code"),
                Some("session_search") => ts_enabled("toolset.session_search"),
                Some("memory") => ts_enabled("toolset.memory") && memory_globally_enabled,
                Some("skills_list") | Some("skill_view") | Some("skill_manage") => {
                    ts_enabled("toolset.skills")
                }
                // WP-1.2: Desktop Projects + Connectors (config-gated, Default an)
                Some("desktop_project") => ts_enabled("toolset.project"),
                Some("manage_connections") => ts_enabled("toolset.connections"),
                // WP-1.3a: Tools Batch B (config-gated per family, Default an)
                Some("vision_analyze") => ts_enabled("toolset.vision"),
                Some("image_generate") => ts_enabled("toolset.image_gen"),
                Some("video_generate") | Some("xai_video_edit") | Some("xai_video_extend") => {
                    ts_enabled("toolset.video_gen")
                }
                Some("text_to_speech") => ts_enabled("toolset.tts"),
                Some("x_search") => ts_enabled("toolset.x_search"),
                Some("computer_use") => ts_enabled("toolset.computer_use"),
                Some("discord") | Some("discord_admin") => ts_enabled("toolset.discord"),
                Some("feishu_doc_read")
                | Some("feishu_drive_list_comments")
                | Some("feishu_drive_list_comment_replies")
                | Some("feishu_drive_reply_comment")
                | Some("feishu_drive_add_comment") => ts_enabled("toolset.feishu"),
                Some("yb_query_group_info")
                | Some("yb_query_group_members")
                | Some("yb_send_dm")
                | Some("yb_search_sticker")
                | Some("yb_send_sticker") => ts_enabled("toolset.yuanbao"),
                // WP-1.3a: Desktop GUI affordances (GUI sessions only; Default an)
                Some("desktop_preview")
                | Some("drive_preview")
                | Some("read_terminal")
                | Some("set_theme")
                | Some("annotate_preview")
                | Some("read_window_below")
                | Some("focus_pane")
                | Some("show_tip")
                | Some("gui_tour")
                | Some("close_terminal") => ts_enabled("toolset.desktop_ui"),
                Some("clarify") => ts_enabled("toolset.clarify"),
                // WP-1.3b (run B): Browser tool suite (config-gated, Default an)
                Some("browser_exec")
                | Some("browser_cdp")
                | Some("browser_dialog")
                | Some("browser_vault") => ts_enabled("toolset.browser"),
                // Phase 2.7: Subagent-Delegation, Inter-Agent-DMs & Autonome Goals (Default an)
                Some("delegate_task") | Some("send_session_message") | Some("goal_manage") => {
                    ts_enabled("toolset.delegation")
                }
                // Phase 3: Chat-Plattform-Tools (Default an; nur wirksam, wenn Plattformen aktiv sind)
                Some("send_message") | Some("react_to_message") => ts_enabled("toolset.platform"),
                // Phase 5: E-Mail- & SMS-Tools (Opt-in)
                Some("email_send") | Some("email_read") => ts_enabled("toolset.email"),
                Some("sms_send") => ts_enabled("toolset.sms"),
                // v0.5.21: Langflow Workflow-Bridge (Opt-in)
                Some("langflow_list_flows") | Some("langflow_run") => ts_enabled("toolset.langflow"),
                // WP-1.4: Kanban tool suite (config-gated, Default an)
                Some("kanban_show")
                | Some("kanban_list")
                | Some("kanban_complete")
                | Some("kanban_block")
                | Some("kanban_request_review")
                | Some("kanban_request_changes")
                | Some("kanban_heartbeat")
                | Some("kanban_comment")
                | Some("kanban_create")
                | Some("kanban_link")
                | Some("kanban_unblock")
                | Some("kanban_attach")
                | Some("kanban_attach_url")
                | Some("kanban_attachments")
                | Some("kanban_schedule") => ts_enabled("toolset.kanban"),
                _ => ts_enabled("toolset.filesystem"), // fs_list / fs_read / fs_write
            })
            .map(|t| t["function"]["name"].as_str().unwrap_or("").to_string())
            .collect();

        // WP-1.1: Set-Memberschaft als zusätzliche Filter-Ebene (nur wenn ein Toolset konfiguriert ist).
        // Security-Fix v0.2.5: Sowohl `tools` (Schema) als auch `allowed_tools` (Dispatch-Gate) filtern,
        // damit eingeschränkte Toolsets (`hermes-webhook`, `safe`) nicht via direkte Tool-Calls umgangen werden.
        let resolved_set = match hermes_tools::toolsets::configured_toolset(configs) {
            Some(name) => Some(hermes_tools::toolsets::resolve_toolset(&name)?),
            None => None,
        };
        if let Some(ref list) = resolved_set {
            allowed_tools.retain(|name| hermes_tools::toolsets::fork_tool_in_resolved_set(list, name));
        }

        // Per-tool explicit disable overrides (e.g. `tool.disabled.kanban_create=true` or
        // `tool.disabled.goal_manage=true` applied to max-depth delegated subagents).
        allowed_tools.retain(|name| !is_tool_explicitly_disabled(configs, name));

        let tools = adapt_tools_schema_for_configs(
            Self::get_tools_schema()
                .into_iter()
                .filter(|t| {
                    let name = t["function"]["name"].as_str().unwrap_or("");
                    allowed_tools.contains(name)
                })
                .collect(),
            configs,
        );

        Ok(RunToolSelection {
            tools,
            allowed_tools,
        })
    }
}

/// A-15a: Infers the canonical runtime platform from `configs["session.platform"]` or known
/// session-ID prefixes (`telegram:`, `discord:`, `slack:`, `whatsapp:`, `whatsapp_cloud:`,
/// `signal:`, `matrix:`, `email:`, `sms:`, `irc:`, `mattermost:`, `teams:`, `google_chat:`,
/// `line:`, `ntfy:`, `bluebubbles:`, `simplex:`, `webhook:`, `feishu:`, `yuanbao:`, `cli:`, `desktop:`).
pub fn infer_session_platform(
    session_id: &str,
    configs: &HashMap<String, String>,
) -> Option<String> {
    if let Some(explicit) = configs
        .get("session.platform")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        return Some(explicit);
    }
    const PLATFORM_PREFIXES: &[&str] = &[
        "whatsapp_cloud:",
        "google_chat:",
        "bluebubbles:",
        "mattermost:",
        "telegram:",
        "whatsapp:",
        "discord:",
        "simplex:",
        "webhook:",
        "yuanbao:",
        "desktop:",
        "signal:",
        "matrix:",
        "feishu:",
        "slack:",
        "email:",
        "teams:",
        "line:",
        "ntfy:",
        "sms:",
        "irc:",
        "cli:",
    ];
    let lower = session_id.trim().to_ascii_lowercase();
    for prefix in PLATFORM_PREFIXES {
        if lower.starts_with(prefix) {
            return Some(prefix.trim_end_matches(':').to_string());
        }
    }
    None
}

fn is_tool_explicitly_disabled(configs: &HashMap<String, String>, tool_name: &str) -> bool {
    configs
        .get(&format!("tool.disabled.{tool_name}"))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        || configs
            .get(&format!("toolset.{tool_name}"))
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
}

pub fn tool_toggle_family(tool_name: &str) -> &'static str {
    match tool_name {
        "terminal_exec" => "terminal",
        "git_status" => "git",
        "todo_list" => "todos",
        "markdown_doc_write" | "folder_memory" => "markdown_docs",
        "search_files" => "search",
        "patch" => "edit",
        "web_search" | "web_extract" => "web",
        "process_manage" => "process",
        "execute_code" => "code",
        "session_search" => "session_search",
        "memory" => "memory",
        "skills_list" | "skill_view" | "skill_manage" => "skills",
        "desktop_project" => "project",
        "manage_connections" => "connections",
        "vision_analyze" => "vision",
        "image_generate" => "image_gen",
        "video_generate" | "xai_video_edit" | "xai_video_extend" => "video_gen",
        "text_to_speech" => "tts",
        "x_search" => "x_search",
        "computer_use" => "computer_use",
        "discord" | "discord_admin" => "discord",
        "feishu_doc_read"
        | "feishu_drive_list_comments"
        | "feishu_drive_list_comment_replies"
        | "feishu_drive_reply_comment"
        | "feishu_drive_add_comment" => "feishu",
        "yb_query_group_info"
        | "yb_query_group_members"
        | "yb_send_dm"
        | "yb_search_sticker"
        | "yb_send_sticker" => "yuanbao",
        "desktop_preview"
        | "drive_preview"
        | "read_terminal"
        | "set_theme"
        | "annotate_preview"
        | "read_window_below"
        | "focus_pane"
        | "show_tip"
        | "gui_tour"
        | "close_terminal" => "desktop_ui",
        "clarify" => "clarify",
        "browser_exec" | "browser_cdp" | "browser_dialog" | "browser_vault" => "browser",
        "delegate_task" | "send_session_message" | "goal_manage" => "delegation",
        "send_message" | "react_to_message" => "platform",
        "email_send" | "email_read" => "email",
        "sms_send" => "sms",
        "langflow_list_flows" | "langflow_run" => "langflow",
        "kanban_show"
        | "kanban_list"
        | "kanban_complete"
        | "kanban_block"
        | "kanban_request_review"
        | "kanban_request_changes"
        | "kanban_heartbeat"
        | "kanban_comment"
        | "kanban_create"
        | "kanban_link"
        | "kanban_unblock"
        | "kanban_attach"
        | "kanban_attach_url"
        | "kanban_attachments"
        | "kanban_schedule" => "kanban",
        _ => "filesystem",
    }
}

impl AgentLoop {
    /// Schätzt Anzahl, JSON-Bytes und Schema-Tokens (`ceil(bytes / 4)`) pro Toolset-Familie
    /// direkt aus den tatsächlich registrierten Funktions-Schemas (Single Source of Truth für
    /// `/api/toolsets` & `/api/debug/prompt-budget`).
    pub fn estimate_toolset_schema_stats() -> HashMap<&'static str, (usize, usize, usize)> {
        let mut raw: HashMap<&'static str, (usize, usize)> = HashMap::new();
        for schema in Self::get_tools_schema() {
            let name = schema["function"]["name"].as_str().unwrap_or("");
            let fam = tool_toggle_family(name);
            let bytes = serde_json::to_string(&schema).map(|s| s.len()).unwrap_or(0);
            let entry = raw.entry(fam).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += bytes;
        }
        raw.into_iter()
            .map(|(fam, (count, bytes))| (fam, (count, bytes, bytes.div_ceil(4))))
            .collect()
    }

    /// A-15a: Returns the tool schemas filtered for an optional runtime platform using
    /// `hermes_tools::toolsets::resolve_platform_toolset_filter`.
    pub fn get_tools_schema_for_platform(
        platform: Option<&str>,
        configs: &HashMap<String, String>,
    ) -> Vec<Value> {
        let all = Self::get_tools_schema();
        let Some(allowed_set) =
            hermes_tools::toolsets::resolve_platform_toolset_filter(platform, configs)
        else {
            return all;
        };
        all.into_iter()
            .filter(|t| {
                t["function"]["name"]
                    .as_str()
                    .is_some_and(|n| allowed_set.contains(n))
            })
            .collect()
    }

    /// A-15a: Selects per-run tools taking optional platform toolset filtering into account.
    ///
    /// When `platform` resolves to `None`, behaves identically to [`Self::select_run_tools`].
    /// When a platform bundle or `platform.<p>.toolsets` override resolves, intersects with
    /// explicit `toolset.*` disable overrides and any configured global `toolset`.
    pub fn select_run_tools_for_platform(
        configs: &HashMap<String, String>,
        platform: Option<&str>,
    ) -> Result<RunToolSelection> {
        let Some(platform_allowed) =
            hermes_tools::toolsets::resolve_platform_toolset_filter(platform, configs)
        else {
            return Self::select_run_tools(configs);
        };

        let explicit_toggle = |id: &str| -> Option<bool> {
            configs.get(&format!("toolset.{id}")).map(|v| {
                let t = v.trim();
                t == "true" || t == "1"
            })
        };

        let memory_globally_enabled = Self::is_memory_globally_enabled(configs);

        let mut allowed_tools: std::collections::HashSet<String> = Self::get_tools_schema()
            .iter()
            .filter_map(|t| t["function"]["name"].as_str())
            .filter(|name| {
                if !platform_allowed.contains(*name) {
                    return false;
                }
                if *name == "memory" && !memory_globally_enabled {
                    return false;
                }
                let fam = tool_toggle_family(name);
                if let Some(enabled) = explicit_toggle(fam) {
                    return enabled;
                }
                true
            })
            .map(str::to_string)
            .collect();

        if let Some(ts_name) = hermes_tools::toolsets::configured_toolset(configs) {
            let resolved = hermes_tools::toolsets::resolve_toolset(&ts_name)?;
            allowed_tools
                .retain(|name| hermes_tools::toolsets::fork_tool_in_resolved_set(&resolved, name));
        }

        allowed_tools.retain(|name| !is_tool_explicitly_disabled(configs, name));

        let tools = adapt_tools_schema_for_configs(
            Self::get_tools_schema()
                .into_iter()
                .filter(|t| {
                    let name = t["function"]["name"].as_str().unwrap_or("");
                    allowed_tools.contains(name)
                })
                .collect(),
            configs,
        );

        Ok(RunToolSelection {
            tools,
            allowed_tools,
        })
    }
}

/// Passt `terminal_exec`-Schemabeschreibungen konsistent an das aktive `permissions.sandbox_backend`
/// an (verhindert Widerspruch zwischen Windows-PowerShell-Schema und Linux-Sandbox bei `wsl_bwrap`/`docker`).
pub(crate) fn adapt_tools_schema_for_configs(
    mut tools: Vec<Value>,
    configs: &HashMap<String, String>,
) -> Vec<Value> {
    let backend = configs
        .get("permissions.sandbox_backend")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if cfg!(target_os = "windows") && matches!(backend.as_str(), "wsl_bwrap" | "docker" | "podman") {
        let (fn_desc, cmd_desc) = if backend == "wsl_bwrap" {
            (
                "Führt `cmd` standardmäßig isoliert in der WSL2-Bubblewrap-Sandbox (Linux `/bin/bash`, `/mnt/c/...`-Pfade — KEINE PowerShell-Cmdlets) aus. Nur mit `execution_target: \"live_host\"` (nach Nutzerfreigabe) läuft `cmd` nativ in Windows PowerShell. Mit background=true startet der Befehl im Hintergrund.",
                "Bei `execution_target: \"sandbox\"` (Standard): POSIX/Linux-Bash-Befehl (z. B. `ls -la`, `python3 ...`, `/mnt/c/...`). Nur bei `execution_target: \"live_host\"`: nativer Windows-PowerShell-Befehl.",
            )
        } else {
            (
                "Führt `cmd` standardmäßig isoliert im Linux-Container (`/bin/sh`/`/bin/bash`, Workspace unter `/workspace` — KEINE PowerShell-Cmdlets) aus. Nur mit `execution_target: \"live_host\"` (nach Nutzerfreigabe) läuft `cmd` nativ in Windows PowerShell. Mit background=true startet der Befehl im Hintergrund.",
                "Bei `execution_target: \"sandbox\"` (Standard): POSIX/Linux-Shell-Befehl im Container (`/workspace`). Nur bei `execution_target: \"live_host\"`: nativer Windows-PowerShell-Befehl.",
            )
        };
        for tool in &mut tools {
            if tool["function"]["name"].as_str() == Some("terminal_exec") {
                tool["function"]["description"] = json!(fn_desc);
                tool["function"]["parameters"]["properties"]["cmd"]["description"] = json!(cmd_desc);
            }
        }
    }
    tools
}

#[cfg(test)]
mod schema_backend_tests {
    use super::*;

    #[test]
    fn terminal_exec_schema_matches_wsl_bwrap_and_docker_backends() {
        let mut cfg_wsl = HashMap::new();
        cfg_wsl.insert("permissions.sandbox_backend".to_string(), "wsl_bwrap".to_string());
        let sel_wsl = AgentLoop::select_run_tools(&cfg_wsl).unwrap();
        let term = sel_wsl
            .tools
            .iter()
            .find(|t| t["function"]["name"] == "terminal_exec")
            .expect("terminal_exec present");
        let desc = term["function"]["description"].as_str().unwrap_or("");
        let cmd_desc = term["function"]["parameters"]["properties"]["cmd"]["description"]
            .as_str()
            .unwrap_or("");
        let target_desc = term["function"]["parameters"]["properties"]["execution_target"]["description"]
            .as_str()
            .unwrap_or("");
        assert!(target_desc.contains("⚡ Live-PC"));
        if cfg!(target_os = "windows") {
            assert!(desc.contains("WSL2-Bubblewrap"));
            assert!(cmd_desc.contains("/mnt/c/"));
            assert!(!cmd_desc.contains("Get-ChildItem"));
        }
    }
}
