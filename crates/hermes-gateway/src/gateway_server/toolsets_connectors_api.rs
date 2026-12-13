use super::{AppState, GatewayServer};
use axum::{
    extract::State,
    response::Json,
};
use serde_json::{Value, json};
use super::types::{
    ConnectorSavePayload, MessagingSavePayload, MessagingTogglePayload, ToolsetPresetPayload,
    ToolsetTogglePayload,
};

impl GatewayServer {
    /* ----------------------------------------------------------------------
    TOOLSETS & GUARDRAILS HANDLERS
    ---------------------------------------------------------------------- */
    pub(crate) fn toolset_runtime_status(id: &str) -> (&'static str, &'static str) {
        match id {
            "filesystem" | "edit" | "search" | "terminal" | "process" | "code" | "git"
            | "web" | "browser" | "desktop_ui" | "todos" | "session_search" | "delegation"
            | "clarify" | "kanban" | "project" | "connections" => {
                ("rust-native", "Nativ in Rust/Lokal ausführbar")
            }
            "x_search" => {
                if std::env::var("X_SEARCH_API_KEY").map(|v| !v.trim().is_empty()).unwrap_or(false) {
                    ("rust-native", "X_SEARCH_API_KEY konfiguriert")
                } else {
                    ("requires-config", "Benötigt X_SEARCH_API_KEY")
                }
            }
            "discord" => {
                if std::env::var("DISCORD_BOT_TOKEN").map(|v| !v.trim().is_empty()).unwrap_or(false) {
                    ("rust-native", "DISCORD_BOT_TOKEN konfiguriert")
                } else {
                    ("requires-config", "Benötigt DISCORD_BOT_TOKEN (und optional DISCORD_SERVER_ACTIONS=true)")
                }
            }
            "platform" => (
                "requires-config",
                "Benötigt aktiven Messaging-Adapter (Telegram/Slack/Discord/Matrix/Mattermost/E-Mail)",
            ),
            "vision" => (
                "seam-stub",
                "Prüft Bild lokal; Vision-Analyse wartet noch auf multimodale Provider-API",
            ),
            "tts" => (
                if hermes_tools::tts::active_tts_provider().is_available() {
                    "rust-native"
                } else {
                    "requires-config"
                },
                "TTS aktiv (lokale OS-Sprachausgabe / Edge / OpenAI / ElevenLabs)",
            ),
            "computer_use" => (
                if hermes_tools::computer_use::active_computer_use_backend().is_available() {
                    "rust-native"
                } else {
                    "seam-stub"
                },
                "Desktop-Automatisierung über natives OS-Backend",
            ),
            "image_gen" | "video_gen" | "feishu" | "yuanbao" => (
                "seam-stub",
                "Noch nicht als Desktop-Provider/Adapter verdrahtet (gibt ehrlichen Status zurück)",
            ),
            "memory" => (
                "rust-native",
                "Profil-isoliertes Langzeitgedächtnis (MEMORY.md / USER.md)",
            ),
            "markdown_docs" => (
                "rust-native",
                "Automatisches Markdown-Fortschritts- & FolderMemory-System (FOLDER_MEMORY.md)",
            ),
            "langflow" => (
                "requires-config",
                "Langflow-URL und Flow-Allowlist unter Connectors → Langflow konfigurieren",
            ),
            "developer" | "timeline" => (
                "alias",
                "Legacy-Alias (keine eigenen Tools; nutzt moderne Standard-Toolsets)",
            ),
            _ => ("requires-config", "Konfiguration prüfen"),
        }
    }

    pub async fn toolsets_get_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let db = state.db.current();
        let configs = db.get_all_configs().unwrap_or_default();
        let is_enabled = |id: &str| hermes_tools::toolsets::is_toolset_toggle_enabled(&configs, id);

        let specs: &[(&str, &str, &str, &str, &[&str])] = &[
            ("filesystem", "Dateisystem (Read / Write / List)", "Core", "Dateien lesen, schreiben und Verzeichnisse auflisten.", &["fs_list", "fs_read", "fs_write"]),
            ("edit", "Code-Patch & Editing", "Core", "Präzises Suchen/Ersetzen in bestehenden Dateien.", &["patch"]),
            ("search", "Dateisuche & Grep", "Core", "Schnelle Inhalts- und Pfadsuche im Workspace.", &["search_files"]),
            ("terminal", "Shell / Terminal Ausführung", "System", "Befehle direkt in PowerShell/Bash ausführen.", &["terminal_exec"]),
            ("process", "Prozess-Steuerung", "System", "Hintergrund-Prozesse verwalten, prüfen und beenden.", &["process_manage"]),
            ("code", "Code-Execution Sandbox", "System", "Skripte und Berechnungen isoliert ausführen.", &["execute_code"]),
            ("git", "Git & Repository Tools", "Development", "Git-Status, Diffs, Branches und Worktree-Analyse.", &["git_status"]),
            ("web", "Web-Suche & URL Extraktion", "Web & Browser", "Webseiten abrufen und Suche per Tavily/Firecrawl/Web ausführen.", &["web_search", "web_extract"]),
            ("browser", "Headless Browser & CDP", "Web & Browser", "Interaktive Web-Navigation, Dialoge, CDP und Browser-Vault.", &["browser_exec", "browser_cdp", "browser_dialog", "browser_vault"]),
            ("vision", "Vision & Bildanalyse", "Medien & KI", "Bilder und Screenshots multimodell-basiert analysieren.", &["vision_analyze"]),
            ("image_gen", "Bildgenerierung", "Medien & KI", "Bilder mit angebundenen Bildmodellen erzeugen.", &["image_generate"]),
            ("video_gen", "Videogenerierung & Edit", "Medien & KI", "Videos generieren, bearbeiten und verlängern.", &["video_generate", "xai_video_edit", "xai_video_extend"]),
            ("tts", "Text-to-Speech (TTS)", "Medien & KI", "Sprachausgabe und Audio-Artefakte erzeugen.", &["text_to_speech"]),
            ("x_search", "X / Social Suche", "Web & Browser", "Suche nach aktuellen Beiträgen auf X.", &["x_search"]),
            ("computer_use", "Desktop Computer Use", "Automation", "Grafische Oberflächen bedienen (Experimentell).", &["computer_use"]),
            ("desktop_ui", "Desktop GUI Bridge", "Automation", "Vorschau-Panel, Terminal-Buffer, Theme und Tour direkt steuern.", &["desktop_preview", "drive_preview", "read_terminal", "set_theme", "annotate_preview", "read_window_below", "focus_pane", "show_tip", "gui_tour", "close_terminal"]),
            ("todos", "Session Aufgabenliste", "Workflow", "Strukturierte To-dos pro Session verfolgen.", &["todo_list"]),
            ("markdown_docs", "Dokumentiere in Markdowns & FolderMemory", "Workflow", "Hält größere Schritte, Analysen, Pläne, Fortschritt und projektspezifisches FolderMemory (FOLDER_MEMORY.md) strukturiert als Markdown im Projekt- oder RW-Mount-/Sandbox-Ordner fest.", &["markdown_doc_write", "folder_memory"]),
            ("session_search", "Session-Verlaufssuche", "Workflow", "FTS5-Volltextsuche über vergangene Konversationen.", &["session_search"]),
            ("skills", "Skills (On-Demand Laden)", "Workflow", "Aktive Skills auflisten und SKILL.md gezielt per skill_view laden.", &["skills_list", "skill_view", "skill_manage"]),
            ("delegation", "Subagenten & Delegation", "Workflow", "Aufgaben an spezialisierte Subagenten delegieren.", &["delegate_task", "send_session_message", "goal_manage"]),
            ("clarify", "Rückfragen-Dialog (Clarify)", "Workflow", "Interaktive Rückfragen mit Optionen im UI.", &["clarify"]),
            ("kanban", "Kanban Board Tools", "Workflow", "Karten erstellen, prüfen, verknüpfen, blockieren, anhängen und zeitplanen.", &[
                "kanban_show", "kanban_list", "kanban_complete", "kanban_block",
                "kanban_request_review", "kanban_request_changes", "kanban_heartbeat",
                "kanban_comment", "kanban_create", "kanban_link", "kanban_unblock",
                "kanban_attach", "kanban_attach_url", "kanban_attachments", "kanban_schedule"
            ]),
            ("project", "Desktop Projekte", "Workspace", "Projekt-Kontexte und lokale Ordner verwalten.", &["desktop_project"]),
            ("connections", "Connectors & Konten", "Integrations", "Verbundene API-Konten und OAuth-Status abfragen.", &["manage_connections"]),
            ("platform", "Messaging Plattform-Versand", "Integrations", "Nachrichten und Reaktionen auf aktive Plattformen senden.", &["send_message", "react_to_message"]),
            ("email", "E-Mail (IMAP / SMTP)", "Integrations", "E-Mails lesen und versenden (erfordert konfigurierte Zugangsdaten).", &["email_send", "email_read"]),
            ("sms", "SMS Versand", "Integrations", "SMS über konfigurierten SMS-Provider versenden.", &["sms_send"]),
            ("langflow", "Langflow Workflows (Bridge)", "Integrations", "Freigegebene Langflow-Workflows auflisten und direkt aus Rainbow Hermes starten (Allowlist-geschützt).", &["langflow_list_flows", "langflow_run"]),
            ("discord", "Discord Admin & Kanäle", "Integrations", "Erweiterte Discord-Verwaltungsfunktionen.", &["discord", "discord_admin"]),
            ("feishu", "Feishu / Lark Docs & Drive", "Integrations", "Dokumente und Drive-Kommentare auf Feishu verwalten.", &["feishu_doc_read", "feishu_drive_list_comments"]),
            ("yuanbao", "Yuanbao Chat Integration", "Integrations", "Gruppenabfragen und Direktnachrichten in Yuanbao.", &["yb_query_group_info", "yb_send_dm"]),
            ("memory", "Langzeitgedächtnis (MEMORY.md / USER.md)", "Workflow", "Dauerhafte Fakten, Präferenzen und zeitbegrenzte Arbeitszustände speichern.", &["memory"]),
            // Legacy-Config-Schlüssel für Abwärtskompatibilität in /v1/toolsets
            ("developer", "Code Execution & Developer Suite", "Legacy / Alias", "Erhaltener Alias für Entwickler-Funktionen (nutzt 'code'/'edit'/'git').", &[]),
            ("timeline", "TimeLine ERP Adapter Tools", "Legacy / Alias", "Erhaltener Schalter für TimeLine-Spezialfunktionen.", &[]),
        ];

        let show_timeline_toolset = configs
            .get("build.variant")
            .is_some_and(|v| v.eq_ignore_ascii_case("tl"))
            || configs
                .get("toolset.timeline")
                .is_some_and(|v| v == "true")
            || configs
                .get("plugin.timeline-erp-sync.enabled")
                .is_some_and(|v| v == "true");

        let schema_stats = hermes_agent::AgentLoop::estimate_toolset_schema_stats();
        let memory_globally_enabled = hermes_agent::AgentLoop::is_memory_globally_enabled(&configs);
        let mut toolsets_map = serde_json::Map::new();
        let mut catalog = Vec::with_capacity(specs.len());
        let mut active_schema_tokens: usize = 0;
        let mut total_active_tools: usize = 0;
        for (id, label, category, description, tools) in specs {
            if *id == "timeline" && !show_timeline_toolset {
                continue;
            }
            let en = is_enabled(id);
            toolsets_map.insert((*id).to_string(), Value::Bool(en));
            let (stat_tools, stat_bytes, stat_tokens) =
                schema_stats.get(id).copied().unwrap_or((tools.len(), 0, 0));
            let effectively_active = en && (*id != "memory" || memory_globally_enabled);
            if effectively_active && !tools.is_empty() {
                active_schema_tokens += stat_tokens;
                total_active_tools += stat_tools;
            }
            let opt_in = hermes_tools::toolsets::OPT_IN_TOOLSETS.contains(id);
            let (mut status, mut status_note) = Self::toolset_runtime_status(id);
            if *id == "memory" && !memory_globally_enabled {
                status = "requires-config";
                status_note = "Hinweis: memory.memory_enabled ist in den Einstellungen deaktiviert (blockiert das Memory-Tool trotz aktivem Schalter)";
            } else if *id == "langflow" {
                let has_url = configs
                    .get("langflow.base_url")
                    .is_some_and(|v| !v.trim().is_empty());
                let allowed_cnt = hermes_tools::parse_allowed_flows(
                    configs.get("langflow.allowed_flows").map(String::as_str),
                )
                .len();
                if has_url && allowed_cnt > 0 {
                    status = "rust-native";
                    status_note = "Langflow-Instanz und freigegebene Flows konfiguriert";
                } else if has_url {
                    status = "requires-config";
                    status_note = "Langflow-URL gesetzt — bitte mindestens einen Flow unter Connectors → Langflow freigeben";
                }
            }
            catalog.push(json!({
                "id": id,
                "label": label,
                "category": category,
                "description": description,
                "enabled": en,
                "tools": tools,
                "tool_count": stat_tools,
                "schema_bytes": stat_bytes,
                "estimated_tokens": stat_tokens,
                "opt_in": opt_in,
                "is_alias": tools.is_empty(),
                "status": status,
                "status_note": status_note,
            }));
        }

        let presets: Vec<Value> = hermes_tools::toolsets::TOOLSET_PRESETS
            .iter()
            .map(|preset| {
                let mut preset_tokens: usize = 0;
                let mut preset_tools: usize = 0;
                for tid in preset.enabled {
                    if let Some((cnt, _bytes, toks)) = schema_stats.get(tid) {
                        preset_tools += *cnt;
                        preset_tokens += *toks;
                    }
                }
                let matches_current = hermes_tools::toolsets::MANAGED_PRESET_TOOLSET_IDS
                    .iter()
                    .all(|tid| {
                        let expected = preset.enabled.contains(tid);
                        is_enabled(tid) == expected
                    });
                json!({
                    "id": preset.id,
                    "label": preset.label,
                    "description": preset.description,
                    "enabled_toolsets": preset.enabled,
                    "tool_count": preset_tools,
                    "estimated_tokens": preset_tokens,
                    "active": matches_current,
                })
            })
            .collect();

        let upstream_sets = hermes_tools::toolsets::get_all_toolsets().len();
        let max_bytes = configs
            .get("permissions.output_clip_chars")
            .or_else(|| configs.get("tool_output.max_bytes"))
            .cloned()
            .unwrap_or_else(|| "100000".to_string());
        let stag = configs
            .get("permissions.stagnation_detection")
            .or_else(|| configs.get("agent.stagnation_detection"))
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let raw_approval = configs
            .get("security.approval_mode")
            .or_else(|| configs.get("permissions.approval_mode"))
            .or_else(|| configs.get("approvals.mode"))
            .cloned()
            .unwrap_or_else(|| "smart".to_string());
        let approval = match hermes_agent::approval::ApprovalMode::parse(&raw_approval) {
            hermes_agent::approval::ApprovalMode::Manual => "manual".to_string(),
            hermes_agent::approval::ApprovalMode::Auto => "auto".to_string(),
            hermes_agent::approval::ApprovalMode::Smart => "smart".to_string(),
        };
        // Phase 2.6: Yolo-Mode + Approval-Timeout (Approval-Tiefe)
        let yolo = configs
            .get("security.yolo_mode")
            .map(|v| v == "true")
            .unwrap_or(false);
        let approval_timeout = configs
            .get("security.approval_timeout")
            .or_else(|| configs.get("approvals.timeout"))
            .cloned()
            .unwrap_or_else(|| "300".to_string());
        let allow_workspace_builds = configs
            .get("permissions.allow_workspace_builds")
            .is_some_and(|v| v == "true" || v == "1");
        let allow_workspace_scripts = configs
            .get("permissions.allow_workspace_scripts")
            .is_some_and(|v| v == "true" || v == "1");

        Json(json!({
            "toolsets": Value::Object(toolsets_map),
            "catalog": catalog,
            "presets": presets,
            "active_schema_tokens": active_schema_tokens,
            "total_active_tools": total_active_tools,
            "upstream_toolsets_count": upstream_sets,
            "guardrails": {
                "max_bytes": max_bytes,
                "stagnation_detection": stag,
                "approval_mode": approval,
                "yolo_mode": yolo,
                "approval_timeout": approval_timeout,
                "allow_workspace_builds": allow_workspace_builds,
                "allow_workspace_scripts": allow_workspace_scripts
            }
        }))
    }

    pub(crate) fn is_known_toolset_toggle_id(id: &str) -> bool {
        hermes_tools::toolsets::MANAGED_PRESET_TOOLSET_IDS.contains(&id)
            || matches!(id, "developer" | "timeline" | "mcp")
    }

    pub(super) async fn toolsets_toggle_handler(
        State(state): State<AppState>,
        Json(payload): Json<ToolsetTogglePayload>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;

        let id = payload.id.trim().to_ascii_lowercase();
        if !Self::is_known_toolset_toggle_id(&id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Unbekannte oder ungültige Toolset-ID '{}'", payload.id.trim()),
                })),
            );
        }
        let key = format!("toolset.{id}");
        let val = if payload.enabled { "true" } else { "false" };
        let db = state.db.current();
        if let Err(e) = db.set_config(&key, val) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "id": id,
                    "enabled": payload.enabled,
                    "error": format!("Toolset konnte nicht gespeichert werden: {e}"),
                })),
            );
        }
        let _ = state.event_bus.send(
            json!({
                "type": "toolsets_updated",
                "id": id,
                "enabled": payload.enabled,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        (
            StatusCode::OK,
            Json(json!({ "success": true, "id": id, "enabled": payload.enabled })),
        )
    }

    pub(super) async fn toolsets_preset_handler(
        State(state): State<AppState>,
        Json(payload): Json<ToolsetPresetPayload>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        use axum::http::StatusCode;

        let Some(preset) = hermes_tools::toolsets::find_toolset_preset(&payload.preset) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Unbekanntes Toolset-Preset '{}'", payload.preset),
                })),
            );
        };
        let mut pairs: Vec<(String, String)> = Vec::with_capacity(
            hermes_tools::toolsets::MANAGED_PRESET_TOOLSET_IDS.len() + 1,
        );
        for tid in hermes_tools::toolsets::MANAGED_PRESET_TOOLSET_IDS {
            let enabled = preset.enabled.contains(tid);
            pairs.push((
                format!("toolset.{tid}"),
                if enabled { "true" } else { "false" }.to_string(),
            ));
        }
        let db = state.db.current();
        // Audit #12: `toolset.profile = "lean"` für alle Presets (inkl. `full_kanban`), damit
        // künftige opt-in-Toolsets fail-closed bleiben, während alle verwalteten IDs explizit gesetzt werden.
        pairs.push(("toolset.profile".to_string(), "lean".to_string()));
        let pair_refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        // Alle verwalteten toolset.*-Schalter setzen und einen ggf. veralteten Legacy-Key `toolsets`
        // in derselben atomaren SQLite-Transaktion entfernen.
        if let Err(e) = db.set_configs_and_delete_atomic(&pair_refs, &["toolsets"]) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Preset konnte nicht gespeichert werden: {e}"),
                })),
            );
        }
        let _ = db.record_audit_event(
            None,
            "toolset",
            "preset_applied",
            None,
            Some("safe"),
            &format!(
                "Toolset-Preset '{}' aktiviert ({} Gruppen aktiv)",
                preset.id,
                preset.enabled.len()
            ),
        );
        let _ = state.event_bus.send(
            json!({
                "type": "toolsets_updated",
                "preset": preset.id,
                "timestamp": chrono::Utc::now().to_rfc3339()
            })
            .to_string(),
        );
        let schema_stats = hermes_agent::AgentLoop::estimate_toolset_schema_stats();
        let mut est_tokens = 0usize;
        let mut tool_count = 0usize;
        for tid in preset.enabled {
            if let Some((cnt, _bytes, toks)) = schema_stats.get(tid) {
                tool_count += *cnt;
                est_tokens += *toks;
            }
        }
        (
            StatusCode::OK,
            Json(json!({
                "success": true,
                "preset": preset.id,
                "label": preset.label,
                "enabled_toolsets": preset.enabled,
                "tool_count": tool_count,
                "estimated_tokens": est_tokens,
            })),
        )
    }

    /* ----------------------------------------------------------------------
    CONNECTORS & ACCOUNTS HANDLERS
    ---------------------------------------------------------------------- */
    pub(super) async fn connectors_get_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let lm_url = state
            .db
            .get_config("connector.lm_studio.url")
            .unwrap_or(None)
            .unwrap_or_else(|| "http://127.0.0.1:1234".to_string());
        let ol_url = state
            .db
            .get_config("connector.ollama.url")
            .unwrap_or(None)
            .unwrap_or_else(|| "http://127.0.0.1:11434".to_string());

        // L-05: Key-Vorschau ohne Byte-Slice-Panic-Risiko (Multi-Byte-sicher)
        let key_preview = |k: Option<&String>, prefix: &str| -> String {
            match k {
                Some(k) => {
                    let chars: Vec<char> = k.chars().collect();
                    if chars.len() > 4 {
                        // Prefix + erste 4 Zeichen + Ellipse (rest bleibt verborgen)
                        format!("{}{}…", prefix, chars.iter().take(4).collect::<String>())
                    } else {
                        String::new()
                    }
                }
                None => String::new(),
            }
        };
        let openai_key = state
            .db
            .get_config("connector.openai.key")
            .unwrap_or(None)
            .map(|k| key_preview(Some(&k), "sk-"));
        let anthropic_key = state
            .db
            .get_config("connector.anthropic.key")
            .unwrap_or(None)
            .map(|k| key_preview(Some(&k), "sk-ant-"));
        let openrouter_key = state
            .db
            .get_config("connector.openrouter.key")
            .unwrap_or(None)
            .map(|k| key_preview(Some(&k), "sk-or-"));

        // L-05: Lokale Endpoints werden jetzt tatsächlich per TCP-Check geprüft (früher immer connected:true)
        let lm_connected = Self::probe_endpoint(&lm_url).await;
        let ol_connected = Self::probe_endpoint(&ol_url).await;

        Json(json!({
            "connectors": [
                { "id": "lm_studio", "name": "LM Studio (Lokal)", "type": "local", "endpoint": lm_url, "connected": lm_connected },
                { "id": "ollama", "name": "Ollama (Lokal)", "type": "local", "endpoint": ol_url, "connected": ol_connected },
                { "id": "openai", "name": "OpenAI Platform", "type": "cloud", "configured": openai_key.is_some(), "key_preview": openai_key },
                { "id": "anthropic", "name": "Anthropic Claude", "type": "cloud", "configured": anthropic_key.is_some(), "key_preview": anthropic_key },
                { "id": "openrouter", "name": "OpenRouter AI", "type": "cloud", "configured": openrouter_key.is_some(), "key_preview": openrouter_key }
            ]
        }))
    }

    /// L-05: Kurzer TCP-Erreichbarkeitscheck für lokale Inferenz-Endpoints.
    pub(super) async fn probe_endpoint(url: &str) -> bool {
        let addr_str = url
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        match addr_str.parse::<std::net::SocketAddr>() {
            Ok(addr) => tokio::time::timeout(
                std::time::Duration::from_millis(600),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false),
            Err(_) => false,
        }
    }

    pub(super) async fn connectors_save_handler(
        State(state): State<AppState>,
        Json(payload): Json<ConnectorSavePayload>,
    ) -> Json<serde_json::Value> {
        if let Some(key) = payload.key {
            let _ = state
                .db
                .set_config(&format!("connector.{}.key", payload.id), &key);
        }
        if let Some(endpoint) = payload.endpoint {
            let _ = state
                .db
                .set_config(&format!("connector.{}.url", payload.id), &endpoint);
        }
        Json(json!({ "success": true }))
    }

    /* ----------------------------------------------------------------------
    MESSAGING PLATFORMS (BOTS) HANDLERS
    ---------------------------------------------------------------------- */
    pub(crate) const NATIVE_MESSAGING_PLATFORMS: &[&str] = &[
        "telegram",
        "discord",
        "slack",
        "matrix",
        "signal",
        "email",
        "whatsapp",
        "whatsapp_cloud",
        "teams",
        "google_chat",
        "irc",
        "line",
        "mattermost",
        "ntfy",
        "bluebubbles",
        "simplex",
    ];

    pub(crate) fn is_native_messaging_platform(id: &str) -> bool {
        Self::NATIVE_MESSAGING_PLATFORMS.contains(&id)
    }

    /// Primärer Token-/Secret-Konfigurationsschlüssel pro nativer Plattform gemäß `PlatformState::build`.
    pub(crate) fn native_platform_primary_token_key(id: &str) -> Option<&'static str> {
        match id {
            "telegram" => Some("telegram.bot_token"),
            "discord" => Some("discord.bot_token"),
            "slack" => Some("slack.bot_token"),
            "matrix" => Some("matrix.access_token"),
            "signal" => None,
            "email" => Some("email.password"),
            "whatsapp" => Some("whatsapp.bridge_token"),
            "whatsapp_cloud" => Some("whatsapp_cloud.access_token"),
            "teams" => Some("teams.app_password"),
            "google_chat" => Some("google_chat.verification_token"),
            "irc" => Some("irc.password"),
            "line" => Some("line.channel_access_token"),
            "mattermost" => Some("mattermost.token"),
            "ntfy" => Some("ntfy.token"),
            "bluebubbles" => Some("bluebubbles.password"),
            "simplex" => None,
            _ => None,
        }
    }

    /// Sekundärer Webhook-/Signing-Secret-Schlüssel pro nativer Plattform gemäß `PlatformState::build`.
    pub(crate) fn native_platform_signing_secret_key(id: &str) -> Option<&'static str> {
        match id {
            "slack" => Some("slack.signing_secret"),
            "whatsapp_cloud" => Some("whatsapp_cloud.app_secret"),
            "teams" => Some("teams.webhook_secret"),
            "google_chat" => Some("google_chat.verification_token"),
            "line" => Some("line.channel_secret"),
            "bluebubbles" => Some("bluebubbles.webhook_secret"),
            _ => None,
        }
    }

    fn native_platform_token_is_set(
        id: &str,
        configs: &std::collections::HashMap<String, String>,
    ) -> bool {
        let non_empty = |k: &str| configs.get(k).is_some_and(|v| !v.trim().is_empty());
        if let Some(primary) = Self::native_platform_primary_token_key(id)
            && non_empty(primary)
        {
            return true;
        }
        if non_empty(&format!("messaging.{id}.token")) {
            return true;
        }
        match id {
            "signal" => non_empty("signal.phone_number") && non_empty("signal.api_url"),
            "whatsapp" => non_empty("whatsapp.bridge_url"),
            "google_chat" => {
                non_empty("google_chat.access_token")
                    || non_empty("google_chat.webhook_url")
                    || non_empty("messaging.google_chat.webhook_secret")
            }
            "irc" => non_empty("irc.server") && non_empty("irc.nick"),
            "ntfy" => non_empty("ntfy.topic"),
            "simplex" => non_empty("simplex.ws_url"),
            _ => false,
        }
    }

    pub(super) async fn messaging_status_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let mut platforms = state.messaging_manager.list().await;
        // Phase 3: Echten Plattform-Runner + Config in den Status spiegeln (für alle 16 nativen Plattformen)
        let (active, handles_non_empty, pending_bridge) = {
            let ps = state
                .platform_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let active = ps
                .runner
                .as_ref()
                .map(|r| r.registered_platforms())
                .unwrap_or_default();
            (active, !ps.handles.is_empty(), ps.pending_bridge.clone())
        };
        let configs = state.db.get_all_configs().unwrap_or_default();
        for p in platforms.iter_mut() {
            if Self::is_native_messaging_platform(p.id.as_str()) {
                let enabled_key = format!("{}.enabled", p.id);
                if configs.contains_key(&enabled_key) {
                    p.enabled = hermes_platforms::config_bool(&configs, &enabled_key);
                }
                p.running = (active.contains(&p.id) && handles_non_empty)
                    || pending_bridge.contains(&p.id);
                p.token_set = Self::native_platform_token_is_set(&p.id, &configs);
                if let Some(raw_al) = configs.get(&format!("messaging.{}.allowlist", p.id)) {
                    p.allowlist = raw_al
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
        }
        Json(json!({ "platforms": platforms }))
    }

    /// WP-8.2b: getMe-URL (testbar ohne Netzwerk). Respektiert `telegram.api_base`.
    pub fn telegram_me_url(token: &str, api_base: Option<&str>) -> String {
        let base = api_base
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.telegram.org")
            .trim_end_matches('/');
        format!("{base}/bot{token}/getMe")
    }

    /// GET /api/messaging/telegram/me — Bot-Identität via Telegram getMe (QR-Onboarding).
    pub(super) async fn telegram_me_handler(
        State(state): State<AppState>,
    ) -> Json<serde_json::Value> {
        let token = state
            .db
            .get_config("telegram.bot_token")
            .ok()
            .flatten()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let Some(token) = token else {
            return Json(json!({ "ok": false, "error": "Kein Telegram-Bot-Token gesetzt (Messaging → Telegram)." }));
        };
        let api_base = state.db.get_config("telegram.api_base").ok().flatten();
        let url = Self::telegram_me_url(&token, api_base.as_deref());
        let client = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .build()
        {
            Ok(c) => c,
            Err(e) => return Json(json!({ "ok": false, "error": format!("HTTP-Client: {e}") })),
        };
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let v: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
                if v["ok"].as_bool() == Some(true) {
                    Json(json!({
                        "ok": true,
                        "username": v["result"]["username"],
                        "first_name": v["result"]["first_name"],
                        "link": format!("https://t.me/{}", v["result"]["username"]),
                    }))
                } else {
                    Json(json!({
                        "ok": false,
                        "error": format!(
                            "Telegram-API: {}",
                            v.get("description").and_then(|d| d.as_str()).unwrap_or("unbekannter Fehler")
                        ),
                    }))
                }
            }
            Ok(resp) => Json(json!({
                "ok": false,
                "error": format!(
                    "Telegram-API HTTP {}: {}",
                    resp.status(),
                    resp.text().await.unwrap_or_default().replace(&token, "[REDACTED]")
                ),
            })),
            Err(e) => Json(json!({
                "ok": false,
                "error": format!(
                    "Keine Verbindung zur Telegram-API: {}",
                    e.without_url().to_string().replace(&token, "[REDACTED]")
                )
            })),
        }
    }

    pub(super) async fn messaging_save_handler(
        State(state): State<AppState>,
        Json(payload): Json<MessagingSavePayload>,
    ) -> Json<serde_json::Value> {
        let id = payload.id.trim().to_string();
        let is_native = Self::is_native_messaging_platform(&id);
        let mut effective_token = payload.token.clone();
        if let Some(ref t) = payload.token {
            if crate::env_api::is_redacted_preview(t) || Self::is_masked_secret(t) {
                effective_token = None;
            } else {
                let trimmed_tok = t.trim();
                let _ = state
                    .db
                    .set_config(&format!("messaging.{id}.token"), trimmed_tok);
                if let Some(primary_key) = Self::native_platform_primary_token_key(&id) {
                    let _ = state.db.set_config(primary_key, trimmed_tok);
                } else if id == "simplex"
                    && (trimmed_tok.starts_with("ws://") || trimmed_tok.starts_with("wss://"))
                {
                    let _ = state.db.set_config("simplex.ws_url", trimmed_tok);
                }
            }
        }
        if let Some(ref secret) = payload.signing_secret {
            let trimmed = secret.trim();
            if !trimmed.is_empty()
                && !crate::env_api::is_redacted_preview(trimmed)
                && !Self::is_masked_secret(trimmed)
            {
                let _ = state
                    .db
                    .set_config(&format!("messaging.{id}.signing_secret"), trimmed);
                if let Some(secret_key) = Self::native_platform_signing_secret_key(&id) {
                    let _ = state.db.set_config(secret_key, trimmed);
                }
            }
        }
        // Phase 3: Allowlist in der Config persistieren (BotRunner & Adapter filtern danach)
        if let Some(ref al) = payload.allowlist {
            let _ = state
                .db
                .set_config(&format!("messaging.{id}.allowlist"), &al.join(","));
        }
        if is_native {
            let enabled_key = format!("{id}.enabled");
            if let Some(en) = payload.enabled {
                let _ = state
                    .db
                    .set_config(&enabled_key, if en { "true" } else { "false" });
                let _ = state.messaging_manager.toggle_daemon(&id, en).await;
            } else if state.db.get_config(&enabled_key).ok().flatten().is_none() {
                let cur_en = state
                    .messaging_manager
                    .list()
                    .await
                    .into_iter()
                    .find(|p| p.id == id)
                    .is_some_and(|p| p.enabled);
                let _ = state
                    .db
                    .set_config(&enabled_key, if cur_en { "true" } else { "false" });
            }
        }
        let update_res = state
            .messaging_manager
            .update(&id, effective_token, payload.allowlist)
            .await;
        if is_native {
            let active = state.restart_platforms();
            return match update_res {
                Ok(_) => Json(json!({ "success": true, "active_platforms": active })),
                Err(e) => Json(json!({ "success": false, "error": e })),
            };
        }
        match update_res {
            Ok(_) => Json(json!({ "success": true })),
            Err(e) => Json(json!({ "success": false, "error": e })),
        }
    }

    pub(super) async fn messaging_toggle_handler(
        State(state): State<AppState>,
        Json(payload): Json<MessagingTogglePayload>,
    ) -> Json<serde_json::Value> {
        let id = payload.id.trim().to_string();
        // Phase 3: Toggle schreibt `{id}.enabled` für alle 16 nativen Plattformen und startet den Plattform-Runner neu
        if Self::is_native_messaging_platform(&id) {
            let _ = state.db.set_config(
                &format!("{id}.enabled"),
                if payload.running { "true" } else { "false" },
            );
            let active = state.restart_platforms();
            match state
                .messaging_manager
                .toggle_daemon(&id, payload.running)
                .await
            {
                Ok(_) => Json(
                    json!({ "success": true, "running": payload.running, "active_platforms": active }),
                ),
                Err(e) => Json(json!({ "success": false, "error": e })),
            }
        } else {
            match state
                .messaging_manager
                .toggle_daemon(&id, payload.running)
                .await
            {
                Ok(_) => Json(json!({ "success": true, "running": payload.running })),
                Err(e) => Json(json!({ "success": false, "error": e })),
            }
        }
    }

}
