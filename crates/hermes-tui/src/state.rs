//! WP-5.1: TUI-State-Machine — pure Zustandsübergänge ohne Terminal-Kopplung.
//!
//! Der App-Loop übergibt `ClientMsg`/Tasten an die State; die State antwortet
//! mit optionalen ausgehenden Requests (`Outgoing`) und der Render-Layer liest
//! den Zustand nur. So sind alle Übergänge unit-testbar.

use serde_json::{json, Map, Value};

/// Ein ausgehender Gateway-Request (wird vom App-Loop gesendet).
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub method: String,
    pub params: Value,
}

impl Outgoing {
    fn new(method: &str, params: Value) -> Self {
        Self { method: method.to_string(), params }
    }
}

/// Eintrag im Transkript.
#[derive(Debug, Clone)]
pub enum TranscriptItem {
    User(String),
    /// Laufende Assistant-Antwort (wird bei assistant_delta erweitert).
    Assistant(String),
    ToolCall { name: String, args: String, output: Option<String> },
    System(String),
}

/// Auswählbares Modell im Model-Picker-Overlay.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelOption {
    pub id: String,
    pub label: String,
    pub provider: String,
}

/// Geladener Skill für das Skills/Tools-Overlay.
#[derive(Debug, Clone, PartialEq)]
pub struct SkillEntry {
    pub name: String,
    pub description: String,
    pub enabled: bool,
}

/// Modus des TUI.
#[derive(Debug, Clone, PartialEq)]
#[derive(Default)]
pub enum Mode {
    #[default]
    Chat,
    Sessions,
    ModelPicker {
        options: Vec<ModelOption>,
        cursor: usize,
        filter: String,
    },
    SkillsStatus {
        skills: Vec<SkillEntry>,
        toolsets: Vec<(String, bool)>,
        cursor: usize,
    },
    /// Approval-Modal (Zahlen-Tasten antworten).
    Approval { prompt_id: String, options: Vec<String> },
    /// Clarify-Modal (Fragen aus `clarify_pending`): Zahlentaste wählt/toggelt eine
    /// Option der aktuellen Frage, Enter bestätigt und geht zur nächsten; Open-Ended
    /// Fragen (`choices = null`) werden in der Eingabezeile getippt. Bei der letzten
    /// Frage wird `request.answer` mit `{id, answers: {qid: …}}` gesendet.
    Clarify {
        id: String,
        questions: Vec<Value>,
        current: usize,
        selected: Vec<usize>,
        answers: Map<String, Value>,
    },
}


/// Session-Info für die Sessions-Ansicht.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub title: String,
    pub updated_at: Option<String>,
}

/// Statuszeile-Daten.
#[derive(Debug, Default)]
pub struct StatusInfo {
    pub model: String,
    pub connected: bool,
    pub turn_active: bool,
    pub session_id: String,
}

/// Liefert die aktuelle UTC-Uhrzeit als `HH:MM` (ohne zusätzliche Crate-Abhängigkeit).
pub fn current_hhmm() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let hour = (secs / 3600) % 24;
    let min = (secs / 60) % 60;
    format!("{hour:02}:{min:02}")
}

/// Extrahiert `HH:MM` aus einem ISO-8601/RFC-3339-Timestamp (z. B. `2026-12-01T14:35:12Z`).
pub fn format_hhmm_from_iso(raw: &str) -> Option<String> {
    let sep_idx = raw.find('T').or_else(|| raw.find(' '))?;
    let time_part = raw.get(sep_idx + 1..)?;
    let hhmm = time_part.get(..5)?;
    let b = hhmm.as_bytes();
    if b.len() == 5
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2] == b':'
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
    {
        let h: u8 = hhmm[..2].parse().ok()?;
        let m: u8 = hhmm[3..5].parse().ok()?;
        if h < 24 && m < 60 {
            return Some(hhmm.to_string());
        }
    }
    None
}

/// Der komplette TUI-Zustand.
#[derive(Debug, Default)]
pub struct TuiState {
    pub transcript: Vec<TranscriptItem>,
    /// Parallele `[HH:MM]`-Timestamps je Transkript-Eintrag (kompatibel zu direktem `transcript.push`).
    pub transcript_timestamps: Vec<String>,
    pub input: String,
    pub mode: Mode,
    pub sessions: Vec<SessionInfo>,
    pub session_cursor: usize,
    pub status: StatusInfo,
    /// Offene Request-IDs → erwartete Methode (für Response-Routing).
    pub pending: std::collections::HashMap<u64, String>,
    /// True, wenn im aktuellen Turn assistant_delta-Events ankamen (verhindert Duplikat bei turn_complete).
    /// Scroll-Offset vom Ende des Transkripts (0 = ganz unten).
    pub scroll_offset: usize,
    /// Suchfilter im Sessions-Overlay (Live-Filter).
    pub session_filter: String,
    got_deltas_this_turn: bool,
}

impl TuiState {
    pub fn new() -> Self {
        let mut s = Self::default();
        s.push_transcript(TranscriptItem::System(
            "Hermes TUI — Enter senden · Esc abbrechen · s Sessions · /fork · /export · q beenden"
                .into(),
        ));
        s
    }

    /// Hängt einen Eintrag mit aktuellem `HH:MM`-Timestamp ans Transkript an.
    pub fn push_transcript(&mut self, item: TranscriptItem) {
        self.push_transcript_with_ts(item, current_hhmm());
    }

    /// Hängt einen Eintrag mit explizitem `HH:MM`-Timestamp ans Transkript an.
    pub fn push_transcript_with_ts(&mut self, item: TranscriptItem, hhmm: impl Into<String>) {
        while self.transcript_timestamps.len() < self.transcript.len() {
            self.transcript_timestamps.push(String::new());
        }
        self.transcript.push(item);
        self.transcript_timestamps.push(hhmm.into());
    }

    /// Liefert den nicht-leeren `HH:MM`-Timestamp für Transkript-Index `idx`, falls vorhanden.
    pub fn timestamp_for(&self, idx: usize) -> Option<&str> {
        self.transcript_timestamps
            .get(idx)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// Sendet einen Prompt und schaltet auf Turn-Aktiv.
    pub fn submit_prompt(&mut self, text: &str) -> Option<Outgoing> {
        let prompt = text.trim();
        if prompt.is_empty() {
            return None;
        }
        self.push_transcript(TranscriptItem::User(prompt.to_string()));
        self.input.clear();
        self.status.turn_active = true;
        self.got_deltas_this_turn = false;
        self.scroll_offset = 0;
        // Gateway-Vertrag: params = { session_id?, text }.
        Some(Outgoing::new(
            "prompt.submit",
            json!({ "session_id": if self.status.session_id.is_empty() { Value::Null } else { Value::String(self.status.session_id.clone()) }, "text": prompt }),
        ))
    }

    /// Behandelt eine eingehende WS-Nachricht (Response oder Event).
    /// Liefert ausgehende Requests (z.B. session.resume zum Attach nach prompt.submit).
    pub fn handle_client_msg(&mut self, id: Option<u64>, event_type: &str, payload: &Value) -> Vec<Outgoing> {
        match event_type {
            // ── Responses auf eigene Requests ────────────────────────────────
            "response" => {
                let Some(rid) = id else { return vec![] };
                let method = self.pending.get(&rid).cloned();
                self.pending.remove(&rid);
                match (method.as_deref(), payload.get("ok").and_then(|o| o.as_bool())) {
                    // prompt.submit akzeptiert → Session-ID merken + Attach (Events nur für attached Conns).
                    (Some("prompt.submit"), Some(true) | None) => {
                        let sid = payload["session_id"].as_str().map(String::from);
                        match sid {
                            Some(sid) if !sid.is_empty() => {
                                self.status.session_id = sid.clone();
                                vec![Outgoing::new("session.resume", json!({ "session_id": sid }))]
                            }
                            _ => vec![],
                        }
                    }
                    (Some("session.list"), _) => {
                        self.apply_sessions_list(payload);
                        vec![]
                    }
                    // session.resume liefert den Snapshot → Transkript auffüllen (kein ok-Feld).
                    (Some("session.resume"), _) => {
                        self.apply_session_snapshot(payload);
                        vec![]
                    }
                    // model.options → Statuszeile (Provider/Modell).
                    (Some("model.set") | Some("model.switch"), Some(true)) => {
                        let provider = payload["provider"].as_str().unwrap_or("?");
                        let model = payload["model"].as_str().unwrap_or("?");
                        if !model.is_empty() && model != "?" {
                            self.status.model = format!("{provider}/{model}");
                        }
                        vec![]
                    }
                    (Some("skills.list"), _) => {
                        if let Mode::SkillsStatus { skills, cursor, .. } = &mut self.mode
                            && let Some(arr) = payload["skills"].as_array().or_else(|| payload.as_array()) {
                                *skills = arr
                                    .iter()
                                    .map(|s| SkillEntry {
                                        name: s["name"].as_str().unwrap_or("?").to_string(),
                                        description: s["description"].as_str().unwrap_or("").to_string(),
                                        enabled: s["enabled"].as_bool().unwrap_or(true),
                                    })
                                    .collect();
                                *cursor = 0;
                            }
                        vec![]
                    }
                    (Some("tools.status") | Some("toolsets.get"), _) => {
                        if let Mode::SkillsStatus { toolsets, .. } = &mut self.mode {
                            let obj = payload.get("toolsets").and_then(|v| v.as_object()).or_else(|| payload.as_object());
                            if let Some(map) = obj {
                                let mut list: Vec<(String, bool)> = map
                                    .iter()
                                    .filter(|(k, v)| k.as_str() != "ok" && v.is_boolean())
                                    .map(|(k, v)| (k.clone(), v.as_bool().unwrap_or(false)))
                                    .collect();
                                list.sort_by(|a, b| a.0.cmp(&b.0));
                                *toolsets = list;
                            }
                        }
                        vec![]
                    }
                    (Some("model.options"), Some(true)) => {
                        let provider = payload["provider"].as_str().unwrap_or("?");
                        let model = payload["model"].as_str().unwrap_or("?");
                        self.status.model = format!("{provider}/{model}");
                        let parsed = Self::parse_model_options(payload, provider, model);
                        if let Mode::ModelPicker { options, cursor, .. } = &mut self.mode {
                            *options = parsed;
                            *cursor = 0;
                        }
                        vec![]
                    }
                    _ => vec![],
                }
            }
            // ── Gateway-Events (rpc_hub, session-scoped) ─────────────────────
            "turn_started" | "message.start" => {
                self.status.turn_active = true;
                if let Some(sid) = payload["session_id"].as_str() {
                    self.status.session_id = sid.to_string();
                }
                vec![]
            }
            "assistant_delta" | "message.delta" => {
                if let Some(delta) = payload["delta"].as_str().or_else(|| payload["text"].as_str()) {
                    self.got_deltas_this_turn = true;
                    match self.transcript.last_mut() {
                        Some(TranscriptItem::Assistant(buf)) => buf.push_str(delta),
                        _ => self.push_transcript(TranscriptItem::Assistant(delta.to_string())),
                    }
                }
                vec![]
            }
            "tool_call" | "tool.start" => {
                let name = payload["name"].as_str().unwrap_or("?").to_string();
                let args = payload["args_summary"]
                    .as_str()
                    .or_else(|| payload["args_text"].as_str())
                    .or_else(|| payload["preview"].as_str())
                    .unwrap_or("")
                    .to_string();
                self.push_transcript(TranscriptItem::ToolCall { name, args, output: None });
                vec![]
            }
            "tool_result" | "tool.complete" => {
                // Output zum letzten noch offenen ToolCall hängen.
                let out = payload["output_summary"]
                    .as_str()
                    .or_else(|| payload["result_text"].as_str())
                    .or_else(|| payload["summary"].as_str())
                    .unwrap_or("")
                    .to_string();
                for item in self.transcript.iter_mut().rev() {
                    if let TranscriptItem::ToolCall { output, .. } = item {
                        *output = Some(out);
                        break;
                    }
                }
                vec![]
            }
            "turn_complete" | "message.complete" => {
                self.status.turn_active = false;
                // Ohne Streaming-Deltas (z.B. Fallback-Provider) die finale Antwort ergänzen.
                if !self.got_deltas_this_turn
                    && let Some(resp) =
                        payload["response"].as_str().or_else(|| payload["text"].as_str())
                        && !resp.trim().is_empty()
                    {
                        self.push_transcript(TranscriptItem::Assistant(resp.to_string()));
                    }
                vec![]
            }
            "turn_error" | "error" => {
                self.status.turn_active = false;
                if let Some(err) =
                    payload["error"].as_str().or_else(|| payload["message"].as_str())
                {
                    self.push_transcript(TranscriptItem::System(format!("Fehler: {err}")));
                }
                vec![]
            }
            "session_title" | "session.title" => {
                if let (Some(sid), Some(title)) =
                    (payload["session_id"].as_str(), payload["title"].as_str())
                    && let Some(entry) = self.sessions.iter_mut().find(|s| s.id == sid) {
                        entry.title = title.to_string();
                    }
                vec![]
            }
            "sessions_changed" | "sessions.changed" => {
                if matches!(self.mode, Mode::Sessions) {
                    vec![Outgoing::new("session.list", json!({}))]
                } else {
                    vec![]
                }
            }
            // Approval-Flow (approval.rs): Modal mit festen Decision-Optionen.
            "approval_pending" | "approval.requested" => {
                let id = payload["id"]
                    .as_str()
                    .or_else(|| payload["approval_id"].as_str())
                    .or_else(|| payload["request_id"].as_str())
                    .unwrap_or("")
                    .to_string();
                let tool = payload["tool_name"]
                    .as_str()
                    .or_else(|| payload["tool"].as_str())
                    .unwrap_or("?")
                    .to_string();
                let summary = payload["input_summary"]
                    .as_str()
                    .or_else(|| payload["command"].as_str())
                    .or_else(|| payload["summary"].as_str())
                    .unwrap_or("")
                    .to_string();
                if self.status.session_id.is_empty()
                    && let Some(sid) = payload["session_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    self.status.session_id = sid.to_string();
                }
                self.push_transcript(TranscriptItem::System(format!(
                    "Approval nötig: {tool} — {summary}"
                )));
                if !id.is_empty() {
                    self.mode = Mode::Approval {
                        prompt_id: id,
                        options: vec!["approve".into(), "deny".into(), "approve_pattern".into()],
                    };
                }
                vec![]
            }
            // Clarify-Flow (clarify.rs): Modal mit Fragen aus dem Wire-Payload.
            // `questions` bleibt rohes JSON — qid/question/choices/multi_select werden
            // beim Rendern und bei der Antwortbildung geparst.
            "clarify_pending" | "clarify.requested" => {
                let id = payload["id"]
                    .as_str()
                    .or_else(|| payload["clarify_id"].as_str())
                    .or_else(|| payload["request_id"].as_str())
                    .unwrap_or("")
                    .to_string();
                let questions = payload["questions"].as_array().cloned().unwrap_or_default();
                if !id.is_empty() && !questions.is_empty() {
                    self.push_transcript(TranscriptItem::System(format!(
                        "Clarify nötig: {} {}",
                        questions.len(),
                        if questions.len() == 1 { "Frage" } else { "Fragen" }
                    )));
                    self.mode = Mode::Clarify {
                        id,
                        questions,
                        current: 0,
                        selected: vec![],
                        answers: Map::new(),
                    };
                }
                vec![]
            }
            _ => vec![],
        }
    }

    /// session.resume-Snapshot → Transkript aus gespeicherten Messages aufbauen.
    fn apply_session_snapshot(&mut self, payload: &Value) {
        let Some(msgs) = payload["messages"].as_array() else { return };
        for m in msgs {
            let role = m["role"].as_str().unwrap_or("");
            let content = m["content"].as_str().unwrap_or("").to_string();
            let ts = m["timestamp"]
                .as_str()
                .and_then(format_hhmm_from_iso)
                .unwrap_or_else(current_hhmm);
            match role {
                "user" => self.push_transcript_with_ts(TranscriptItem::User(content), ts),
                "assistant" if !content.is_empty() => {
                    self.push_transcript_with_ts(TranscriptItem::Assistant(content), ts)
                }
                _ => {} // system/tool-Messages im Snapshot überspringen (Konsistenz)
            }
        }
    }

    fn apply_sessions_list(&mut self, payload: &Value) {
        let Some(arr) = payload["sessions"].as_array().or_else(|| payload.as_array()) else { return };
        self.sessions = arr
            .iter()
            .map(|s| SessionInfo {
                id: s["id"].as_str().unwrap_or("").to_string(),
                title: s["title"].as_str().unwrap_or("(ohne Titel)").to_string(),
                updated_at: s["last_activity_at"].as_str().map(String::from),
            })
            .filter(|s| !s.id.is_empty())
            .collect();
        self.session_cursor = 0;
    }

    /// Tasten-Handling. Liefert ausgehende Requests + `quit`-Flag.
    pub fn handle_key(&mut self, key: Key) -> (Vec<Outgoing>, bool /* quit */) {
        match &self.mode {
            Mode::Chat => match key {
                Key::Char(c) if !c.is_control() && c != ' ' && !(matches!(c, 's' | 'm' | 't') && self.input.is_empty() && !self.status.turn_active) => {
                    self.input.push(c);
                    (vec![], false)
                }
                Key::Char(' ') => {
                    self.input.push(' ');
                    (vec![], false)
                }
                Key::Backspace => {
                    self.input.pop();
                    (vec![], false)
                }
                Key::Enter => {
                    let text = std::mem::take(&mut self.input);
                    let trimmed = text.trim();
                    match trimmed {
                        "/model" => {
                            self.mode = Mode::ModelPicker { options: vec![], cursor: 0, filter: String::new() };
                            return (vec![Outgoing::new("model.options", json!({}))], false);
                        }
                        "/skills" | "/tools" => {
                            self.mode = Mode::SkillsStatus { skills: vec![], toolsets: vec![], cursor: 0 };
                            return (vec![
                                Outgoing::new("skills.list", json!({})),
                                Outgoing::new("tools.status", json!({})),
                            ], false);
                        }
                        "/sessions" => {
                            self.session_filter.clear();
                            self.session_cursor = 0;
                            self.mode = Mode::Sessions;
                            return (vec![Outgoing::new("session.list", json!({}))], false);
                        }
                        _ => {}
                    }
                    if trimmed == "/fork" || trimmed.starts_with("/fork ") {
                        let sid = self.status.session_id.trim().to_string();
                        if sid.is_empty() {
                            self.push_transcript(TranscriptItem::System(
                                "Kein aktiver Chat zum Forken vorhanden.".into(),
                            ));
                            return (vec![], false);
                        }
                        let custom_title = trimmed
                            .strip_prefix("/fork")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        return (
                            vec![Outgoing::new(
                                "sessions.fork",
                                json!({ "session_id": sid, "title": custom_title }),
                            )],
                            false,
                        );
                    }
                    if trimmed == "/export" || trimmed.starts_with("/export ") {
                        let sid = self.status.session_id.trim().to_string();
                        if sid.is_empty() {
                            self.push_transcript(TranscriptItem::System(
                                "Kein aktiver Chat zum Exportieren vorhanden.".into(),
                            ));
                            return (vec![], false);
                        }
                        let raw_fmt = trimmed
                            .strip_prefix("/export")
                            .map(str::trim)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let fmt = if raw_fmt.is_empty() {
                            "md".to_string()
                        } else if matches!(raw_fmt.as_str(), "md" | "markdown" | "html" | "json") {
                            if raw_fmt == "markdown" {
                                "md".to_string()
                            } else {
                                raw_fmt
                            }
                        } else {
                            self.push_transcript(TranscriptItem::System(format!(
                                "Unbekanntes Export-Format '{raw_fmt}' (erlaubt: md, html, json)."
                            )));
                            return (vec![], false);
                        };
                        return (
                            vec![Outgoing::new(
                                "sessions.export",
                                json!({ "session_id": sid, "format": fmt }),
                            )],
                            false,
                        );
                    }
                    match self.submit_prompt(&text) {
                        Some(req) => (vec![req], false),
                        None => (vec![], false),
                    }
                }
                // Bracketed-Paste: kompletter Text (inkl. Zeilenumbrüche) in die Eingabe.
                Key::Paste(text) => {
                    self.input.push_str(&text);
                    (vec![], false)
                }
                Key::Esc if self.status.turn_active => {
                    // prompt.abort verlangt eine gültige session_id — nur senden, wenn bekannt.
                    let sid = self.status.session_id.clone();
                    if !sid.is_empty() {
                        (vec![Outgoing::new("prompt.abort", json!({ "session_id": sid }))], false)
                    } else {
                        (vec![], false)
                    }
                }
                // 's' öffnet den Session-Browser nur bei leerem Input und ohne laufenden Turn — sonst normales Zeichen.
                Key::PageUp => { self.scroll_up(5); (vec![], false) }
                Key::PageDown => { self.scroll_down(5); (vec![], false) }
                Key::Char('m') if self.input.is_empty() && !self.status.turn_active => {
                    self.mode = Mode::ModelPicker { options: vec![], cursor: 0, filter: String::new() };
                    (vec![Outgoing::new("model.options", json!({}))], false)
                }
                Key::Char('t') if self.input.is_empty() && !self.status.turn_active => {
                    self.mode = Mode::SkillsStatus { skills: vec![], toolsets: vec![], cursor: 0 };
                    (vec![
                        Outgoing::new("skills.list", json!({})),
                        Outgoing::new("tools.status", json!({})),
                    ], false)
                }
                Key::Char('s') if self.input.is_empty() && !self.status.turn_active => {
                    self.session_filter.clear();
                    self.session_cursor = 0;
                    self.mode = Mode::Sessions;
                    (vec![Outgoing::new("session.list", json!({}))], false)
                }
                Key::Char('s') => {
                    self.input.push('s');
                    (vec![], false)
                }
                Key::Quit => (vec![], true),
                _ => (vec![], false),
            },
            Mode::Sessions => match key {
                Key::Up if self.session_cursor > 0 => {
                    self.session_cursor -= 1;
                    (vec![], false)
                }
                Key::Down if self.session_cursor + 1 < self.filtered_sessions().len() => {
                    self.session_cursor += 1;
                    (vec![], false)
                }
                Key::Enter => {
                    let sid = self.filtered_sessions().get(self.session_cursor).map(|s| s.id.clone());
                    self.session_filter.clear();
                    self.mode = Mode::Chat;
                    match sid {
                        Some(sid) => (
                            vec![Outgoing::new(
                                "session.resume",
                                json!({ "session_id": sid }),
                            )],
                            false,
                        ),
                        None => (vec![], false),
                    }
                }
                Key::Backspace => {
                    self.session_filter.pop();
                    self.session_cursor = 0;
                    (vec![], false)
                }
                Key::Char(c) if !c.is_control() => {
                    self.session_filter.push(c);
                    self.session_cursor = 0;
                    (vec![], false)
                }
                Key::Esc if !self.session_filter.is_empty() => {
                    self.session_filter.clear();
                    self.session_cursor = 0;
                    (vec![], false)
                }
                Key::Esc | Key::Quit => {
                    self.session_filter.clear();
                    self.mode = Mode::Chat;
                    (vec![], key == Key::Quit)
                }
                _ => (vec![], false),
            },
            Mode::ModelPicker { .. } => self.handle_model_picker_key(key),
            Mode::SkillsStatus { .. } => self.handle_skills_key(key),
            Mode::Approval { prompt_id, options } => {
                // Clonen, bevor self.mode zugewiesen wird (Borrow auf &self.mode sonst aktiv).
                let pid = prompt_id.clone();
                let opts = options.clone();
                match key {
                    Key::Char(c @ '1'..='9') => {
                        let idx = (c.to_digit(10).unwrap() - 1) as usize;
                        self.mode = Mode::Chat;
                        if let Some(decision) = opts.get(idx) {
                            (
                                vec![Outgoing::new(
                                    "approval.answer",
                                    json!({
                                        "id": pid,
                                        "decision": decision,
                                        "session_id": self.status.session_id,
                                    }),
                                )],
                                false,
                            )
                        } else {
                            (vec![], false)
                        }
                    }
                    Key::Esc => {
                        self.mode = Mode::Chat;
                        (vec![], false)
                    }
                    _ => (vec![], false),
                }
            }
            Mode::Clarify { id, questions, current, selected, answers } => {
                // Clonen, bevor self.mode zugewiesen wird (Borrow auf &self.mode sonst aktiv).
                let id = id.clone();
                let questions = questions.clone();
                let current = *current;
                let selected = selected.clone();
                let mut answers = answers.clone();

                // Defensive: keine Frage verfügbar → Modal schließen.
                let Some(q) = questions.get(current) else {
                    self.mode = Mode::Chat;
                    return (vec![], false);
                };
                let choices = q["choices"].as_array().cloned();
                let multi = q["multi_select"].as_bool().unwrap_or(false);
                let open_ended = choices.is_none();

                match key {
                    // Zahlentaste wählt (Single) bzw. toggelt (Multi) eine Option.
                    Key::Char(c @ '1'..='9') if !open_ended => {
                        let idx = (c.to_digit(10).unwrap() - 1) as usize;
                        if choices.as_ref().is_some_and(|a| idx < a.len()) {
                            let sel = if multi {
                                let mut s = selected;
                                // Toggle: anwählen bzw. wieder abwählen.
                                if let Some(p) = s.iter().position(|&i| i == idx) {
                                    s.remove(p);
                                } else {
                                    s.push(idx);
                                }
                                s
                            } else {
                                vec![idx]
                            };
                            self.mode = Mode::Clarify { id, questions, current, selected: sel, answers };
                        }
                        (vec![], false)
                    }
                    Key::Enter => {
                        // Aktuelle Frage bestätigen → nächste Frage oder request.answer.
                        let answer: Option<Value> = match &choices {
                            Some(arr) if !multi => selected.first().and_then(|&i| arr.get(i).cloned()),
                            Some(arr) => {
                                if selected.is_empty() {
                                    None
                                } else {
                                    // Multi-Select → Array der gewählten Optionen (in Options-Reihenfolge).
                                    let mut idxs = selected.clone();
                                    idxs.sort_unstable();
                                    let chosen: Vec<Value> = idxs
                                        .into_iter()
                                        .filter_map(|i| arr.get(i).cloned())
                                        .collect();
                                    if chosen.is_empty() {
                                        None
                                    } else {
                                        Some(Value::Array(chosen))
                                    }
                                }
                            }
                            // Open-Ended: Freitext aus der Eingabezeile.
                            None => {
                                let text = self.input.trim().to_string();
                                if text.is_empty() {
                                    None
                                } else {
                                    Some(Value::String(text))
                                }
                            }
                        };
                        match answer {
                            // Noch nichts gewählt/getippt → bleiben.
                            None => (vec![], false),
                            Some(value) => {
                                let qid = q["qid"].as_str().unwrap_or("").to_string();
                                if !qid.is_empty() {
                                    answers.insert(qid, value);
                                }
                                self.input.clear();
                                if current + 1 < questions.len() {
                                    // Nächste Frage.
                                    self.mode = Mode::Clarify { id, questions, current: current + 1, selected: vec![], answers };
                                    (vec![], false)
                                } else {
                                    // Alle Fragen beantwortet → Antwort an das Gateway senden.
                                    self.mode = Mode::Chat;
                                    (
                                        vec![Outgoing::new(
                                            "request.answer",
                                            json!({ "id": id, "answers": answers }),
                                        )],
                                        false,
                                    )
                                }
                            }
                        }
                    }
                    Key::Esc => {
                        // Wie Approval: Modal einfach schließen, ohne RPC — das wartende
                        // Clarify-Tool löst sich über seinen eigenen Timeout/Cancel-Pfad.
                        self.mode = Mode::Chat;
                        (vec![], false)
                    }
                    // Open-Ended-Fragen: Freitext in der Eingabezeile tippen.
                    Key::Char(c) if open_ended && !c.is_control() && c != ' ' => {
                        self.input.push(c);
                        (vec![], false)
                    }
                    Key::Char(' ') if open_ended => {
                        self.input.push(' ');
                        (vec![], false)
                    }
                    Key::Backspace if open_ended => {
                        self.input.pop();
                        (vec![], false)
                    }
                    _ => (vec![], false),
                }
            }
        }
    }

    /// Scrollt das Transkript an den Anfang (Shift+Up-Äquivalent).
    pub fn scroll_up(&mut self, lines: usize) {
        // Platzhalter für zukünftiges Scrollen — aktuell rendert der View immer das Ende.
        self.scroll_offset = self.scroll_offset.saturating_add(lines);
    }

    /// Scrollt das Transkript nach unten (Richtung Ende).
    pub fn scroll_down(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }
}

impl TuiState {

    /// Gefilterte Sessions nach `session_filter` (Titel oder ID, case-insensitiv).
    pub fn filtered_sessions(&self) -> Vec<&SessionInfo> {
        let q = self.session_filter.trim().to_lowercase();
        if q.is_empty() {
            return self.sessions.iter().collect();
        }
        self.sessions
            .iter()
            .filter(|s| s.title.to_lowercase().contains(&q) || s.id.to_lowercase().contains(&q))
            .collect()
    }

    pub fn filtered_models<'a>(options: &'a [ModelOption], filter: &str) -> Vec<&'a ModelOption> {
        let q = filter.trim().to_lowercase();
        if q.is_empty() {
            return options.iter().collect();
        }
        options
            .iter()
            .filter(|m| {
                m.id.to_lowercase().contains(&q)
                    || m.label.to_lowercase().contains(&q)
                    || m.provider.to_lowercase().contains(&q)
            })
            .collect()
    }

    fn parse_model_options(payload: &Value, active_provider: &str, active_model: &str) -> Vec<ModelOption> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if let Some(arr) = payload["options"].as_array() {
            for item in arr {
                let id = item["id"].as_str().unwrap_or("").trim().to_string();
                if id.is_empty() || !seen.insert(id.clone()) {
                    continue;
                }
                let provider = item["provider"].as_str().unwrap_or(active_provider).to_string();
                let label = item["label"].as_str().unwrap_or(&id).to_string();
                out.push(ModelOption { id, label, provider });
            }
        }
        if !active_model.is_empty() && active_model != "?" && seen.insert(active_model.to_string()) {
            out.push(ModelOption {
                id: active_model.to_string(),
                label: format!("Aktiv ({active_model})"),
                provider: active_provider.to_string(),
            });
        }
        if let Some(providers) = payload["known_providers"].as_array() {
            for p in providers {
                if let Some(pname) = p.as_str() {
                    let id = format!("{pname}/auto");
                    if seen.insert(id.clone()) {
                        out.push(ModelOption {
                            id,
                            label: format!("Provider: {pname}"),
                            provider: pname.to_string(),
                        });
                    }
                }
            }
        }
        out
    }

    fn handle_model_picker_key(&mut self, key: Key) -> (Vec<Outgoing>, bool) {
        let Mode::ModelPicker { options, cursor, filter } = &self.mode else {
            return (vec![], false);
        };
        let options = options.clone();
        let mut cursor = *cursor;
        let mut filter = filter.clone();
        let filtered_len = Self::filtered_models(&options, &filter).len();

        match key {
            Key::Up => {
                cursor = cursor.saturating_sub(1);
                self.mode = Mode::ModelPicker { options, cursor, filter };
                (vec![], false)
            }
            Key::Down => {
                if cursor + 1 < filtered_len {
                    cursor += 1;
                }
                self.mode = Mode::ModelPicker { options, cursor, filter };
                (vec![], false)
            }
            Key::Backspace => {
                filter.pop();
                self.mode = Mode::ModelPicker { options, cursor: 0, filter };
                (vec![], false)
            }
            Key::Char(c) if !c.is_control() => {
                filter.push(c);
                self.mode = Mode::ModelPicker { options, cursor: 0, filter };
                (vec![], false)
            }
            Key::Enter => {
                let chosen = Self::filtered_models(&options, &filter)
                    .get(cursor)
                    .map(|m| (*m).clone());
                self.mode = Mode::Chat;
                match chosen {
                    Some(m) => {
                        self.status.model = format!("{}/{}", m.provider, m.id);
                        (
                            vec![Outgoing::new(
                                "model.set",
                                json!({ "model": m.id, "provider": m.provider }),
                            )],
                            false,
                        )
                    }
                    None => (vec![], false),
                }
            }
            Key::Esc if !filter.is_empty() => {
                self.mode = Mode::ModelPicker { options, cursor: 0, filter: String::new() };
                (vec![], false)
            }
            Key::Esc | Key::Quit => {
                self.mode = Mode::Chat;
                (vec![], key == Key::Quit)
            }
            _ => (vec![], false),
        }
    }

    fn handle_skills_key(&mut self, key: Key) -> (Vec<Outgoing>, bool) {
        let Mode::SkillsStatus { skills, toolsets, cursor } = &self.mode else {
            return (vec![], false);
        };
        let skills = skills.clone();
        let toolsets = toolsets.clone();
        let mut cursor = *cursor;
        match key {
            Key::Up => {
                cursor = cursor.saturating_sub(1);
                self.mode = Mode::SkillsStatus { skills, toolsets, cursor };
                (vec![], false)
            }
            Key::Down => {
                if cursor + 1 < skills.len() {
                    cursor += 1;
                }
                self.mode = Mode::SkillsStatus { skills, toolsets, cursor };
                (vec![], false)
            }
            Key::Enter | Key::Esc | Key::Quit => {
                self.mode = Mode::Chat;
                (vec![], key == Key::Quit)
            }
            _ => (vec![], false),
        }
    }
}
/// Abstrahierte Taste (aus crossterm-Events gemappt).
#[derive(Debug, Clone, PartialEq)]
pub enum Key {
    Char(char),
    Paste(String), // Bracketed-Paste (Multi-Line)
    Enter,
    Esc,
    Backspace,
    Up,
    Down,
    PageUp,
    PageDown,
    Quit, // q / Ctrl+C
}
