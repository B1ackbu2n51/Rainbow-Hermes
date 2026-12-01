//! WP-5.1: Ratatui-Render-Layer — liest nur den TuiState, ändert nichts.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};

use crate::state::{Mode, TuiState, TranscriptItem};

/// Rendert den kompletten TUI-Zustand in die aktuelle Frame.
pub fn render(state: &TuiState, frame: &mut Frame) {
    let area = frame.area();
    // Statuszeile (3), Transkript/Modal (flex), Input (3), Hints (1).
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(4),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(area);

    render_status(state, frame, chunks[0]);
    match state.mode {
        Mode::Chat => render_transcript(state, frame, chunks[1]),
        Mode::Sessions => render_sessions(state, frame, chunks[1]),
        Mode::ModelPicker { .. } => render_model_picker(state, frame, chunks[1]),
        Mode::SkillsStatus { .. } => render_skills_status(state, frame, chunks[1]),
        Mode::Approval { .. } => render_approval(state, frame, chunks[1]),
        Mode::Clarify { .. } => render_clarify(state, frame, chunks[1]),
    }
    render_input(state, frame, chunks[2]);
    render_hints(state, frame, chunks[3]);
}

/// Block mit Titel + Widget darin.
fn framed(frame: &mut Frame, area: Rect, title: &str) -> Rect {
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

fn render_status(state: &TuiState, frame: &mut Frame, area: Rect) {
    let conn = if state.status.connected { "● verbunden" } else { "○ getrennt" };
    let turn = if state.status.turn_active { " · Turn läuft…" } else { "" };
    let text = format!(
        "{}{}  |  {}  |  {}",
        conn, turn, state.status.model, state.status.session_id
    );
    let inner = framed(frame, area, "Status");
    frame.render_widget(Paragraph::new(text).style(Style::default().fg(Color::Cyan)), inner);
}

fn render_transcript(state: &TuiState, frame: &mut Frame, area: Rect) {
    let lines: Vec<Line> = state
        .transcript
        .iter()
        .enumerate()
        .flat_map(|(idx, item)| {
            let ts_span = state.timestamp_for(idx).map(|ts| {
                ratatui::text::Span::styled(
                    format!("[{ts}] "),
                    Style::default().fg(Color::DarkGray),
                )
            });
            match item {
                TranscriptItem::User(t) => match ts_span {
                    Some(sp) => vec![Line::from(vec![
                        sp,
                        ratatui::text::Span::raw(format!("Du > {t}")),
                    ])],
                    None => vec![Line::from(format!("Du > {t}"))],
                },
                TranscriptItem::Assistant(t) => {
                    let mut md_lines = render_markdown_lines(t);
                    if let Some(sp) = ts_span
                        && let Some(first) = md_lines.first_mut()
                    {
                        first.spans.insert(0, sp);
                    }
                    md_lines
                }
                TranscriptItem::ToolCall { name, args, output } => {
                    let mut out = vec![Line::from(vec![
                        ratatui::text::Span::styled("⚙ ", Style::default().fg(Color::Magenta)),
                        ratatui::text::Span::styled(name.clone(), Style::default().add_modifier(Modifier::BOLD)),
                        ratatui::text::Span::styled(format!("  {args}"), Style::default().fg(Color::DarkGray)),
                    ])];
                    if let Some(o) = output {
                        out.push(Line::from(ratatui::text::Span::styled(
                            format!("   ↳ {}", o.chars().take(200).collect::<String>()),
                            Style::default().fg(Color::Green),
                        )));
                    } else {
                        out.push(Line::from(ratatui::text::Span::styled(
                            "   … läuft",
                            Style::default().fg(Color::DarkGray),
                        )));
                    }
                    out
                }
                TranscriptItem::System(t) => match ts_span {
                    Some(sp) => vec![Line::from(vec![
                        sp,
                        ratatui::text::Span::raw(format!("· {t}")),
                    ])],
                    None => vec![Line::from(format!("· {t}"))],
                },
            }
        })
        .collect();

    let title = if state.scroll_offset > 0 {
        format!("Transkript (↑ {} Zeilen · PageUp/PageDown)", state.scroll_offset)
    } else {
        "Transkript".to_string()
    };
    let inner = framed(frame, area, &title);
    // Immer das Ende anzeigen (letzte N Zeilen).
    let visible = inner.height.saturating_sub(1) as usize;
    let total = lines.len();
    let max_offset = total.saturating_sub(visible);
    let offset = state.scroll_offset.min(max_offset);
    let end = total.saturating_sub(offset);
    let start = end.saturating_sub(visible);
    frame.render_widget(
        Paragraph::new(lines[start..end].to_vec()).wrap(Wrap { trim: true }),
        inner,
    );
}

fn render_sessions(state: &TuiState, frame: &mut Frame, area: Rect) {
    let items: Vec<ListItem> = state
        .filtered_sessions()
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let text = format!("{}  {}", s.title, s.updated_at.as_deref().unwrap_or(""));
            ListItem::new(text).style(if i == state.session_cursor {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            })
        })
        .collect();
    let title = if state.session_filter.is_empty() {
        "Sessions (Tippen filtert · ↑↓ wählen · Enter öffnen · Esc zurück)".to_string()
    } else {
        format!("Sessions [Filter: {}] (↑↓ wählen · Enter öffnen · Esc leert)", state.session_filter)
    };
    let inner = framed(frame, area, &title);
    frame.render_widget(List::new(items), inner);
}

fn render_model_picker(state: &TuiState, frame: &mut Frame, area: Rect) {
    let Mode::ModelPicker { options, cursor, filter } = &state.mode else { return };
    let filtered = TuiState::filtered_models(options, filter);
    let title = if filter.is_empty() {
        "Modell wechseln (Tippen filtert · ↑↓ wählen · Enter aktivieren · Esc zurück)".to_string()
    } else {
        format!("Modell wechseln [Filter: {filter}] (Enter aktivieren · Esc leert)")
    };
    let inner = framed(frame, area, &title);
    if filtered.is_empty() {
        let msg = if options.is_empty() {
            "Lade verfügbare Modelle…"
        } else {
            "Keine passenden Modelle für Filter."
        };
        frame.render_widget(Paragraph::new(msg).style(Style::default().fg(Color::DarkGray)), inner);
        return;
    }
    let items: Vec<ListItem> = filtered
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let active = if state.status.model.contains(&m.id) { "● " } else { "  " };
            let text = format!("{active}{}  [{}]  {}", m.id, m.provider, m.label);
            ListItem::new(text).style(if i == *cursor {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            })
        })
        .collect();
    frame.render_widget(List::new(items), inner);
}

fn render_skills_status(state: &TuiState, frame: &mut Frame, area: Rect) {
    let Mode::SkillsStatus { skills, toolsets, cursor } = &state.mode else { return };
    let inner = framed(frame, area, "Skills & Toolsets (↑↓ scrollen · Enter/Esc zurück)");
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(2)])
        .split(inner);

    let ts_summary = if toolsets.is_empty() {
        "Toolsets: lade…".to_string()
    } else {
        toolsets
            .iter()
            .map(|(name, on)| format!("{} {name}", if *on { "✓" } else { "✗" }))
            .collect::<Vec<_>>()
            .join("  ·  ")
    };
    frame.render_widget(
        Paragraph::new(ts_summary).style(Style::default().fg(Color::Cyan)).wrap(Wrap { trim: true }),
        chunks[0],
    );

    if skills.is_empty() {
        frame.render_widget(
            Paragraph::new("Keine geladenen Skills gefunden (oder werden geladen…).")
                .style(Style::default().fg(Color::DarkGray)),
            chunks[1],
        );
        return;
    }
    let items: Vec<ListItem> = skills
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mark = if s.enabled { "✓" } else { "○" };
            let desc: String = s.description.chars().take(60).collect();
            let text = format!("{mark} {}  —  {desc}", s.name);
            ListItem::new(text).style(if i == *cursor {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            })
        })
        .collect();
    frame.render_widget(List::new(items), chunks[1]);
}

fn render_approval(state: &TuiState, frame: &mut Frame, area: Rect) {
    let Mode::Approval { ref options, .. } = state.mode else { return };
    let lines: Vec<Line> = options.iter().enumerate().map(|(i, o)| Line::from(format!("  {} — {}", i + 1, o))).collect();
    let inner = framed(frame, area, "Approval (Zahlentaste antworten · Esc überspringen)");
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_clarify(state: &TuiState, frame: &mut Frame, area: Rect) {
    let Mode::Clarify { ref questions, ref current, ref selected, .. } = state.mode else { return };
    // Defensive: keine Frage verfügbar → leeres Modal.
    let Some(q) = questions.get(*current) else {
        let inner = framed(frame, area, "Clarify");
        frame.render_widget(Paragraph::new("Keine weiteren Fragen."), inner);
        return;
    };
    let question_text = q["question"].as_str().unwrap_or("?").to_string();
    let choices = q["choices"].as_array();
    let multi = q["multi_select"].as_bool().unwrap_or(false);

    let mut lines: Vec<Line> = vec![
        Line::from(format!("Frage {} von {}", *current + 1, questions.len()))
            .style(Style::default().fg(Color::DarkGray)),
        Line::from(question_text),
        Line::from(""),
    ];
    match choices {
        Some(arr) => {
            for (i, c) in arr.iter().enumerate() {
                // Recommended-Marker bleibt unverändert aus den Wire-Daten.
                let label = c.as_str().unwrap_or("").to_string();
                if multi {
                    // Checkbox-Stil für Multi-Select.
                    let mark = if selected.contains(&i) { "x" } else { " " };
                    lines.push(Line::from(format!("  [{}] {}. {}", mark, i + 1, label)));
                } else {
                    let is_sel = selected.first().copied() == Some(i);
                    let line = Line::from(format!("  {} — {}", i + 1, label));
                    lines.push(if is_sel {
                        line.style(Style::default().add_modifier(Modifier::REVERSED))
                    } else {
                        line
                    });
                }
            }
        }
        None => {
            lines.push(Line::from("Freitext: Antwort in der Eingabezeile tippen, Enter senden."));
        }
    }
    let inner = framed(frame, area, "Clarify (Zahlentaste wählen · Enter bestätigen · Esc abbrechen)");
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn render_input(state: &TuiState, frame: &mut Frame, area: Rect) {
    let inner = framed(frame, area, "Eingabe");
    // Multi-Line-Paste: nur die letzte Zeile anzeigen (kompletter Text bleibt im State).
    let visible = state.input.lines().last().unwrap_or("");
    frame.render_widget(Paragraph::new(format!("> {}", visible)), inner);
}

fn render_hints(state: &TuiState, frame: &mut Frame, area: Rect) {
    let hint = match state.mode {
        Mode::Chat => "Enter senden · Esc abbrechen · PageUp/Down scrollen · s Sessions · m Modell · t Skills · q beenden",
        Mode::ModelPicker { .. } => "Tippen filtert · ↑↓ wählen · Enter Modell aktivieren · Esc zurück",
        Mode::SkillsStatus { .. } => "↑↓ scrollen · Enter/Esc zurück zum Chat",
        Mode::Sessions => "↑↓ wählen · Enter öffnen · Esc zurück",
        Mode::Approval { .. } => "Zahlentaste antworten · Esc überspringen",
        Mode::Clarify { .. } => "Zahlentaste wählen · Enter bestätigen · Esc abbrechen",
    };
    if area.width == 0 || area.height == 0 {
        return;
    }
    let buf = frame.buffer_mut();
    for (x, ch) in hint.chars().enumerate() {
        if x as u16 + area.x >= area.right() {
            break;
        }
        // ratatui-Buffer-Index ist (x, y)!
        let cell = &mut buf[(area.x + x as u16, area.y)];
        cell.set_char(ch);
        cell.fg = Color::DarkGray;
    }
}


/// Rendert Markdown-Text (Überschriften, Codeblöcke, Listen, `Inline-Code`, **Fett**) für `ratatui`.
pub fn render_markdown_lines(text: &str) -> Vec<Line<'static>> {
    use ratatui::text::Span;
    let mut out = Vec::new();
    let mut in_code = false;

    for raw in text.lines() {
        let trimmed = raw.trim_start();
        if let Some(lang) = trimmed.strip_prefix("```") {
            in_code = !in_code;
            let label = if in_code {
                let l = lang.trim();
                if l.is_empty() { "── code ──".to_string() } else { format!("── {l} ──") }
            } else {
                "──────────".to_string()
            };
            out.push(Line::from(Span::styled(label, Style::default().fg(Color::DarkGray))));
            continue;
        }
        if in_code {
            out.push(Line::from(Span::styled(
                format!("  {raw}"),
                Style::default().fg(Color::Yellow),
            )));
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("### ").or_else(|| trimmed.strip_prefix("## ")).or_else(|| trimmed.strip_prefix("# ")) {
            out.push(Line::from(Span::styled(
                h.to_string(),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )));
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            let mut spans = vec![Span::styled("  • ".to_string(), Style::default().fg(Color::Cyan))];
            spans.extend(parse_inline_spans(item));
            out.push(Line::from(spans));
            continue;
        }
        out.push(Line::from(parse_inline_spans(raw)));
    }
    if out.is_empty() {
        out.push(Line::from(""));
    }
    out
}

fn parse_inline_spans(line: &str) -> Vec<ratatui::text::Span<'static>> {
    use ratatui::text::Span;
    let mut spans = Vec::new();
    let mut rest = line;
    while !rest.is_empty() {
        let next_tick = rest.find('`');
        let next_bold = rest.find("**");
        match (next_tick, next_bold) {
            (Some(t), Some(b)) if t < b => {
                if t > 0 { spans.push(Span::raw(rest[..t].to_string())); }
                let after = &rest[t + 1..];
                if let Some(end) = after.find('`') {
                    spans.push(Span::styled(after[..end].to_string(), Style::default().fg(Color::Yellow)));
                    rest = &after[end + 1..];
                } else {
                    spans.push(Span::raw(rest[t..].to_string()));
                    break;
                }
            }
            (_, Some(b)) => {
                if b > 0 { spans.push(Span::raw(rest[..b].to_string())); }
                let after = &rest[b + 2..];
                if let Some(end) = after.find("**") {
                    spans.push(Span::styled(after[..end].to_string(), Style::default().add_modifier(Modifier::BOLD)));
                    rest = &after[end + 2..];
                } else {
                    spans.push(Span::raw(rest[b..].to_string()));
                    break;
                }
            }
            (Some(t), None) => {
                if t > 0 { spans.push(Span::raw(rest[..t].to_string())); }
                let after = &rest[t + 1..];
                if let Some(end) = after.find('`') {
                    spans.push(Span::styled(after[..end].to_string(), Style::default().fg(Color::Yellow)));
                    rest = &after[end + 1..];
                } else {
                    spans.push(Span::raw(rest[t..].to_string()));
                    break;
                }
            }
            (None, None) => {
                spans.push(Span::raw(rest.to_string()));
                break;
            }
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::{render, render_markdown_lines};
    use crate::state::{ModelOption, Mode, SessionInfo, SkillEntry, TuiState};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::style::{Color, Modifier};

    #[test]
    fn markdown_renders_headings_code_and_bullets() {
        let md = "# Titel\n- Punkt **fett** mit `code`\n```rust\nlet x = 1;\n```";
        let lines = render_markdown_lines(md);
        assert!(lines[0].spans[0].style.add_modifier.contains(Modifier::BOLD));
        assert_eq!(lines[0].spans[0].style.fg, Some(Color::Cyan));
        assert_eq!(lines[1].spans[0].content, "  • ");
        assert!(lines[1].spans.iter().any(|s| s.content == "fett" && s.style.add_modifier.contains(Modifier::BOLD)));
        assert!(lines[1].spans.iter().any(|s| s.content == "code" && s.style.fg == Some(Color::Yellow)));
        assert_eq!(lines[3].spans[0].style.fg, Some(Color::Yellow));
    }

    #[test]
    fn render_transcript_prefixes_user_assistant_and_system_lines_with_dark_gray_hhmm() {
        use crate::state::TranscriptItem;

        let mut s = TuiState::default();
        s.push_transcript_with_ts(TranscriptItem::System("Init".into()), "09:15");
        s.push_transcript_with_ts(TranscriptItem::User("Hallo".into()), "09:16");
        s.push_transcript_with_ts(TranscriptItem::Assistant("Antwort".into()), "09:17");

        let mut term = Terminal::new(TestBackend::new(80, 14)).unwrap();
        term.draw(|f| render(&s, f)).unwrap();

        let buf = term.backend().buffer();
        let mut rows_text = Vec::new();
        for y in 0..buf.area.height {
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(buf[(x, y)].symbol());
            }
            rows_text.push(row);
        }
        let full = rows_text.join("\n");
        assert!(full.contains("[09:15] · Init"), "missing system timestamp:\n{full}");
        assert!(full.contains("[09:16] Du > Hallo"), "missing user timestamp:\n{full}");
        assert!(full.contains("[09:17] Antwort"), "missing assistant timestamp:\n{full}");

        // Verify the `[09:15]` prefix cells are styled with Color::DarkGray.
        let mut found_dark_gray_ts = false;
        for (y, row) in rows_text.iter().enumerate() {
            if let Some(byte_idx) = row.find("[09:15]") {
                let col = row[..byte_idx].chars().count();
                assert_eq!(buf[(col as u16, y as u16)].fg, Color::DarkGray);
                assert_eq!(buf[((col + 6) as u16, y as u16)].fg, Color::DarkGray);
                found_dark_gray_ts = true;
            }
        }
        assert!(found_dark_gray_ts, "expected DarkGray [09:15] cells in buffer");
    }

    #[test]
    fn render_handles_zero_and_tiny_rects_across_all_modes_without_panic() {
        let mut s = TuiState::new();
        s.input = "Hallo Ümlaute €".to_string();
        let modes = vec![
            Mode::Chat,
            Mode::Sessions,
            Mode::ModelPicker {
                options: vec![ModelOption {
                    id: "m1".into(),
                    label: "Modell".into(),
                    provider: "p".into(),
                }],
                cursor: 0,
                filter: String::new(),
            },
            Mode::SkillsStatus {
                skills: vec![SkillEntry {
                    name: "s".into(),
                    description: "d".into(),
                    enabled: true,
                }],
                toolsets: vec![("web".into(), true)],
                cursor: 0,
            },
            Mode::Approval {
                prompt_id: "p1".into(),
                options: vec!["approve".into(), "deny".into()],
            },
            Mode::Clarify {
                id: "c1".into(),
                questions: vec![serde_json::json!({
                    "qid": "q1",
                    "question": "Frage?",
                    "choices": ["A", "B"]
                })],
                current: 0,
                selected: vec![0],
                answers: Default::default(),
            },
        ];
        s.sessions.push(SessionInfo {
            id: "sess-1".into(),
            title: "Titel".into(),
            updated_at: None,
        });

        for mode in modes {
            s.mode = mode;
            for (w, h) in [(0, 0), (1, 1), (10, 2), (80, 24)] {
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                let completed = term.draw(|f| render(&s, f)).unwrap();
                assert_eq!(completed.area.width, w);
                assert_eq!(completed.area.height, h);
                let buf = term.backend().buffer();
                assert_eq!(buf.area.width, w);
                assert_eq!(buf.area.height, h);
                if w == 80 && h == 24 {
                    let non_empty_cells = buf
                        .content()
                        .iter()
                        .filter(|c| !c.symbol().trim().is_empty())
                        .count();
                    assert!(
                        non_empty_cells > 0,
                        "80x24 render must draw visible content for mode {:?}",
                        s.mode
                    );
                }
            }
        }
    }
}
