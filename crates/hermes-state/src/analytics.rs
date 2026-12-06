//! Streng lesende Chat-Log-Optimierungsanalyse (`Phase 6`).
//!
//! Wertet ausschließlich über `StateDb::read_conn()` historische Sessions, Nachrichten,
//! Token-/Cache-Telemetrie, Tool-Feedbacks, Sicherheits-Audit-Logs und aktive Config-Widersprüche
//! aus und erzeugt priorisierte Optimierungsempfehlungen. Es werden niemals Schreibzugriffe auf
//! `hermes.db` ausgeführt.

use crate::StateDb;
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizationFinding {
    /// `"critical"` | `"warning"` | `"info"`
    pub severity: String,
    /// `"kv_cache"` | `"loop_guard"` | `"tool_feedback"` | `"compaction"` | `"approval"` | `"config"`
    pub category: String,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
    pub metric_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolOptimizationRow {
    pub tool_name: String,
    pub calls: i64,
    pub errors: i64,
    pub duplicate_outputs: i64,
    pub total_output_bytes: i64,
    pub oversized_outputs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPerfRow {
    pub model: String,
    pub sessions: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_hit_pct: f64,
    pub avg_tps: Option<f64>,
    pub min_tps: Option<f64>,
    pub max_tps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalFrictionSummary {
    pub approved: i64,
    pub approved_pattern: i64,
    pub approved_cached: i64,
    pub denied: i64,
    pub timeout: i64,
    pub guardrail_blocked: i64,
    pub top_prompted_tools: Vec<(String, i64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigConflictItem {
    pub keys: String,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatLogOptimizationReport {
    pub days: i64,
    pub generated_at: String,
    pub sessions_analyzed: i64,
    pub total_messages: i64,
    pub active_messages: i64,
    pub deactivated_messages: i64,
    pub max_active_messages_in_session: i64,
    pub total_tool_calls: i64,
    pub duplicate_tool_outputs: i64,
    pub total_tool_output_bytes: i64,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub total_cache_read_tokens: i64,
    pub total_cache_write_tokens: i64,
    pub total_reasoning_tokens: i64,
    pub cache_hit_pct: f64,
    pub reasoning_share_pct: f64,
    pub compaction_markers: i64,
    pub micro_compaction_markers: i64,
    pub prompt_token_drops: i64,
    pub models: Vec<ModelPerfRow>,
    pub top_tools: Vec<ToolOptimizationRow>,
    pub approval_friction: ApprovalFrictionSummary,
    pub config_conflicts: Vec<ConfigConflictItem>,
    pub recommendations: Vec<OptimizationFinding>,
}

fn hash_text(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.trim().hash(&mut h);
    h.finish()
}

fn looks_like_tool_error(content: &str) -> bool {
    let head: String = content.chars().take(400).collect();
    let lower = head.to_ascii_lowercase();
    lower.starts_with("fehler:")
        || lower.starts_with("error:")
        || lower.contains("aktion abgelehnt")
        || lower.contains("befehl blockiert")
        || lower.contains("access denied")
        || lower.contains("permission denied")
        || lower.contains("exit code: 1")
        || lower.contains("exit code: 2")
        || lower.contains("exit status:")
        || lower.contains("command failed")
}

fn round1(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 10.0).round() / 10.0
}

fn sanitize_label(raw: &str) -> String {
    let cleaned = raw.trim().replace(['\n', '\r'], " ");
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("sk-")
        || lower.contains("ghp_")
        || lower.contains("bearer ")
        || lower.contains("enc:dpapi:")
    {
        return "[REDACTED]".to_string();
    }
    cleaned.chars().take(80).collect()
}

impl ChatLogOptimizationReport {
    /// Rendert den Bericht als kompaktes, redigiertes Markdown-Dokument.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let window_lbl = if self.days > 0 {
            format!("letzte {} Tage", self.days)
        } else {
            "gesamter Zeitraum".to_string()
        };
        out.push_str(&format!(
            "# Rainbow Hermes — Chat-Log-Optimierungsbericht ({window_lbl})\n\n"
        ));
        out.push_str(&format!("> Erstellt: {} (streng lesend)\n\n", self.generated_at));
        out.push_str("## Kennzahlen\n\n");
        out.push_str("| Kennzahl | Wert |\n| :--- | ---: |\n");
        out.push_str(&format!("| Analysierte Sessions | {} |\n", self.sessions_analyzed));
        out.push_str(&format!(
            "| Nachrichten (aktiv / deaktiviert) | {} ({} / {}) |\n",
            self.total_messages, self.active_messages, self.deactivated_messages
        ));
        out.push_str(&format!(
            "| Max. aktive Nachrichten in einer Session | {} |\n",
            self.max_active_messages_in_session
        ));
        out.push_str(&format!(
            "| Tool-Aufrufe / identische Tool-Duplikate | {} / {} |\n",
            self.total_tool_calls, self.duplicate_tool_outputs
        ));
        out.push_str(&format!(
            "| Tool-Output-Volumen (aktiv im Fenster) | {:.1} KB |\n",
            self.total_tool_output_bytes as f64 / 1024.0
        ));
        out.push_str(&format!(
            "| Input- / Output-Tokens | {} / {} |\n",
            self.total_input_tokens, self.total_output_tokens
        ));
        out.push_str(&format!(
            "| KV-Cache Read / Write | {} / {} ({:.1} % Hit-Rate) |\n",
            self.total_cache_read_tokens, self.total_cache_write_tokens, self.cache_hit_pct
        ));
        out.push_str(&format!(
            "| Reasoning-Anteil am Output | {:.1} % ({} Tokens) |\n",
            self.reasoning_share_pct, self.total_reasoning_tokens
        ));
        out.push_str(&format!(
            "| Compaction-Marker (Voll / Micro) | {} / {} |\n",
            self.compaction_markers, self.micro_compaction_markers
        ));
        out.push_str(&format!(
            "| Approvals (OK / Pattern / Cache / Abgelehnt / Timeout / Guardrail) | {} / {} / {} / {} / {} / {} |\n\n",
            self.approval_friction.approved,
            self.approval_friction.approved_pattern,
            self.approval_friction.approved_cached,
            self.approval_friction.denied,
            self.approval_friction.timeout,
            self.approval_friction.guardrail_blocked
        ));

        if !self.recommendations.is_empty() {
            out.push_str("## Priorisierte Empfehlungen\n\n");
            for (idx, rec) in self.recommendations.iter().enumerate() {
                let badge = match rec.severity.as_str() {
                    "critical" => "🔴 KRITISCH",
                    "warning" => "🟡 WARNUNG",
                    _ => "🔵 HINWEIS",
                };
                out.push_str(&format!(
                    "{}. **{} [{}]** — {} (`{}`)\n   - Befund: {}\n   - Empfehlung: {}\n",
                    idx + 1,
                    badge,
                    rec.category,
                    rec.title,
                    rec.metric_value,
                    rec.detail,
                    rec.recommendation
                ));
            }
            out.push('\n');
        }

        if !self.models.is_empty() {
            out.push_str("## Modell-Leistung & KV-Cache\n\n");
            out.push_str("| Modell | Sessions | Input | Cache-Hit % | Ø t/s | Min t/s |\n| :--- | ---: | ---: | ---: | ---: | ---: |\n");
            for m in &self.models {
                let avg = m
                    .avg_tps
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "–".to_string());
                let min = m
                    .min_tps
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "–".to_string());
                out.push_str(&format!(
                    "| `{}` | {} | {} | {:.1} % | {} | {} |\n",
                    m.model, m.sessions, m.input_tokens, m.cache_hit_pct, avg, min
                ));
            }
            out.push('\n');
        }

        if !self.top_tools.is_empty() {
            out.push_str("## Top-Tools & Feedback-Volumen\n\n");
            out.push_str("| Tool | Aufrufe | Fehler | Duplikate | Output KB |\n| :--- | ---: | ---: | ---: | ---: |\n");
            for t in &self.top_tools {
                out.push_str(&format!(
                    "| `{}` | {} | {} | {} | {:.1} |\n",
                    t.tool_name,
                    t.calls,
                    t.errors,
                    t.duplicate_outputs,
                    t.total_output_bytes as f64 / 1024.0
                ));
            }
            out.push('\n');
        }

        if !self.config_conflicts.is_empty() {
            out.push_str("## Konfigurations-Hinweise\n\n");
            for c in &self.config_conflicts {
                out.push_str(&format!(
                    "- **{}**: {} → *{}*\n",
                    c.keys, c.detail, c.recommendation
                ));
            }
            out.push('\n');
        }
        out
    }
}

impl StateDb {
    /// Phase 6: Streng lesende Optimierungsanalyse über lokale Chat-Logs, Telemetrie,
    /// Sicherheits-Audit-Events und aktive Konfiguration.
    pub fn get_chat_log_optimization_report(&self, days: i64) -> Result<ChatLogOptimizationReport> {
        let conn = self.read_conn();
        let now_sec = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let window_start = if days > 0 {
            now_sec - (days as f64 * 86_400.0)
        } else {
            0.0
        };

        // 1. Session-Summen
        let (
            sessions_analyzed,
            total_input_tokens,
            total_output_tokens,
            total_cache_read_tokens,
            total_cache_write_tokens,
            total_reasoning_tokens,
        ): (i64, i64, i64, i64, i64, i64) = conn
            .query_row(
                r#"SELECT
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(cache_read_tokens), 0),
                    COALESCE(SUM(cache_write_tokens), 0),
                    COALESCE(SUM(reasoning_tokens), 0)
                   FROM sessions
                   WHERE COALESCE(last_activity_at, started_at) >= ?1"#,
                params![window_start],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap_or((0, 0, 0, 0, 0, 0));

        // 2. Nachrichten-Summen & Aktiv-/Deaktiviert-Verteilung
        let (total_messages, active_messages, deactivated_messages): (i64, i64, i64) = conn
            .query_row(
                r#"SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN active = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN active = 0 THEN 1 ELSE 0 END), 0)
                   FROM messages
                   WHERE timestamp >= ?1"#,
                params![window_start],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));

        let max_active_messages_in_session: i64 = conn
            .query_row(
                r#"SELECT COALESCE(MAX(cnt), 0) FROM (
                    SELECT COUNT(*) AS cnt FROM messages
                    WHERE timestamp >= ?1 AND active = 1
                    GROUP BY session_id
                )"#,
                params![window_start],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let (compaction_markers, micro_compaction_markers): (i64, i64) = conn
            .query_row(
                r#"SELECT
                    COALESCE(SUM(CASE WHEN content LIKE '[CONTEXT-COMPACTION]%' OR content LIKE '[CONTEXT-CHECKPOINT%' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN content LIKE '[MICRO-COMPACTION]%' THEN 1 ELSE 0 END), 0)
                   FROM messages
                   WHERE timestamp >= ?1"#,
                params![window_start],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));

        // 3. Prompt-Token-Einbrüche innerhalb aktiver Sessions (Prefix-Cache-Bruch-Indikator)
        let mut prompt_token_drops = 0i64;
        if let Ok(mut stmt) = conn.prepare(
            r#"SELECT session_id, prompt_tokens FROM messages
               WHERE timestamp >= ?1 AND prompt_tokens IS NOT NULL AND prompt_tokens > 0
               ORDER BY session_id ASC, id ASC"#,
        ) && let Ok(rows) = stmt.query_map(params![window_start], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            let mut prev_sid = String::new();
            let mut prev_pt = 0i64;
            for (sid, pt) in rows.flatten() {
                if sid == prev_sid && prev_pt > 2000 && pt + 1000 < prev_pt {
                    prompt_token_drops += 1;
                }
                prev_sid = sid;
                prev_pt = pt;
            }
        }

        // 4. Tool-Outputs, Fehler & identische Duplikate je Session
        let mut tool_stats: HashMap<String, ToolOptimizationRow> = HashMap::new();
        let mut seen_outputs: HashSet<(String, String, u64)> = HashSet::new();
        let mut total_tool_calls = 0i64;
        let mut duplicate_tool_outputs = 0i64;
        let mut total_tool_output_bytes = 0i64;
        if let Ok(mut stmt) = conn.prepare(
            r#"SELECT session_id, COALESCE(tool_name, 'unknown'), COALESCE(content, '')
               FROM messages
               WHERE timestamp >= ?1 AND role = 'tool'
               ORDER BY id ASC"#,
        ) && let Ok(rows) = stmt.query_map(params![window_start], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (sid, tname, content) in rows.flatten() {
                let clean_tool = sanitize_label(&tname);
                let byte_len = content.len() as i64;
                total_tool_calls += 1;
                total_tool_output_bytes += byte_len;

                let is_err = looks_like_tool_error(&content);
                let trimmed_out = content.trim();
                let is_boilerplate_ok = !is_err
                    && ((clean_tool == "patch" && trimmed_out.starts_with("Patch erfolgreich"))
                        || (clean_tool == "fs_write" && trimmed_out.starts_with("Datei '") && trimmed_out.contains("erfolgreich geschrieben"))
                        || (clean_tool == "browser_exec"
                            && trimmed_out.len() < 160
                            && trimmed_out.contains("\"success\":true")
                            && (trimmed_out.contains("\"url\":") || trimmed_out.contains("\"readyState\":"))));
                let is_dup = !is_boilerplate_ok
                    && trimmed_out.len() >= 24
                    && !seen_outputs.insert((sid, clean_tool.clone(), hash_text(&content)));
                if is_dup {
                    duplicate_tool_outputs += 1;
                }
                let entry = tool_stats
                    .entry(clean_tool.clone())
                    .or_insert_with(|| ToolOptimizationRow {
                        tool_name: clean_tool,
                        calls: 0,
                        errors: 0,
                        duplicate_outputs: 0,
                        total_output_bytes: 0,
                        oversized_outputs: 0,
                    });
                entry.calls += 1;
                if is_err {
                    entry.errors += 1;
                }
                if is_dup {
                    entry.duplicate_outputs += 1;
                }
                entry.total_output_bytes += byte_len;
                if byte_len >= 50_000 {
                    entry.oversized_outputs += 1;
                }
            }
        }
        let mut top_tools: Vec<ToolOptimizationRow> = tool_stats.into_values().collect();
        top_tools.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| b.total_output_bytes.cmp(&a.total_output_bytes)));
        top_tools.truncate(12);

        // 5. Modell-Performance & TPS
        let mut tps_by_model: HashMap<String, (f64, i64, f64, f64)> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            r#"SELECT COALESCE(m.model, s.model, 'unbekannt'), m.tps
               FROM messages m
               LEFT JOIN sessions s ON s.id = m.session_id
               WHERE m.timestamp >= ?1 AND m.tps IS NOT NULL AND m.tps > 0.0"#,
        ) && let Ok(rows) = stmt.query_map(params![window_start], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
        }) {
            for (model, tps) in rows.flatten() {
                let k = sanitize_label(&model);
                let entry = tps_by_model
                    .entry(k)
                    .or_insert((0.0, 0, f64::INFINITY, 0.0));
                entry.0 += tps;
                entry.1 += 1;
                if tps < entry.2 {
                    entry.2 = tps;
                }
                if tps > entry.3 {
                    entry.3 = tps;
                }
            }
        }

        let mut models = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            r#"SELECT COALESCE(model, 'unbekannt'),
                      COUNT(*),
                      COALESCE(SUM(input_tokens), 0),
                      COALESCE(SUM(output_tokens), 0),
                      COALESCE(SUM(cache_read_tokens), 0)
               FROM sessions
               WHERE COALESCE(last_activity_at, started_at) >= ?1
               GROUP BY COALESCE(model, 'unbekannt')
               ORDER BY SUM(input_tokens) DESC
               LIMIT 10"#,
        ) && let Ok(rows) = stmt.query_map(params![window_start], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        }) {
            for (model_raw, sess_n, inp, outp, cr) in rows.flatten() {
                let mname = sanitize_label(&model_raw);
                let hit_pct = if inp > 0 {
                    round1((cr as f64 / inp as f64) * 100.0)
                } else {
                    0.0
                };
                let (avg_tps, min_tps, max_tps) = match tps_by_model.get(&mname) {
                    Some((sum, cnt, min_v, max_v)) if *cnt > 0 => (
                        Some(round1(*sum / *cnt as f64)),
                        Some(round1(*min_v)),
                        Some(round1(*max_v)),
                    ),
                    _ => (None, None, None),
                };
                models.push(ModelPerfRow {
                    model: mname,
                    sessions: sess_n,
                    input_tokens: inp,
                    output_tokens: outp,
                    cache_read_tokens: cr,
                    cache_hit_pct: hit_pct,
                    avg_tps,
                    min_tps,
                    max_tps,
                });
            }
        }

        // 6. Approval- & Guardrail-Reibung aus security_audit_logs
        let mut approval_friction = ApprovalFrictionSummary {
            approved: 0,
            approved_pattern: 0,
            approved_cached: 0,
            denied: 0,
            timeout: 0,
            guardrail_blocked: 0,
            top_prompted_tools: Vec::new(),
        };
        let window_iso = chrono::DateTime::<chrono::Utc>::from_timestamp(window_start as i64, 0)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_default();
        let mut prompted_tool_counts: HashMap<String, i64> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(
            r#"SELECT category, action, COALESCE(tool_name, '')
               FROM security_audit_logs
               WHERE (?1 = '' OR timestamp >= ?1)"#,
        ) && let Ok(rows) = stmt.query_map(params![window_iso], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (cat, act, tool) in rows.flatten() {
                match (cat.as_str(), act.as_str()) {
                    ("approval", "approved") => {
                        approval_friction.approved += 1;
                        if !tool.trim().is_empty() {
                            *prompted_tool_counts.entry(sanitize_label(&tool)).or_insert(0) += 1;
                        }
                    }
                    ("approval", "approved_pattern") => approval_friction.approved_pattern += 1,
                    ("approval", "approved_cached") => approval_friction.approved_cached += 1,
                    ("approval", "denied") => {
                        approval_friction.denied += 1;
                        if !tool.trim().is_empty() {
                            *prompted_tool_counts.entry(sanitize_label(&tool)).or_insert(0) += 1;
                        }
                    }
                    ("approval", "timeout") => approval_friction.timeout += 1,
                    ("guardrail", "blocked") => approval_friction.guardrail_blocked += 1,
                    _ => {}
                }
            }
        }
        let mut top_prompted: Vec<(String, i64)> = prompted_tool_counts.into_iter().collect();
        top_prompted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_prompted.truncate(6);
        approval_friction.top_prompted_tools = top_prompted;

        // 7. Aktive Konfigurations-Widersprüche & Risikowerte lesen (rein lesend!)
        let mut configs: HashMap<String, String> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT key, value FROM configs")
            && let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
        {
            for (k, v) in rows.flatten() {
                configs.insert(k, v);
            }
        }

        let mut config_conflicts = Vec::new();
        if configs
            .get("agent.kv_cache_affinity")
            .is_some_and(|v| v == "false" || v == "0")
        {
            config_conflicts.push(ConfigConflictItem {
                keys: "agent.kv_cache_affinity".to_string(),
                detail: "KV-Cache-Affinität ist deaktiviert (`false`) — `cache_prompt` und `prompt_cache_key` werden unterdrückt.".to_string(),
                recommendation: "`agent.kv_cache_affinity = true` setzen.".to_string(),
            });
        }
        if let (Some(r1), Some(r2)) = (
            configs.get("agent.reasoning").map(|s| s.trim().to_ascii_lowercase()),
            configs.get("agent.reasoning_effort").map(|s| s.trim().to_ascii_lowercase()),
        ) && !r1.is_empty()
            && !r2.is_empty()
            && r1 != r2
        {
            config_conflicts.push(ConfigConflictItem {
                keys: "agent.reasoning vs. agent.reasoning_effort".to_string(),
                detail: format!(
                    "Widersprüchliche Denktiefen-Keys (`agent.reasoning={r1}`, `agent.reasoning_effort={r2}`); `agent.reasoning_effort` gewinnt."
                ),
                recommendation: "Beide Keys angleichen (z. B. `medium` oder `low` für Tool-Workloads).".to_string(),
            });
        }
        if let (Some(s1), Some(s2)) = (
            configs.get("permissions.stagnation_detection"),
            configs.get("agent.stagnation_detection"),
        ) && s1 != s2
        {
            config_conflicts.push(ConfigConflictItem {
                keys: "permissions.stagnation_detection vs. agent.stagnation_detection".to_string(),
                detail: format!("Split-Brain-Konfiguration (`permissions={s1}`, `agent={s2}`)."),
                recommendation: "Beide Schlüssel synchron auf `true` halten.".to_string(),
            });
        }
        let ctx_len = configs
            .get("compression.context_length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(32_768);
        let thr_pct = configs
            .get("compression.threshold_percent")
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.5);
        let max_active = configs
            .get("compression.max_active_tokens")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        if ctx_len >= 500_000 && thr_pct >= 0.70 && max_active == 0 {
            config_conflicts.push(ConfigConflictItem {
                keys: "compression.context_length / threshold_percent".to_string(),
                detail: format!(
                    "Auto-Compaction startet erst bei {} Tokens ({} × {:.0} %) — bei lokalen Modellen droht VRAM→RAM-Einbruch.",
                    (ctx_len as f64 * thr_pct) as u64,
                    ctx_len,
                    thr_pct * 100.0
                ),
                recommendation: "`compression.max_active_tokens` (z. B. 65536–131072) setzen.".to_string(),
            });
        }
        let max_turns = configs
            .get("permissions.max_tool_loops")
            .or_else(|| configs.get("agent.max_turns"))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(30);
        if max_turns >= 200 {
            config_conflicts.push(ConfigConflictItem {
                keys: "agent.max_turns / permissions.max_tool_loops".to_string(),
                detail: format!(
                    "Sehr hohes Schritt-Limit ({max_turns}) erlaubt stundenlange Endlosschleifen bei Loop-Ausreißern."
                ),
                recommendation: "Auf 60–120 begrenzen und LoopGuard aktiv halten.".to_string(),
            });
        }

        // 8. Ableitung von Kennzahlen & priorisierten Empfehlungen
        let cache_hit_pct = if total_input_tokens > 0 {
            round1((total_cache_read_tokens as f64 / total_input_tokens as f64) * 100.0)
        } else {
            0.0
        };
        let reasoning_share_pct = if total_output_tokens > 0 {
            round1(
                ((total_reasoning_tokens as f64 / total_output_tokens as f64) * 100.0)
                    .min(100.0),
            )
        } else {
            0.0
        };

        let mut recommendations = Vec::new();
        let kv_affinity_enabled = !configs
            .get("agent.kv_cache_affinity")
            .is_some_and(|v| v == "false" || v == "0");
        if total_input_tokens >= 50_000 && cache_hit_pct < 15.0 {
            if total_cache_read_tokens == 0 && total_cache_write_tokens == 0 && kv_affinity_enabled {
                recommendations.push(OptimizationFinding {
                    severity: "info".to_string(),
                    category: "kv_cache".to_string(),
                    title: "Keine KV-Cache-Telemetrie vom Inferenz-Server gemeldet".to_string(),
                    detail: format!(
                        "Bei {} Input-Tokens wurden 0 Cache-Read-/Cache-Write-Tokens gemeldet. Lokale OpenAI-kompatible Server (z. B. LM Studio) senden oft kein `cached_tokens`-Feld, obwohl llama.cpp Prefix-Caching intern nutzt.",
                        total_input_tokens
                    ),
                    recommendation: "Reale Cache-Wirkung anhand kurzer Schritt-Latenzen & `agent.freeze_session_system_prompt=true` prüfen; `compression.max_active_tokens` unter dem Slot-Limit halten.".to_string(),
                    metric_value: "n/a (0/0)".to_string(),
                });
            } else {
                recommendations.push(OptimizationFinding {
                    severity: "critical".to_string(),
                    category: "kv_cache".to_string(),
                    title: "Sehr niedrige KV-/Prefix-Cache-Trefferquote".to_string(),
                    detail: format!(
                        "Nur {cache_hit_pct:.1} % von {} Input-Tokens kamen aus dem Cache ({} Cache-Read-Tokens).",
                        total_input_tokens, total_cache_read_tokens
                    ),
                    recommendation: "`agent.kv_cache_affinity=true`, eingefrorener Session-System-Prompt und `agent.reasoning_echo=auto` sicherstellen.".to_string(),
                    metric_value: format!("{cache_hit_pct:.1} %"),
                });
            }
        }
        if duplicate_tool_outputs >= 10 {
            let dup_pct = if total_tool_calls > 0 {
                round1((duplicate_tool_outputs as f64 / total_tool_calls as f64) * 100.0)
            } else {
                0.0
            };
            recommendations.push(OptimizationFinding {
                severity: if duplicate_tool_outputs >= 50 {
                    "critical".to_string()
                } else {
                    "warning".to_string()
                },
                category: "tool_feedback".to_string(),
                title: "Hoher Anteil identischer Tool-Wiederholungen".to_string(),
                detail: format!(
                    "{duplicate_tool_outputs} von {total_tool_calls} Tool-Aufrufen ({dup_pct:.1} %) lieferten eine bereits im selben Verlauf vorhandene Ausgabe."
                ),
                recommendation: "LoopGuard (Read-only-Shell + Frequenz-Schutz) und Tool-Feedback-Deduplizierung nutzen; serielle Einzel-Checks bündeln.".to_string(),
                metric_value: format!("{duplicate_tool_outputs}× ({dup_pct:.1} %)"),
            });
        }
        if max_active_messages_in_session >= 250 && deactivated_messages == 0 {
            recommendations.push(OptimizationFinding {
                severity: "warning".to_string(),
                category: "compaction".to_string(),
                title: "Ungebremstes Kontextwachstum ohne Compaction".to_string(),
                detail: format!(
                    "Bis zu {max_active_messages_in_session} aktive Nachrichten in einer Session, 0 komprimierte/deaktivierte Zeilen."
                ),
                recommendation: "Prefix-Cache-schonende Fazit-Compaction mit sinnvollem `compression.max_active_tokens`-Deckel aktivieren.".to_string(),
                metric_value: format!("{max_active_messages_in_session} aktiv"),
            });
        }
        if let Some(slow_model) = models.iter().find(|m| {
            matches!((m.max_tps, m.min_tps), (Some(mx), Some(mn)) if mx >= 25.0 && mn <= 10.0)
        }) {
            recommendations.push(OptimizationFinding {
                severity: "warning".to_string(),
                category: "compaction".to_string(),
                title: "Starker TPS-Einbruch (VRAM→RAM-Verdacht)".to_string(),
                detail: format!(
                    "Modell `{}` fiel von {:.1} t/s auf {:.1} t/s ab.",
                    slow_model.model,
                    slow_model.max_tps.unwrap_or(0.0),
                    slow_model.min_tps.unwrap_or(0.0)
                ),
                recommendation: "Kontextdeckel (`compression.max_active_tokens`) unterhalb der VRAM-KV-Kapazität konfigurieren.".to_string(),
                metric_value: format!(
                    "{:.1} → {:.1} t/s",
                    slow_model.max_tps.unwrap_or(0.0),
                    slow_model.min_tps.unwrap_or(0.0)
                ),
            });
        }
        if total_output_tokens >= 10_000 && reasoning_share_pct >= 55.0 {
            recommendations.push(OptimizationFinding {
                severity: "info".to_string(),
                category: "config".to_string(),
                title: "Hoher Reasoning-Anteil am Output".to_string(),
                detail: format!(
                    "{reasoning_share_pct:.1} % der Ausgabetokens entfielen auf interne Denkblöcke (`reasoning`)."
                ),
                recommendation: "Für Routine-/Tool-Aufgaben `agent.reasoning_effort = medium` oder `low` testen; Fazit-Compaction verwirft alte Denkblöcke.".to_string(),
                metric_value: format!("{reasoning_share_pct:.1} %"),
            });
        }
        if approval_friction.approved >= 15 || approval_friction.denied >= 5 {
            recommendations.push(OptimizationFinding {
                severity: "info".to_string(),
                category: "approval".to_string(),
                title: "Spürbare Approval-Reibung in Sessions".to_string(),
                detail: format!(
                    "{} Einzel-Freigaben und {} Ablehnungen protokolliert.",
                    approval_friction.approved, approval_friction.denied
                ),
                recommendation: "Scoped Build-/Skript-Presets (`permissions.allow_workspace_builds`) oder Session-Patterns für wiederkehrende Projektbefehle nutzen.".to_string(),
                metric_value: format!(
                    "{} OK / {} Deny",
                    approval_friction.approved, approval_friction.denied
                ),
            });
        }
        for c in &config_conflicts {
            recommendations.push(OptimizationFinding {
                severity: "warning".to_string(),
                category: "config".to_string(),
                title: format!("Konfigurationshinweis: {}", c.keys),
                detail: c.detail.clone(),
                recommendation: c.recommendation.clone(),
                metric_value: "Config".to_string(),
            });
        }

        Ok(ChatLogOptimizationReport {
            days,
            generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            sessions_analyzed,
            total_messages,
            active_messages,
            deactivated_messages,
            max_active_messages_in_session,
            total_tool_calls,
            duplicate_tool_outputs,
            total_tool_output_bytes,
            total_input_tokens,
            total_output_tokens,
            total_cache_read_tokens,
            total_cache_write_tokens,
            total_reasoning_tokens,
            cache_hit_pct,
            reasoning_share_pct,
            compaction_markers,
            micro_compaction_markers,
            prompt_token_drops,
            models,
            top_tools,
            approval_friction,
            config_conflicts,
            recommendations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MessageMeta;
    use hermes_types::{Message, Role};

    #[test]
    fn empty_db_produces_clean_zero_optimization_report() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(dir.path().join("test.db")).unwrap();
        let rep = db.get_chat_log_optimization_report(30).unwrap();
        assert_eq!(rep.sessions_analyzed, 0);
        assert_eq!(rep.total_messages, 0);
        assert_eq!(rep.cache_hit_pct, 0.0);
        assert!(rep.recommendations.is_empty());
        let md = rep.to_markdown();
        assert!(md.contains("Chat-Log-Optimierungsbericht"));
    }

    #[test]
    fn optimization_report_detects_cache_miss_duplicates_tps_drop_and_config_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(dir.path().join("test.db")).unwrap();

        db.set_config("agent.kv_cache_affinity", "false").unwrap();
        db.set_config("agent.reasoning", "none").unwrap();
        db.set_config("agent.reasoning_effort", "high").unwrap();
        db.set_config("compression.context_length", "1048576").unwrap();
        db.set_config("compression.threshold_percent", "0.85").unwrap();

        db.ensure_session("sess-opt-1", "desktop", Some("qwen4-35b")).unwrap();
        db.record_session_usage_with_cache(
            "sess-opt-1",
            "qwen4-35b",
            250_000,
            20_000,
            50_000,
            15,
            14_000,
            0,
            0,
        )
        .unwrap();

        // 12 identical tool outputs to trigger duplicate detection
        for i in 0..12 {
            let msg = Message {
                id: format!("tool-{i}"),
                role: Role::Tool,
                content: Some(
                    "339:pub(crate) fn push_history_message_with_mode(identische Ausgabe fuer Test)"
                        .to_string(),
                ),
                reasoning: None,
                tool_calls: None,
                tool_call_id: Some(format!("call-{i}")),
                name: Some("terminal_exec".to_string()),
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("sess-opt-1", &msg).unwrap();
        }
        // Two assistant messages showing VRAM->RAM TPS collapse (60.0 -> 5.0 t/s)
        let fast = Message {
            id: "a-fast".to_string(),
            role: Role::Assistant,
            content: Some("fast".to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let fast_id = db.append_message("sess-opt-1", &fast).unwrap();
        db.set_message_meta(
            fast_id,
            &MessageMeta {
                model: Some("qwen4-35b".to_string()),
                prompt_tokens: Some(12_000),
                completion_tokens: Some(200),
                tps: Some(60.0),
            },
        )
        .unwrap();
        let slow = Message {
            id: "a-slow".to_string(),
            role: Role::Assistant,
            content: Some("slow".to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let slow_id = db.append_message("sess-opt-1", &slow).unwrap();
        db.set_message_meta(
            slow_id,
            &MessageMeta {
                model: Some("qwen4-35b".to_string()),
                prompt_tokens: Some(8_000),
                completion_tokens: Some(200),
                tps: Some(5.0),
            },
        )
        .unwrap();

        for _ in 0..6 {
            db.record_audit_event(
                Some("sess-opt-1"),
                "approval",
                "denied",
                Some("terminal_exec"),
                Some("mutating"),
                "blocked cmd",
            )
            .unwrap();
        }

        let rep = db.get_chat_log_optimization_report(7).unwrap();
        assert_eq!(rep.sessions_analyzed, 1);
        assert_eq!(rep.total_tool_calls, 12);
        assert_eq!(rep.duplicate_tool_outputs, 11);
        assert_eq!(rep.cache_hit_pct, 0.0);
        assert_eq!(rep.prompt_token_drops, 1);
        assert_eq!(rep.approval_friction.denied, 6);
        assert!(
            rep.config_conflicts
                .iter()
                .any(|c| c.keys.contains("kv_cache_affinity"))
        );
        assert!(
            rep.config_conflicts
                .iter()
                .any(|c| c.keys.contains("reasoning_effort"))
        );
        assert!(
            rep.recommendations
                .iter()
                .any(|r| r.category == "kv_cache" && r.severity == "critical")
        );
        assert!(
            rep.recommendations
                .iter()
                .any(|r| r.category == "tool_feedback")
        );
        assert!(
            rep.recommendations
                .iter()
                .any(|r| r.title.contains("TPS-Einbruch"))
        );
        assert!(
            rep.recommendations
                .iter()
                .any(|r| r.category == "approval")
        );
        let md = rep.to_markdown();
        assert!(md.contains("qwen4-35b"));
        assert!(md.contains("terminal_exec"));
    }

    #[test]
    fn analytics_ignores_patch_boilerplate_and_reports_local_missing_cache_telemetry_as_info() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(dir.path().join("test_clean.db")).unwrap();
        db.set_config("agent.kv_cache_affinity", "true").unwrap();
        db.ensure_session("sess-clean-1", "desktop", Some("qwen4-35b-a3b@q4_k_xl"))
            .unwrap();
        db.record_session_usage_with_cache(
            "sess-clean-1",
            "qwen4-35b-a3b@q4_k_xl",
            200_000,
            10_000,
            0,
            0,
            0,
            0,
            0,
        )
        .unwrap();

        // 15 successful patch edits to the same file return identical confirmation text — NOT a loop duplicate!
        for i in 0..15 {
            let m = Message {
                id: format!("patch-{i}"),
                role: Role::Tool,
                content: Some("Patch erfolgreich: 1 Stelle(n) ersetzt in 'C:\\AI\\walking-cat\\cat.js'".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: Some(format!("pcall-{i}")),
                name: Some("patch".into()),
                attachments: None,
                timestamp: chrono::Utc::now(),
            };
            db.append_message("sess-clean-1", &m).unwrap();
        }

        let rep = db.get_chat_log_optimization_report(30).unwrap();
        assert_eq!(rep.duplicate_tool_outputs, 0, "patch confirmations must not count as duplicates");
        let kv_finding = rep
            .recommendations
            .iter()
            .find(|r| r.category == "kv_cache")
            .expect("kv_cache telemetry info expected");
        assert_eq!(kv_finding.severity, "info");
        assert!(kv_finding.title.contains("Telemetrie"));
    }

    #[test]
    fn reindex_messages_fts_self_heals_corrupted_fts5_shadow_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(dir.path().join("fts_heal.db")).unwrap();
        db.ensure_session("s-fts", "desktop", Some("qwen4")).unwrap();
        let m = Message {
            id: "m-fts-1".into(),
            role: Role::User,
            content: Some("einzigartiger suchbegriff solingenregenbogen".into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        db.append_message("s-fts", &m).unwrap();

        // Delete FTS5 data blobs while index still references them (produces exact `fts5: corruption found reading blob`)
        {
            let conn = db.conn.lock();
            conn.execute("DELETE FROM messages_fts_data WHERE id > 10", [])
                .unwrap();
            let broken_check =
                conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')", []);
            assert!(
                broken_check.is_err(),
                "deleted FTS5 data blob must fail FTS5 integrity-check"
            );
        }

        // Self-healing reindex heals corrupted FTS5 blobs without losing messages
        db.reindex_messages_fts().expect("self-healing FTS5 rebuild must succeed");
        {
            let conn = db.conn.lock();
            conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')", [])
                .expect("FTS5 integrity-check must pass after self-heal");
        }
        let hits = db
            .search_messages("solingenregenbogen", 10)
            .expect("FTS search must work cleanly after self-heal");
        assert_eq!(hits.len(), 1);

        // Also verify full drop+recreate fallback path when messages_fts table itself is missing/unusable
        {
            let conn = db.conn.lock();
            conn.execute_batch("DROP TABLE messages_fts;").unwrap();
        }
        db.reindex_messages_fts()
            .expect("fallback drop+recreate FTS5 rebuild must recover missing/broken table");
        let hits2 = db
            .search_messages("solingenregenbogen", 10)
            .expect("FTS search must work cleanly after recreate fallback");
        assert_eq!(hits2.len(), 1);
    }
}
