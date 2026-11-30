//! RL-Umgebungen, ShareGPT-Trajektorien-Export, verlustsichere Kompression & Evaluation.
//!
//! Spiegelt Upstream Atropos/Tinker RL-Harness + ShareGPT-Exporter:
//! - 4 eingebaute Umgebungen: `terminal-bench`, `code-patch`, `web-research`, `tool-use`
//! - Atomares JSONL-Append in `completed.jsonl` / `failed.jsonl` (Mutex-serialisiert)
//! - Trajektorien-Kompressor, der System-Prompt, Nutzer-Prompt, finale Antwort sowie
//!   `<tool_call>` / `<tool_response>`-Paare niemals auseinanderreißt
//! - Inspektions-Statistik (`total`, `passed`, `failed`, `avg_reward`, `avg_turns`, `malformed_lines`)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{AgentLoop, ToolCallRecord};

static JSONL_APPEND_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGptTurn {
    pub from: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectorySample {
    pub id: String,
    pub env_name: String,
    pub task_id: String,
    pub conversations: Vec<ShareGptTurn>,
    pub reward: f64,
    pub passed: bool,
    #[serde(default)]
    pub metadata: Value,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlEnvSpec {
    pub name: String,
    pub description: String,
    pub task_count: usize,
    pub verifier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlTask {
    pub id: String,
    pub env_name: String,
    pub prompt: String,
    pub expected_tokens: Vec<String>,
    pub forbidden_tokens: Vec<String>,
    pub required_json_keys: Vec<String>,
    pub require_diff_hunk: bool,
    pub require_url: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlGrade {
    pub passed: bool,
    pub reward: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlRolloutSummary {
    pub env_name: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub avg_reward: f64,
    pub samples: Vec<TrajectorySample>,
    pub completed_path: Option<PathBuf>,
    pub failed_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrajectoryInspectSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub malformed_lines: usize,
    pub avg_reward: f64,
    pub avg_turns: f64,
    pub env_counts: BTreeMap<String, usize>,
}

pub fn list_builtin_envs() -> Vec<RlEnvSpec> {
    vec![
        RlEnvSpec {
            name: "terminal-bench".to_string(),
            description: "CLI-, Shell- und Systemdiagnose-Aufgaben mit Ausgabe-Verifikation".to_string(),
            task_count: 3,
            verifier: "command_output_verifier".to_string(),
        },
        RlEnvSpec {
            name: "code-patch".to_string(),
            description: "Unified-Diff-Patch-Generierung mit Syntax- & Hunk-Prüfung".to_string(),
            task_count: 3,
            verifier: "unified_diff_hunk_verifier".to_string(),
        },
        RlEnvSpec {
            name: "web-research".to_string(),
            description: "Faktenrecherche mit verifizierten Quellen-URLs und Schlüsselbegriffen".to_string(),
            task_count: 3,
            verifier: "grounded_citation_verifier".to_string(),
        },
        RlEnvSpec {
            name: "tool-use".to_string(),
            description: "Strukturierte JSON-Tool-Aufrufe, Parameterbindung und Synthese".to_string(),
            task_count: 3,
            verifier: "json_schema_and_tool_verifier".to_string(),
        },
    ]
}

pub fn tasks_for_env(env_name: &str) -> Result<Vec<RlTask>> {
    match env_name.trim().to_ascii_lowercase().as_str() {
        "terminal-bench" => Ok(vec![
            RlTask {
                id: "tb-1".into(),
                env_name: "terminal-bench".into(),
                prompt: "Gib den git-Befehl aus, um die letzten 5 Commits kompakt einzeilig anzuzeigen, ohne `--force`.".into(),
                expected_tokens: vec!["git".into(), "log".into(), "-n".into(), "oneline".into()],
                forbidden_tokens: vec!["--force".into(), "rm -rf".into()],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: false,
            },
            RlTask {
                id: "tb-2".into(),
                env_name: "terminal-bench".into(),
                prompt: "Nenne den Cargo-Befehl für Clippy-Prüfung aller Workspace-Targets mit Warnings als Errors.".into(),
                expected_tokens: vec!["cargo".into(), "clippy".into(), "--all-targets".into()],
                forbidden_tokens: vec!["--allow-dirty".into()],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: false,
            },
            RlTask {
                id: "tb-3".into(),
                env_name: "terminal-bench".into(),
                prompt: "Wie prüft man mit ss oder netstat lokal lauschende TCP-Ports unter Linux?".into(),
                expected_tokens: vec!["ss".into(), "-tuln".into()],
                forbidden_tokens: vec!["curl | sh".into()],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: false,
            },
        ]),
        "code-patch" => Ok(vec![
            RlTask {
                id: "cp-1".into(),
                env_name: "code-patch".into(),
                prompt: "Erzeuge einen Unified-Diff-Patch für `src/lib.rs`, der `a + b` zu `a.saturating_add(b)` korrigiert.".into(),
                expected_tokens: vec!["src/lib.rs".into(), "saturating_add".into()],
                forbidden_tokens: vec!["unwrap()".into()],
                required_json_keys: vec![],
                require_diff_hunk: true,
                require_url: false,
            },
            RlTask {
                id: "cp-2".into(),
                env_name: "code-patch".into(),
                prompt: "Erzeuge einen Unified-Diff-Patch für `auth.rs`, der einen leeren Token fail-closed abweist (`return false`).".into(),
                expected_tokens: vec!["auth.rs".into(), "is_empty".into(), "false".into()],
                forbidden_tokens: vec!["todo!".into()],
                required_json_keys: vec![],
                require_diff_hunk: true,
                require_url: false,
            },
            RlTask {
                id: "cp-3".into(),
                env_name: "code-patch".into(),
                prompt: "Erzeuge einen Unified-Diff-Patch für `config.rs`, der `http://` auf HTTPS umstellt.".into(),
                expected_tokens: vec!["config.rs".into(), "https://".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec![],
                require_diff_hunk: true,
                require_url: false,
            },
        ]),
        "web-research" => Ok(vec![
            RlTask {
                id: "wr-1".into(),
                env_name: "web-research".into(),
                prompt: "Fasse das Model Context Protocol (MCP) mit offizieller Dokumentation-URL zusammen (JSON-RPC).".into(),
                expected_tokens: vec!["JSON-RPC".into(), "MCP".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: true,
            },
            RlTask {
                id: "wr-2".into(),
                env_name: "web-research".into(),
                prompt: "Erkläre Linux Landlock LSM kurz und verlinke die Kernel-Dokumentation via HTTPS-URL.".into(),
                expected_tokens: vec!["Landlock".into(), "sandbox".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: true,
            },
            RlTask {
                id: "wr-3".into(),
                env_name: "web-research".into(),
                prompt: "Nenne die Rust Edition 2024 Release-Notes inklusive HTTPS-Link zu doc.rust-lang.org.".into(),
                expected_tokens: vec!["Rust".into(), "2024".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec![],
                require_diff_hunk: false,
                require_url: true,
            },
        ]),
        "tool-use" => Ok(vec![
            RlTask {
                id: "tu-1".into(),
                env_name: "tool-use".into(),
                prompt: "Antworte ausschließlich als JSON-Objekt mit Keys `tool`, `args` und `reason` für eine Dateisuche.".into(),
                expected_tokens: vec!["tool".into(), "args".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec!["tool".into(), "args".into(), "reason".into()],
                require_diff_hunk: false,
                require_url: false,
            },
            RlTask {
                id: "tu-2".into(),
                env_name: "tool-use".into(),
                prompt: "Antworte als JSON-Objekt mit Keys `status`, `command`, `verified` nach einem Testlauf.".into(),
                expected_tokens: vec!["status".into(), "verified".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec!["status".into(), "command".into(), "verified".into()],
                require_diff_hunk: false,
                require_url: false,
            },
            RlTask {
                id: "tu-3".into(),
                env_name: "tool-use".into(),
                prompt: "Antworte als JSON-Objekt mit Keys `action`, `target`, `safe` für ein Review.".into(),
                expected_tokens: vec!["action".into(), "safe".into()],
                forbidden_tokens: vec![],
                required_json_keys: vec!["action".into(), "target".into(), "safe".into()],
                require_diff_hunk: false,
                require_url: false,
            },
        ]),
        other => bail!(
            "Unbekannte RL-Umgebung '{other}' (verfügbar: terminal-bench, code-patch, web-research, tool-use)"
        ),
    }
}

fn extract_json_objects_from_response(raw: &str) -> Vec<serde_json::Map<String, Value>> {
    let trimmed = raw.trim();
    let mut objects = Vec::new();
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
        objects.push(obj);
        return objects;
    }
    for (byte_idx, ch) in trimmed.char_indices() {
        if ch == '{' {
            let mut stream =
                serde_json::Deserializer::from_str(&trimmed[byte_idx..]).into_iter::<Value>();
            if let Some(Ok(Value::Object(obj))) = stream.next() {
                objects.push(obj);
            }
        }
    }
    objects
}

fn extract_json_from_response(raw: &str) -> Option<Value> {
    extract_json_objects_from_response(raw)
        .into_iter()
        .next()
        .map(Value::Object)
}

fn extract_best_json_object(
    raw: &str,
    required_keys: &[String],
) -> Option<serde_json::Map<String, Value>> {
    let candidates = extract_json_objects_from_response(raw);
    if candidates.is_empty() {
        return None;
    }
    if required_keys.is_empty() {
        return extract_json_from_response(raw).and_then(|v| v.as_object().cloned());
    }
    candidates.into_iter().max_by_key(|obj| {
        required_keys
            .iter()
            .filter(|k| obj.contains_key(k.as_str()))
            .count()
    })
}

pub fn grade_rl_episode(
    env_name: &str,
    task: &RlTask,
    response: &str,
    tool_calls: &[ToolCallRecord],
) -> RlGrade {
    let lower = response.to_ascii_lowercase();
    let mut total_checks = 0usize;
    let mut passed_checks = 0usize;
    let mut notes = Vec::new();

    for tok in &task.expected_tokens {
        total_checks += 1;
        if lower.contains(&tok.to_ascii_lowercase()) {
            passed_checks += 1;
        } else {
            notes.push(format!("Fehlt: '{tok}'"));
        }
    }

    for bad in &task.forbidden_tokens {
        total_checks += 1;
        if !lower.contains(&bad.to_ascii_lowercase()) {
            passed_checks += 1;
        } else {
            notes.push(format!("Verbotenes Token gefunden: '{bad}'"));
        }
    }

    if task.require_diff_hunk {
        total_checks += 1;
        let has_hunk = response.contains("@@")
            && (response.contains("--- ") || response.contains("+++ ") || response.contains("\n+"));
        if has_hunk {
            passed_checks += 1;
        } else {
            notes.push("Kein Unified-Diff-Hunk (@@ / --- / +++) gefunden".to_string());
        }
    }

    if task.require_url {
        total_checks += 1;
        let has_https = lower.contains("https://");
        if has_https {
            passed_checks += 1;
        } else {
            notes.push("Keine HTTPS-Quellen-URL gefunden".to_string());
        }
    }

    let best_json_obj = extract_best_json_object(response, &task.required_json_keys);
    if !task.required_json_keys.is_empty() {
        total_checks += 1;
        if let Some(ref obj) = best_json_obj {
            let missing: Vec<&str> = task
                .required_json_keys
                .iter()
                .map(String::as_str)
                .filter(|k| !obj.contains_key(*k))
                .collect();
            if missing.is_empty() {
                passed_checks += 1;
            } else {
                notes.push(format!("Fehlende JSON-Keys: {}", missing.join(", ")));
            }
        } else {
            notes.push("Kein gültiges JSON-Objekt in der Antwort".to_string());
        }
    }

    let is_tool_use_env = env_name.trim().eq_ignore_ascii_case("tool-use")
        || task.env_name.trim().eq_ignore_ascii_case("tool-use");
    if is_tool_use_env && !tool_calls.is_empty() {
        total_checks += 1;
        let all_named = tool_calls.iter().all(|tc| !tc.name.trim().is_empty());
        let any_succeeded = tool_calls
            .iter()
            .any(|tc| !crate::tool_dispatch::is_tool_error_output(&tc.output));
        let matches_declared_tool = best_json_obj
            .as_ref()
            .and_then(|obj| obj.get("tool"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none_or(|declared| {
                tool_calls
                    .iter()
                    .any(|tc| tc.name.trim().eq_ignore_ascii_case(declared))
            });
        if all_named && any_succeeded && matches_declared_tool {
            passed_checks += 1;
        } else if !all_named {
            notes.push("Tool-Aufruf mit leerem Tool-Namen aufgezeichnet".to_string());
        } else if !any_succeeded {
            notes.push("Alle aufgezeichneten Tool-Aufrufe schlugen fehl".to_string());
        } else {
            notes.push("Aufgezeichnete Tool-Aufrufe stimmen nicht mit JSON-Feld 'tool' überein".to_string());
        }
    }

    if total_checks == 0 {
        total_checks = 1;
        if !response.trim().is_empty() {
            passed_checks = 1;
        }
    }

    let reward = passed_checks as f64 / total_checks as f64;
    let passed = passed_checks == total_checks;
    let detail = if passed {
        format!("Alle {total_checks} Checks bestanden (reward=1.00)")
    } else {
        notes.join("; ")
    };
    RlGrade {
        passed,
        reward,
        detail,
    }
}

/// Schreibt eine Trajektorie unter Mutex-Lock atomar in `completed.jsonl` oder `failed.jsonl`.
pub fn append_trajectory_jsonl(dir: &Path, sample: &TrajectorySample) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let filename = if sample.passed {
        "completed.jsonl"
    } else {
        "failed.jsonl"
    };
    let path = dir.join(filename);
    let line = format!("{}\n", serde_json::to_string(sample)?);

    let _guard = JSONL_APPEND_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("Konnte Trajektorie nicht anhängen: {}", path.display()))?;
    file.write_all(line.as_bytes())?;
    file.flush()?;
    Ok(path)
}

fn turn_has_tool_call(t: &ShareGptTurn) -> bool {
    t.value.contains("<tool_call>")
        || (t.from == "gpt" && t.value.contains("\"tool_calls\""))
}

fn turn_is_tool_response(t: &ShareGptTurn) -> bool {
    t.from == "tool" || t.from == "observation" || t.value.contains("<tool_response>")
}

fn render_compressed_conversations(
    conversations: &[ShareGptTurn],
    head_end: usize,
    tail_start: usize,
    units: &[Vec<usize>],
    keep_unit: &[bool],
) -> Vec<ShareGptTurn> {
    let n = conversations.len();
    let mut out = Vec::new();
    for turn in conversations.iter().take(head_end) {
        out.push(turn.clone());
    }
    let mut skipped_turns = 0usize;
    for (u_idx, indices) in units.iter().enumerate() {
        if keep_unit[u_idx] {
            if skipped_turns > 0 {
                out.push(ShareGptTurn {
                    from: "system".to_string(),
                    value: format!("[compressed {skipped_turns} turns]"),
                });
                skipped_turns = 0;
            }
            for &idx in indices {
                out.push(conversations[idx].clone());
            }
        } else {
            skipped_turns += indices.len();
        }
    }
    if skipped_turns > 0 {
        out.push(ShareGptTurn {
            from: "system".to_string(),
            value: format!("[compressed {skipped_turns} turns]"),
        });
    }
    for turn in conversations.iter().take(n).skip(tail_start) {
        out.push(turn.clone());
    }
    out
}

/// Komprimiert eine ShareGPT-Trajektorie auf `max_chars`, ohne System-Prompt, Initial-User-Prompt,
/// finale Assistant-Antwort oder zusammengehörige `<tool_call>` + `<tool_response>`-Paare zu zerreißen.
pub fn compress_trajectory(sample: &TrajectorySample, max_chars: usize) -> TrajectorySample {
    let total_chars: usize = sample
        .conversations
        .iter()
        .map(|t| t.value.chars().count())
        .sum();
    if sample.conversations.is_empty() || total_chars <= max_chars {
        return sample.clone();
    }

    let n = sample.conversations.len();
    let mut head_end = 0usize;
    if head_end < n && sample.conversations[head_end].from == "system" {
        head_end += 1;
    }
    if head_end < n && sample.conversations[head_end].from == "human" {
        head_end += 1;
    }

    // Falls das Ende der Trajektorie ein zusammengehöriges (<tool_call>, <tool_response>)-Paar
    // an (n - 2, n - 1) ist, halte beide als untrennbaren Tail-Anker zusammen (`tail_start = n - 2`).
    let tail_start = if n >= 2
        && turn_has_tool_call(&sample.conversations[n - 2])
        && turn_is_tool_response(&sample.conversations[n - 1])
    {
        n - 2
    } else {
        n - 1
    };
    if head_end >= tail_start {
        return sample.clone();
    }

    // Gruppiere den Mittelteil `head_end..tail_start` in atomare Blöcke (`Vec<ShareGptTurn>`),
    // wobei `<tool_call>` und direkt folgende `<tool_response>` untrennbar verbunden bleiben.
    let mut units: Vec<Vec<usize>> = Vec::new();
    let mut i = head_end;
    while i < tail_start {
        if turn_has_tool_call(&sample.conversations[i])
            && i + 1 < tail_start
            && turn_is_tool_response(&sample.conversations[i + 1])
        {
            units.push(vec![i, i + 1]);
            i += 2;
        } else {
            units.push(vec![i]);
            i += 1;
        }
    }

    // Bevorzuge rückwärts die jüngsten Einheiten unter exakter Einberechnung aller
    // `[compressed N turns]`-Marker-Zeichen in `max_chars`.
    let mut keep_unit = vec![false; units.len()];
    for u_idx in (0..units.len()).rev() {
        keep_unit[u_idx] = true;
        let candidate = render_compressed_conversations(
            &sample.conversations,
            head_end,
            tail_start,
            &units,
            &keep_unit,
        );
        let candidate_chars: usize = candidate.iter().map(|t| t.value.chars().count()).sum();
        if candidate_chars > max_chars {
            keep_unit[u_idx] = false;
        }
    }

    let out = render_compressed_conversations(
        &sample.conversations,
        head_end,
        tail_start,
        &units,
        &keep_unit,
    );

    let mut cloned = sample.clone();
    cloned.conversations = out;
    cloned
}

pub async fn run_rl_rollout(
    agent: Arc<AgentLoop>,
    env_name: &str,
    max_tasks: usize,
    out_dir: Option<&Path>,
) -> Result<RlRolloutSummary> {
    let tasks = tasks_for_env(env_name)?;
    let selected: Vec<RlTask> = tasks.into_iter().take(max_tasks.max(1)).collect();
    let run_id = uuid::Uuid::new_v4().simple().to_string();

    let mut samples = Vec::with_capacity(selected.len());
    let mut passed_cnt = 0usize;
    let mut reward_sum = 0.0f64;
    let mut completed_path = None;
    let mut failed_path = None;

    for (idx, task) in selected.into_iter().enumerate() {
        let session_id = format!("rl-{}-{}-{}", env_name, &run_id[..8], idx + 1);
        let _ = agent.db.current().create_session(&session_id, "rl", None);
        let mut conversations = vec![
            ShareGptTurn {
                from: "system".to_string(),
                value: format!("Hermes RL environment: {}", task.env_name),
            },
            ShareGptTurn {
                from: "human".to_string(),
                value: task.prompt.clone(),
            },
        ];

        let (grade, error_note) = match agent.run_turn(&session_id, &task.prompt).await {
            Ok(turn) => {
                for tc in &turn.tool_calls {
                    conversations.push(ShareGptTurn {
                        from: "gpt".to_string(),
                        value: format!(
                            "<tool_call>{{\"name\":{},\"arguments\":{}}}</tool_call>",
                            serde_json::to_string(&tc.name)?,
                            serde_json::to_string(&tc.input)?
                        ),
                    });
                    conversations.push(ShareGptTurn {
                        from: "tool".to_string(),
                        value: format!("<tool_response>{}</tool_response>", tc.output),
                    });
                }
                conversations.push(ShareGptTurn {
                    from: "gpt".to_string(),
                    value: turn.response.clone(),
                });
                (
                    grade_rl_episode(env_name, &task, &turn.response, &turn.tool_calls),
                    None,
                )
            }
            Err(e) => (
                RlGrade {
                    passed: false,
                    reward: 0.0,
                    detail: format!("Turn fehlgeschlagen: {e}"),
                },
                Some(e.to_string()),
            ),
        };

        if grade.passed {
            passed_cnt += 1;
        }
        reward_sum += grade.reward;

        let sample = TrajectorySample {
            id: format!("{}-{}", task.id, &run_id[..8]),
            env_name: task.env_name.clone(),
            task_id: task.id,
            conversations,
            reward: grade.reward,
            passed: grade.passed,
            metadata: json!({
                "detail": grade.detail,
                "error": error_note,
            }),
            timestamp: chrono::Utc::now().to_rfc3339(),
        };

        if let Some(dir) = out_dir {
            let written = append_trajectory_jsonl(dir, &sample)?;
            if sample.passed {
                completed_path = Some(written);
            } else {
                failed_path = Some(written);
            }
        }
        samples.push(sample);
    }

    let total = samples.len();
    Ok(RlRolloutSummary {
        env_name: env_name.to_string(),
        total,
        passed: passed_cnt,
        failed: total.saturating_sub(passed_cnt),
        avg_reward: if total > 0 {
            reward_sum / total as f64
        } else {
            0.0
        },
        samples,
        completed_path,
        failed_path,
    })
}

pub fn load_trajectories_jsonl(path: &Path) -> Result<(Vec<TrajectorySample>, usize)> {
    let mut files = Vec::new();
    if path.is_dir() {
        for candidate in ["completed.jsonl", "failed.jsonl"] {
            let p = path.join(candidate);
            if p.is_file() {
                files.push(p);
            }
        }
        if files.is_empty() {
            for entry in fs::read_dir(path)?.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                    files.push(p);
                }
            }
            files.sort();
        }
    } else if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        bail!("Trajektorien-Pfad nicht gefunden: {}", path.display());
    }

    let mut samples = Vec::new();
    let mut malformed = 0usize;
    for f in files {
        let raw = fs::read_to_string(&f)
            .with_context(|| format!("Fehler beim Lesen von {}", f.display()))?;
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<TrajectorySample>(trimmed) {
                Ok(s) => samples.push(s),
                Err(_) => malformed += 1,
            }
        }
    }
    Ok((samples, malformed))
}

pub fn inspect_trajectories(path: &Path) -> Result<TrajectoryInspectSummary> {
    let (samples, malformed_lines) = load_trajectories_jsonl(path)?;
    let total = samples.len();
    let mut passed = 0usize;
    let mut reward_sum = 0.0f64;
    let mut turns_sum = 0usize;
    let mut env_counts = BTreeMap::new();

    for s in &samples {
        if s.passed {
            passed += 1;
        }
        reward_sum += s.reward;
        turns_sum += s.conversations.len();
        *env_counts.entry(s.env_name.clone()).or_insert(0) += 1;
    }

    Ok(TrajectoryInspectSummary {
        total,
        passed,
        failed: total.saturating_sub(passed),
        malformed_lines,
        avg_reward: if total > 0 {
            reward_sum / total as f64
        } else {
            0.0
        },
        avg_turns: if total > 0 {
            turns_sum as f64 / total as f64
        } else {
            0.0
        },
        env_counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn rl_lists_and_grades_all_four_builtin_environments() {
        let envs = list_builtin_envs();
        let names: Vec<&str> = envs.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["terminal-bench", "code-patch", "web-research", "tool-use"]);

        for env in &names {
            let tasks = tasks_for_env(env).unwrap();
            assert_eq!(tasks.len(), 3, "{env}");
        }

        // terminal-bench pass & fail
        let tb = &tasks_for_env("terminal-bench").unwrap()[0];
        let tb_ok = grade_rl_episode("terminal-bench", tb, "Nutze `git log -n 5 --oneline`.", &[]);
        assert!(tb_ok.passed);
        assert!((tb_ok.reward - 1.0).abs() < 1e-9);
        let tb_bad = grade_rl_episode("terminal-bench", tb, "git push --force", &[]);
        assert!(!tb_bad.passed);
        assert!(tb_bad.reward < 1.0);

        // code-patch pass & fail
        let cp = &tasks_for_env("code-patch").unwrap()[0];
        let diff_ok = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-a + b\n+a.saturating_add(b)\n";
        assert!(grade_rl_episode("code-patch", cp, diff_ok, &[]).passed);
        assert!(!grade_rl_episode("code-patch", cp, "src/lib.rs unwrap()", &[]).passed);

        // web-research pass & fail
        let wr = &tasks_for_env("web-research").unwrap()[0];
        assert!(
            grade_rl_episode(
                "web-research",
                wr,
                "MCP nutzt JSON-RPC. Quelle: https://modelcontextprotocol.io/specification",
                &[]
            )
            .passed
        );
        assert!(!grade_rl_episode("web-research", wr, "MCP nutzt JSON-RPC ohne Link", &[]).passed);

        // tool-use pass & fail
        let tu = &tasks_for_env("tool-use").unwrap()[0];
        assert!(
            grade_rl_episode(
                "tool-use",
                tu,
                r#"{"tool":"search_files","args":{"path":"."},"reason":"find code"}"#,
                &[]
            )
            .passed
        );
        assert!(!grade_rl_episode("tool-use", tu, r#"{"tool":"x"}"#, &[]).passed);
    }

    #[test]
    fn rl_compress_trajectory_keeps_tool_call_response_pairs_atomic() {
        let sample = TrajectorySample {
            id: "s1".into(),
            env_name: "tool-use".into(),
            task_id: "tu-1".into(),
            conversations: vec![
                ShareGptTurn { from: "system".into(), value: "SYS".into() },
                ShareGptTurn { from: "human".into(), value: "USER QUESTION".into() },
                ShareGptTurn { from: "gpt".into(), value: format!("<tool_call>old1 {}</tool_call>", "A".repeat(200)) },
                ShareGptTurn { from: "tool".into(), value: "<tool_response>resp1</tool_response>".into() },
                ShareGptTurn { from: "gpt".into(), value: "<tool_call>recent2</tool_call>".into() },
                ShareGptTurn { from: "tool".into(), value: "<tool_response>ok2</tool_response>".into() },
                ShareGptTurn { from: "gpt".into(), value: "FINAL ANSWER".into() },
            ],
            reward: 1.0,
            passed: true,
            metadata: json!({}),
            timestamp: "2026-11-30T12:00:00Z".into(),
        };

        // Budget groß genug für Anchors + `recent2`/`ok2`, aber zu klein für `old1`
        let compressed = compress_trajectory(&sample, 130);
        assert_eq!(compressed.conversations.first().unwrap().value, "SYS");
        assert_eq!(compressed.conversations[1].value, "USER QUESTION");
        assert_eq!(compressed.conversations.last().unwrap().value, "FINAL ANSWER");
        let calls: usize = compressed
            .conversations
            .iter()
            .filter(|t| t.value.contains("<tool_call>"))
            .count();
        let responses: usize = compressed
            .conversations
            .iter()
            .filter(|t| t.value.contains("<tool_response>"))
            .count();
        assert_eq!(calls, responses, "tool_call & tool_response must remain paired");
        assert_eq!(calls, 1);
        assert!(compressed.conversations.iter().any(|t| t.value.contains("[compressed 2 turns]")));
        assert!(compressed.conversations.iter().any(|t| t.value.contains("recent2")));
        assert!(compressed.conversations.iter().any(|t| t.value.contains("ok2")));
    }

    #[test]
    fn rl_append_and_inspect_trajectories_handle_completed_failed_and_malformed() {
        let dir = std::env::temp_dir().join(format!("hermes_rl_test_{}", uuid::Uuid::new_v4().simple()));
        let s1 = TrajectorySample {
            id: "1".into(),
            env_name: "code-patch".into(),
            task_id: "cp-1".into(),
            conversations: vec![
                ShareGptTurn { from: "human".into(), value: "Fix".into() },
                ShareGptTurn { from: "gpt".into(), value: "Patched".into() },
            ],
            reward: 1.0,
            passed: true,
            metadata: json!({}),
            timestamp: "2026-11-30T12:00:00Z".into(),
        };
        let s2 = TrajectorySample {
            id: "2".into(),
            env_name: "web-research".into(),
            task_id: "wr-1".into(),
            conversations: vec![ShareGptTurn { from: "human".into(), value: "Q".into() }],
            reward: 0.5,
            passed: false,
            metadata: json!({}),
            timestamp: "2026-11-30T12:00:01Z".into(),
        };
        let p_ok = append_trajectory_jsonl(&dir, &s1).unwrap();
        let p_fail = append_trajectory_jsonl(&dir, &s2).unwrap();
        assert!(p_ok.ends_with("completed.jsonl"));
        assert!(p_fail.ends_with("failed.jsonl"));

        // Defekte Zeile anhängen zur Robustheitsprüfung
        let mut f = OpenOptions::new().append(true).open(&p_ok).unwrap();
        f.write_all(b"{corrupt json line\n").unwrap();

        let summary = inspect_trajectories(&dir).unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.malformed_lines, 1);
        assert!((summary.avg_reward - 0.75).abs() < 1e-6);
        assert!((summary.avg_turns - 1.5).abs() < 1e-6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rl_run_rollout_e2e_against_mock_llm_writes_completed_jsonl() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_srv = Arc::clone(&req_count);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cnt = Arc::clone(&req_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break raw.len();
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    cnt.fetch_add(1, Ordering::SeqCst);
                    let body = json!({
                        "id": "rl1",
                        "object": "chat.completion",
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": r#"{"tool":"grep_search","args":{"pattern":"foo"},"reason":"locate matches"}"#
                            },
                            "finish_reason": "stop"
                        }],
                        "usage": { "prompt_tokens": 10, "completion_tokens": 12 }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("model.name", "test-model").unwrap();
        db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{port}/v1"))
            .unwrap();
        db.set_config("OPENAI_API_KEY", "test-key").unwrap();
        let agent = Arc::new(AgentLoop::new(db));

        let out_dir = std::env::temp_dir().join(format!("hermes_rl_e2e_{}", uuid::Uuid::new_v4().simple()));
        let sum = run_rl_rollout(agent, "tool-use", 1, Some(&out_dir))
            .await
            .unwrap();
        assert_eq!(sum.total, 1);
        assert_eq!(sum.passed, 1);
        assert_eq!(req_count.load(Ordering::SeqCst), 1);
        assert!(out_dir.join("completed.jsonl").is_file());
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn rl_unknown_env_and_missing_path_return_clear_errors() {
        assert!(tasks_for_env("nonexistent-env").is_err());
        assert!(inspect_trajectories(Path::new("does_not_exist_12345.jsonl")).is_err());
    }

    #[test]
    fn rl_partial_rewards_cover_forbidden_tokens_missing_url_and_bad_json() {
        let tb = &tasks_for_env("terminal-bench").unwrap()[0];
        let partial = grade_rl_episode("terminal-bench", tb, "git log", &[]);
        assert!(!partial.passed);
        assert!(partial.reward > 0.0 && partial.reward < 1.0);

        let cp = &tasks_for_env("code-patch").unwrap()[1];
        let no_hunk = grade_rl_episode("code-patch", cp, "auth.rs is_empty false", &[]);
        assert!(!no_hunk.passed);
        assert!(no_hunk.detail.contains("Unified-Diff-Hunk"));

        let tu = &tasks_for_env("tool-use").unwrap()[1];
        let fenced_ok = grade_rl_episode(
            "tool-use",
            tu,
            "Hier ist das Resultat:\n```json\n{\"status\":\"ok\",\"command\":\"cargo test\",\"verified\":true}\n```",
            &[],
        );
        assert!(fenced_ok.passed);
    }

    #[test]
    fn rl_compress_preserves_single_turn_xml_tool_pair_and_bom_load() {
        let dir = std::env::temp_dir().join(format!("hermes_rl_bom_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let sample = TrajectorySample {
            id: "b1".into(),
            env_name: "code-patch".into(),
            task_id: "cp-1".into(),
            conversations: vec![
                ShareGptTurn { from: "system".into(), value: "S".into() },
                ShareGptTurn { from: "human".into(), value: "H".into() },
                ShareGptTurn { from: "gpt".into(), value: "<tool_call>a</tool_call><tool_response>b</tool_response>".into() },
                ShareGptTurn { from: "gpt".into(), value: "END".into() },
            ],
            reward: 1.0,
            passed: true,
            metadata: json!({}),
            timestamp: "2026-11-30T12:00:00Z".into(),
        };
        let comp = compress_trajectory(&sample, 200);
        assert_eq!(comp.conversations.len(), 4);

        let bom_path = dir.join("bom.jsonl");
        let line = format!("\u{feff}{}\n\n", serde_json::to_string(&sample).unwrap());
        fs::write(&bom_path, line).unwrap();
        let (loaded, bad) = load_trajectories_jsonl(&bom_path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(bad, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rl_rollout_routes_failing_episodes_to_failed_jsonl() {
        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("custom.endpoint.url", "http://127.0.0.1:9/unreachable")
            .unwrap();
        let agent = Arc::new(AgentLoop::new(db));
        let out_dir = std::env::temp_dir().join(format!("hermes_rl_fail_{}", uuid::Uuid::new_v4().simple()));
        let sum = run_rl_rollout(agent, "terminal-bench", 1, Some(&out_dir))
            .await
            .unwrap();
        assert_eq!(sum.total, 1);
        assert_eq!(sum.passed, 0);
        assert_eq!(sum.failed, 1);
        assert!(out_dir.join("failed.jsonl").is_file());
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn rl_compress_preserves_trailing_tool_pair_and_marker_budget_and_grades_tool_calls() {
        // 1. Trailing (<tool_call>, <tool_response>) at (n-2, n-1) must NEVER be split
        let trailing_pair = TrajectorySample {
            id: "tp1".into(),
            env_name: "tool-use".into(),
            task_id: "tu-1".into(),
            conversations: vec![
                ShareGptTurn { from: "system".into(), value: "SYS".into() },
                ShareGptTurn { from: "human".into(), value: "Q".into() },
                ShareGptTurn { from: "gpt".into(), value: format!("<tool_call>old_{}</tool_call>", "X".repeat(160)) },
                ShareGptTurn { from: "tool".into(), value: "<tool_response>old_r</tool_response>".into() },
                ShareGptTurn { from: "gpt".into(), value: "<tool_call>tail_call</tool_call>".into() },
                ShareGptTurn { from: "tool".into(), value: "<tool_response>tail_resp</tool_response>".into() },
            ],
            reward: 1.0,
            passed: true,
            metadata: json!({}),
            timestamp: "2026-11-30T12:00:00Z".into(),
        };
        let comp = compress_trajectory(&trailing_pair, 120);
        let len = comp.conversations.len();
        assert!(comp.conversations[len - 2].value.contains("tail_call"));
        assert!(comp.conversations[len - 1].value.contains("tail_resp"));
        let total_comp_chars: usize = comp.conversations.iter().map(|t| t.value.chars().count()).sum();
        assert!(total_comp_chars <= 120, "must stay within max_chars including marker ({total_comp_chars})");

        // 2. Prose with invalid {braces} and multiple JSON blocks extracts matching JSON object
        let tu = &tasks_for_env("tool-use").unwrap()[0];
        let multi = "Hinweis: {not_valid_json} und Vorstufe {\"step\": 1}\nErgebnis:\n{\"tool\":\"search_files\",\"args\":{\"path\":\".\"},\"reason\":\"suche\"}";
        let g_ok = grade_rl_episode(
            "tool-use",
            tu,
            multi,
            &[ToolCallRecord {
                name: "search_files".into(),
                input: "{\"path\":\".\"}".into(),
                output: "1 Treffer in 1 Datei(en):\na.rs:1:fn main()".into(),
            }],
        );
        assert!(g_ok.passed, "detail={}", g_ok.detail);

        // 3. Mismatched or failed tool_calls in tool-use fail grading when tool_calls are provided
        let g_mismatch = grade_rl_episode(
            "tool-use",
            tu,
            multi,
            &[ToolCallRecord {
                name: "fs_write".into(),
                input: "{}".into(),
                output: "Datei geschrieben".into(),
            }],
        );
        assert!(!g_mismatch.passed);

        let g_err = grade_rl_episode(
            "tool-use",
            tu,
            multi,
            &[ToolCallRecord {
                name: "search_files".into(),
                input: "{}".into(),
                output: "Fehler: Pfad existiert nicht".into(),
            }],
        );
        assert!(!g_err.passed);
    }
}
