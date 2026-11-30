//! Batch-Runner, Trajectory-Export (JSONL) und Eval-Harness für Multi-Task-Agentenläufe.

use crate::AgentLoop;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchTask {
    #[serde(default)]
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub expected: Option<String>,
    #[serde(default)]
    pub grader: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub required_json_keys: Vec<String>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraderResult {
    pub passed: bool,
    pub grader: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryRecord {
    pub task_id: String,
    pub session_id: String,
    pub prompt: String,
    pub response: String,
    pub passed: Option<bool>,
    pub grader: Option<String>,
    pub grader_detail: Option<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchSummary {
    pub total: usize,
    pub completed: usize,
    pub failed: usize,
    pub graded: usize,
    pub passed: usize,
    pub pass_rate: f64,
    pub avg_latency_ms: u64,
    pub trajectories: Vec<TrajectoryRecord>,
}

/// Lädt Aufgaben aus einer JSONL-Datei (UTF-8, BOM-tolerant, ignoriert Leer-/Kommentarzeilen).
pub fn load_tasks_jsonl(path: &Path) -> Result<Vec<BatchTask>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("JSONL-Aufgabendatei konnte nicht gelesen werden: {}", path.display()))?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut tasks = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut task: BatchTask = serde_json::from_str(trimmed)
            .with_context(|| format!("Ungültiges JSON in Zeile {} von {}", idx + 1, path.display()))?;
        if task.prompt.trim().is_empty() {
            bail!("Aufgabe in Zeile {} hat einen leeren Prompt", idx + 1);
        }
        if task.id.trim().is_empty() {
            task.id = format!("task-{}", tasks.len() + 1);
        } else {
            task.id = task.id.trim().to_string();
        }
        tasks.push(task);
    }
    Ok(tasks)
}

fn extract_json_object_from_text(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return Some(v);
    }
    for marker in ["```json", "```JSON", "```"] {
        if let Some(start) = trimmed.find(marker) {
            let after = &trimmed[start + marker.len()..];
            if let Some(end) = after.find("```") {
                let slice = after[..end].trim();
                if let Ok(v) = serde_json::from_str::<Value>(slice)
                    && v.is_object()
                {
                    return Some(v);
                }
            }
        }
    }
    let first = trimmed.find('{')?;
    let last = trimmed.rfind('}')?;
    if last > first {
        serde_json::from_str::<Value>(&trimmed[first..=last])
            .ok()
            .filter(|v| v.is_object())
    } else {
        None
    }
}

/// Bewertet eine Modellantwort anhand der Task-Spezifikation (`exact`, `substring`, `regex`, `json_keys`).
pub fn grade_response(task: &BatchTask, response: &str) -> Option<GraderResult> {
    let explicit = task
        .grader
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mode = match explicit.as_deref() {
        Some(m) => m,
        None if !task.required_json_keys.is_empty() => "json_keys",
        None if task.regex.as_deref().is_some_and(|r| !r.trim().is_empty()) => "regex",
        None if task.expected.is_some() => "substring",
        None => return None,
    };

    match mode {
        "exact" | "exact_match" => {
            let exp = task.expected.as_deref().unwrap_or("").trim();
            let got = response.trim();
            let passed = !exp.is_empty() && got == exp;
            Some(GraderResult {
                passed,
                grader: "exact".to_string(),
                detail: if passed {
                    "Exakte Übereinstimmung".to_string()
                } else {
                    format!("Erwartet exakt '{}'", exp)
                },
            })
        }
        "substring" | "contains" => {
            let exp = task.expected.as_deref().unwrap_or("").trim();
            let passed = !exp.is_empty() && response.contains(exp);
            Some(GraderResult {
                passed,
                grader: "substring".to_string(),
                detail: if passed {
                    format!("Teilstring '{}' gefunden", exp)
                } else {
                    format!("Teilstring '{}' fehlt in Antwort", exp)
                },
            })
        }
        "regex" => {
            let pat = task
                .regex
                .as_deref()
                .or(task.expected.as_deref())
                .unwrap_or("")
                .trim();
            if pat.is_empty() {
                return Some(GraderResult {
                    passed: false,
                    grader: "regex".to_string(),
                    detail: "Kein Regex-Muster konfiguriert".to_string(),
                });
            }
            match regex::Regex::new(pat) {
                Ok(re) => {
                    let passed = re.is_match(response);
                    Some(GraderResult {
                        passed,
                        grader: "regex".to_string(),
                        detail: if passed {
                            format!("Regex /{pat}/ passt")
                        } else {
                            format!("Regex /{pat}/ passt nicht")
                        },
                    })
                }
                Err(e) => Some(GraderResult {
                    passed: false,
                    grader: "regex".to_string(),
                    detail: format!("Ungültiger Regex '{pat}': {e}"),
                }),
            }
        }
        "json_keys" => {
            let keys: Vec<String> = if !task.required_json_keys.is_empty() {
                task.required_json_keys.clone()
            } else if let Some(exp) = task.expected.as_deref() {
                let trimmed = exp.trim();
                if trimmed.starts_with('[') {
                    serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
                } else {
                    trimmed
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                }
            } else {
                Vec::new()
            };
            if keys.is_empty() {
                return Some(GraderResult {
                    passed: false,
                    grader: "json_keys".to_string(),
                    detail: "Keine required_json_keys definiert".to_string(),
                });
            }
            let Some(obj_val) = extract_json_object_from_text(response) else {
                return Some(GraderResult {
                    passed: false,
                    grader: "json_keys".to_string(),
                    detail: "Kein gültiges JSON-Objekt in der Antwort gefunden".to_string(),
                });
            };
            let Some(map) = obj_val.as_object() else {
                return Some(GraderResult {
                    passed: false,
                    grader: "json_keys".to_string(),
                    detail: "JSON-Wert ist kein Objekt".to_string(),
                });
            };
            let missing: Vec<&str> = keys
                .iter()
                .map(String::as_str)
                .filter(|k| !map.contains_key(*k))
                .collect();
            let passed = missing.is_empty();
            Some(GraderResult {
                passed,
                grader: "json_keys".to_string(),
                detail: if passed {
                    format!("Alle {} JSON-Keys vorhanden", keys.len())
                } else {
                    format!("Fehlende JSON-Keys: {}", missing.join(", "))
                },
            })
        }
        other => Some(GraderResult {
            passed: false,
            grader: other.to_string(),
            detail: format!("Unbekannter Grader '{other}'"),
        }),
    }
}

/// Führt `tasks` mit begrenzter Parallelität gegen `AgentLoop` aus und exportiert optional JSONL-Trajektorien.
pub async fn run_batch(
    agent: Arc<AgentLoop>,
    tasks: Vec<BatchTask>,
    concurrency: usize,
    output_jsonl: Option<&Path>,
) -> Result<BatchSummary> {
    let limit = concurrency.clamp(1, 32);
    let sem = Arc::new(Semaphore::new(limit));
    let batch_uid = uuid::Uuid::new_v4().simple().to_string();

    let mut handles = Vec::with_capacity(tasks.len());
    for (idx, task) in tasks.into_iter().enumerate() {
        let agent_c = Arc::clone(&agent);
        let sem_c = Arc::clone(&sem);
        let session_id = format!("batch-{}-{}-{}", &batch_uid[..8], idx + 1, task.id);
        let handle = tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let _ = agent_c
                .db
                .current()
                .create_session(&session_id, "batch", None);
            let started = Instant::now();
            let turn_res = agent_c.run_turn(&session_id, &task.prompt).await;
            let latency_ms = started.elapsed().as_millis() as u64;
            let ts = chrono::Utc::now().to_rfc3339();

            match turn_res {
                Ok(turn) => {
                    let g = grade_response(&task, &turn.response);
                    (
                        idx,
                        TrajectoryRecord {
                            task_id: task.id,
                            session_id,
                            prompt: task.prompt,
                            response: turn.response,
                            passed: g.as_ref().map(|r| r.passed),
                            grader: g.as_ref().map(|r| r.grader.clone()),
                            grader_detail: g.map(|r| r.detail),
                            latency_ms,
                            error: None,
                            timestamp: ts,
                        },
                    )
                }
                Err(e) => {
                    let grader = task.grader.clone().or_else(|| {
                        if !task.required_json_keys.is_empty()
                            || task.expected.is_some()
                            || task.regex.is_some()
                        {
                            Some("error".to_string())
                        } else {
                            None
                        }
                    });
                    (
                        idx,
                        TrajectoryRecord {
                            task_id: task.id,
                            session_id,
                            prompt: task.prompt,
                            response: String::new(),
                            passed: if grader.is_some() { Some(false) } else { None },
                            grader,
                            grader_detail: Some(format!("Turn fehlgeschlagen: {e}")),
                            latency_ms,
                            error: Some(e.to_string()),
                            timestamp: ts,
                        },
                    )
                }
            }
        });
        handles.push(handle);
    }

    let mut indexed_records: Vec<(usize, TrajectoryRecord)> = Vec::with_capacity(handles.len());
    for h in handles {
        match h.await {
            Ok(pair) => indexed_records.push(pair),
            Err(e) => bail!("Batch-Worker-Task abgebrochen: {e}"),
        }
    }
    indexed_records.sort_by_key(|(idx, _)| *idx);
    let trajectories: Vec<TrajectoryRecord> =
        indexed_records.into_iter().map(|(_, r)| r).collect();

    if let Some(out_path) = output_jsonl {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut buf = String::new();
        for rec in &trajectories {
            buf.push_str(&serde_json::to_string(rec)?);
            buf.push('\n');
        }
        let tmp = out_path.with_extension("jsonl.tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, out_path)?;
    }

    let total = trajectories.len();
    let failed = trajectories.iter().filter(|r| r.error.is_some()).count();
    let completed = total.saturating_sub(failed);
    let graded = trajectories.iter().filter(|r| r.passed.is_some()).count();
    let passed = trajectories.iter().filter(|r| r.passed == Some(true)).count();
    let pass_rate = if graded > 0 {
        passed as f64 / graded as f64
    } else if total > 0 && failed == 0 {
        1.0
    } else {
        0.0
    };
    let total_latency: u64 = trajectories.iter().map(|r| r.latency_ms).sum();
    let avg_latency_ms = if total > 0 {
        total_latency / total as u64
    } else {
        0
    };

    let _ = json!(null);
    Ok(BatchSummary {
        total,
        completed,
        failed,
        graded,
        passed,
        pass_rate,
        avg_latency_ms,
        trajectories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn graders_cover_exact_substring_regex_and_json_keys() {
        let exact = BatchTask {
            id: "t1".into(),
            prompt: "p".into(),
            expected: Some("Paris".into()),
            grader: Some("exact".into()),
            ..Default::default()
        };
        assert!(grade_response(&exact, " Paris\n").unwrap().passed);
        assert!(!grade_response(&exact, "The capital is Paris").unwrap().passed);

        let sub = BatchTask {
            id: "t2".into(),
            prompt: "p".into(),
            expected: Some("Berlin".into()),
            ..Default::default()
        };
        assert!(grade_response(&sub, "Answer: Berlin is capital").unwrap().passed);
        assert!(!grade_response(&sub, "Answer: Munich").unwrap().passed);

        let rx = BatchTask {
            id: "t3".into(),
            prompt: "p".into(),
            regex: Some(r"\b\d{4}-\d{2}-\d{2}\b".into()),
            grader: Some("regex".into()),
            ..Default::default()
        };
        assert!(grade_response(&rx, "Date: 2026-11-30 ok").unwrap().passed);
        assert!(!grade_response(&rx, "Date: unknown").unwrap().passed);

        let jk = BatchTask {
            id: "t4".into(),
            prompt: "p".into(),
            grader: Some("json_keys".into()),
            required_json_keys: vec!["status".into(), "score".into()],
            ..Default::default()
        };
        let fenced = "Here is output:\n```json\n{\"status\":\"ok\",\"score\":9}\n```";
        assert!(grade_response(&jk, fenced).unwrap().passed);
        assert!(!grade_response(&jk, "{\"status\":\"ok\"}").unwrap().passed);
    }

    async fn spawn_batch_mock_llm() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let max_ret = Arc::clone(&max_in_flight);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let inf = Arc::clone(&in_flight);
                let max_inf = Arc::clone(&max_in_flight);
                tokio::spawn(async move {
                    let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
                    max_inf.fetch_max(cur, Ordering::SeqCst);

                    let mut data: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 65536];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if String::from_utf8_lossy(&data).contains("\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let mut body_bytes = Vec::new();
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_text = String::from_utf8_lossy(&data[..pos]);
                        let cl = header_text
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(str::to_string))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        body_bytes.extend_from_slice(&data[pos + 4..]);
                        while body_bytes.len() < cl {
                            match sock.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => body_bytes.extend_from_slice(&buf[..n]),
                            }
                        }
                    }
                    let req_str = String::from_utf8_lossy(&body_bytes);
                    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                    let answer = if req_str.contains("capital of France") {
                        "Paris"
                    } else if req_str.contains("JSON status") {
                        "```json\n{\"status\":\"ok\",\"score\":42}\n```"
                    } else {
                        "wrong-answer"
                    };
                    let body = serde_json::json!({
                        "id": "b1",
                        "object": "chat.completion",
                        "choices": [{
                            "message": { "role": "assistant", "content": answer },
                            "finish_reason": "stop"
                        }],
                        "usage": { "prompt_tokens": 5, "completion_tokens": 3 }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    inf.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        (port, max_ret)
    }

    #[tokio::test]
    async fn run_batch_executes_concurrently_writes_jsonl_and_computes_pass_rate() {
        let (port, max_in_flight) = spawn_batch_mock_llm().await;
        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("model.name", "test-model").unwrap();
        db.set_config("custom.endpoint.url", &format!("http://127.0.0.1:{port}/v1"))
            .unwrap();
        db.set_config("OPENAI_API_KEY", "test-key").unwrap();
        let agent = Arc::new(AgentLoop::new(db));

        let tmp = std::env::temp_dir().join(format!(
            "hermes_batch_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let in_path = tmp.join("tasks.jsonl");
        let out_path = tmp.join("trajectories.jsonl");

        // Mit BOM testen + 3 Aufgaben (2 bestehen, 1 scheitert gezielt beim Grading)
        let jsonl = "\u{feff}{\"id\":\"t1\",\"prompt\":\"What is the capital of France?\",\"expected\":\"Paris\",\"grader\":\"exact\"}\n\
            {\"id\":\"t2\",\"prompt\":\"Return JSON status\",\"grader\":\"json_keys\",\"required_json_keys\":[\"status\",\"score\"]}\n\
            {\"id\":\"t3\",\"prompt\":\"Failing check\",\"expected\":\"expected-token\",\"grader\":\"substring\"}\n";
        std::fs::write(&in_path, jsonl).unwrap();

        let tasks = load_tasks_jsonl(&in_path).unwrap();
        assert_eq!(tasks.len(), 3);

        let summary = run_batch(agent, tasks, 2, Some(&out_path)).await.unwrap();
        assert_eq!(summary.total, 3);
        assert_eq!(summary.completed, 3);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.graded, 3);
        assert_eq!(summary.passed, 2);
        assert!((summary.pass_rate - (2.0 / 3.0)).abs() < 1e-6);
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "expected concurrent execution >= 2"
        );

        let written = std::fs::read_to_string(&out_path).unwrap();
        assert!(!written.starts_with('\u{feff}'));
        assert_eq!(written.lines().count(), 3);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
