//! CLI-Kommandos `hermes batch` und `hermes eval` (Batch-Trajektorien & Grading-Harness).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use colored::*;
use hermes_agent::AgentLoop;
use hermes_agent::eval_batch::{load_tasks_jsonl, run_batch};

pub async fn cmd_batch(
    agent: Arc<AgentLoop>,
    input: PathBuf,
    output: Option<PathBuf>,
    concurrency: usize,
    json_flag: bool,
) -> Result<i32> {
    let tasks = load_tasks_jsonl(&input)?;
    let summary = run_batch(agent, tasks, concurrency, output.as_deref()).await?;

    if json_flag {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "{} Batch abgeschlossen: {}/{} erfolgreich ({} fehlgeschlagen), Ø {} ms",
            "✔".green(),
            summary.completed,
            summary.total,
            summary.failed,
            summary.avg_latency_ms
        );
        if let Some(p) = output {
            println!("  Trajektorien (JSONL): {}", p.display());
        }
    }
    Ok(if summary.failed == 0 { 0 } else { 1 })
}

pub async fn cmd_eval(
    agent: Arc<AgentLoop>,
    input: PathBuf,
    output: Option<PathBuf>,
    concurrency: usize,
    min_pass_rate: f64,
    json_flag: bool,
) -> Result<i32> {
    let tasks = load_tasks_jsonl(&input)?;
    let summary = run_batch(agent, tasks, concurrency, output.as_deref()).await?;
    let threshold = min_pass_rate.clamp(0.0, 1.0);
    let ok = summary.pass_rate + f64::EPSILON >= threshold && summary.failed == 0;

    if json_flag {
        println!(
            "{}",
            serde_json::json!({
                "ok": ok,
                "min_pass_rate": threshold,
                "summary": summary,
            })
        );
    } else {
        for rec in &summary.trajectories {
            let tag = match rec.passed {
                Some(true) => "PASS".green().to_string(),
                Some(false) => "FAIL".red().to_string(),
                None if rec.error.is_none() => "RUN".cyan().to_string(),
                None => "ERR".red().to_string(),
            };
            println!(
                "  [{tag}] {} ({} ms) — {}",
                rec.task_id,
                rec.latency_ms,
                rec.grader_detail.as_deref().unwrap_or("")
            );
        }
        println!(
            "Eval-Ergebnis: {}/{} bestanden ({:.1}%, Schwelle {:.1}%)",
            summary.passed,
            summary.graded.max(summary.total),
            summary.pass_rate * 100.0,
            threshold * 100.0
        );
    }
    Ok(if ok { 0 } else { 1 })
}
