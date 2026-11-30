//! CLI-Kommandos `hermes batch` und `hermes eval` (Batch-Trajektorien & Grading-Harness).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;
use colored::*;
use hermes_agent::AgentLoop;
use hermes_agent::eval_batch::{load_tasks_jsonl, run_batch};
use hermes_agent::rl_env::{
    compress_trajectory, inspect_trajectories, list_builtin_envs, load_trajectories_jsonl,
    run_rl_rollout,
};

#[derive(Subcommand, Clone, Debug)]
pub enum RlAction {
    /// Listet alle eingebauten RL-Umgebungen auf
    List {
        /// Ausgabe als JSON
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Führt Episoden in einer RL-Umgebung aus und schreibt ShareGPT-Trajektorien (JSONL)
    Run {
        /// Name der RL-Umgebung (terminal-bench | code-patch | web-research | tool-use)
        env: String,
        /// Maximale Anzahl Aufgaben aus der Umgebung
        #[arg(long, default_value_t = 3)]
        max_tasks: usize,
        /// Ausgabeverzeichnis für completed.jsonl / failed.jsonl
        #[arg(short = 'o', long)]
        output_dir: Option<PathBuf>,
        /// Ausgabe als JSON
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Komprimiert ShareGPT-Trajektorien auf ein Zeichenbudget (hält Tool-Call/Response-Paare atomar)
    Compress {
        /// Eingabe-JSONL-Datei
        input: PathBuf,
        /// Ziel-JSONL-Datei
        #[arg(short = 'o', long)]
        output: PathBuf,
        /// Maximales Zeichenbudget pro Trajektorie
        #[arg(long, default_value_t = 4000)]
        max_chars: usize,
        /// Ausgabe als JSON
        #[arg(long = "json")]
        json_flag: bool,
    },
    /// Inspiziert JSONL-Trajektorien oder ein Ausgabeverzeichnis (Statistik + fehlerhafte Zeilen)
    Inspect {
        /// Datei (.jsonl) oder Verzeichnis
        input: PathBuf,
        /// Ausgabe als JSON
        #[arg(long = "json")]
        json_flag: bool,
    },
}

pub async fn cmd_rl(agent: Option<Arc<AgentLoop>>, action: RlAction) -> Result<i32> {
    match action {
        RlAction::List { json_flag } => {
            let envs = list_builtin_envs();
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&envs)?);
            } else {
                for env in &envs {
                    println!(
                        "  {} ({} Tasks, Verifier: {}) — {}",
                        env.name.cyan(),
                        env.task_count,
                        env.verifier,
                        env.description
                    );
                }
            }
            Ok(0)
        }
        RlAction::Run {
            env,
            max_tasks,
            output_dir,
            json_flag,
        } => {
            let ag = agent.ok_or_else(|| anyhow::anyhow!("AgentLoop nicht initialisiert"))?;
            let sum = run_rl_rollout(ag, &env, max_tasks, output_dir.as_deref()).await?;
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&sum)?);
            } else {
                println!(
                    "{} RL-Rollout '{}': {}/{} bestanden (Ø Reward {:.2})",
                    "✔".green(),
                    sum.env_name,
                    sum.passed,
                    sum.total,
                    sum.avg_reward
                );
            }
            Ok(if sum.failed == 0 { 0 } else { 1 })
        }
        RlAction::Compress {
            input,
            output,
            max_chars,
            json_flag,
        } => {
            let (samples, malformed) = load_trajectories_jsonl(&input)?;
            let mut out_lines = Vec::with_capacity(samples.len());
            for s in &samples {
                let comp = compress_trajectory(s, max_chars);
                out_lines.push(serde_json::to_string(&comp)?);
            }
            if let Some(p) = output.parent()
                && !p.as_os_str().is_empty()
            {
                fs::create_dir_all(p)?;
            }
            let payload = if out_lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", out_lines.join("\n"))
            };
            fs::write(&output, payload)?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "compressed": samples.len(),
                        "malformed_skipped": malformed,
                        "output": output,
                    })
                );
            } else {
                println!(
                    "{} {} Trajektorien komprimiert nach {} ({} fehlerhafte Zeilen übersprungen)",
                    "✔".green(),
                    samples.len(),
                    output.display(),
                    malformed
                );
            }
            Ok(0)
        }
        RlAction::Inspect { input, json_flag } => {
            let sum = inspect_trajectories(&input)?;
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&sum)?);
            } else {
                println!(
                    "RL-Trajektorien: total={}, passed={}, failed={}, malformed={}, Ø Reward={:.2}, Ø Turns={:.1}",
                    sum.total,
                    sum.passed,
                    sum.failed,
                    sum.malformed_lines,
                    sum.avg_reward,
                    sum.avg_turns
                );
            }
            Ok(0)
        }
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_agent::rl_env::{ShareGptTurn, TrajectorySample, append_trajectory_jsonl};

    #[tokio::test]
    async fn cmd_rl_list_compress_and_inspect_roundtrip() {
        assert_eq!(cmd_rl(None, RlAction::List { json_flag: true }).await.unwrap(), 0);

        let dir = std::env::temp_dir().join(format!("cli_rl_test_{}", uuid::Uuid::new_v4().simple()));
        let sample = TrajectorySample {
            id: "r1".into(),
            env_name: "tool-use".into(),
            task_id: "tu-1".into(),
            conversations: vec![
                ShareGptTurn { from: "system".into(), value: "Sys".into() },
                ShareGptTurn { from: "human".into(), value: "Do tool".into() },
                ShareGptTurn { from: "gpt".into(), value: "Middle noise".repeat(30) },
                ShareGptTurn { from: "gpt".into(), value: "Done".into() },
            ],
            reward: 1.0,
            passed: true,
            metadata: serde_json::json!({}),
            timestamp: "2026-11-30T12:00:00Z".into(),
        };
        let in_file = append_trajectory_jsonl(&dir, &sample).unwrap();
        let out_file = dir.join("compressed.jsonl");
        assert_eq!(
            cmd_rl(
                None,
                RlAction::Compress {
                    input: in_file,
                    output: out_file.clone(),
                    max_chars: 120,
                    json_flag: true,
                },
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(
            cmd_rl(
                None,
                RlAction::Inspect {
                    input: out_file,
                    json_flag: true,
                },
            )
            .await
            .unwrap(),
            0
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
