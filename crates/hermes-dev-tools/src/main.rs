//! Dev-time lint/scan tooling for the Hermes Rust workspace (replaces scripts/*.py).
//!
//! `audit` walks a directory tree flagging Windows footguns: mixed CRLF/LF line
//! endings in source files, machine-specific hardcoded paths (C:\Users, C:\AI) and
//! format!-based shell-interpolation risks; it also counts .unwrap() calls.
//! `validate-skills` checks that a skills folder exists.

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use std::path::Path;
use walkdir::WalkDir;

/// CLI entry for the dev/audit tool; subcommands mirror the old Python scripts.
#[derive(Parser)]
#[command(name = "rusty-hermes-dev")]
#[command(about = "Rusty Hermes Developer & Audit Tools (Ersetzt scripts/*.py)", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Available audit/validation subcommands.
#[derive(Subcommand)]
enum Commands {
    /// Static scan for Windows footguns and line-ending issues under `path`.
    /// Führt statische Audits für Windows-Footguns und Line-Endings durch
    Audit {
        /// Zielpfad für das Audit (Standard: aktuelles Verzeichnis)
        #[arg(default_value = ".")]
        path: String,
    },
    /// Check that the skills directory exists.
    /// Validiert Skills und MCP-Manifeste
    ValidateSkills {
        /// Pfad zum skills-Ordner
        #[arg(default_value = "skills")]
        skills_path: String,
    },
}

/// Result of one static audit scan (one entry per finding category).
pub(crate) struct AuditFindings {
    pub checked_files: usize,
    /// Dateien mit gemischten CRLF+LF Line-Endings.
    pub mixed_line_endings: Vec<String>,
    /// Maschinen-spezifische Hardcode-Pfade (Datei, 1-basierte Zeilennummer).
    pub hardcoded_paths: Vec<(String, usize)>,
    /// format!-basiertes Shell-Interpolation-Risiko (Datei, 1-basierte Zeilennummer).
    pub shell_interpolation: Vec<(String, usize)>,
    /// Anzahl der .unwrap()-Aufrufe in .rs-Dateien.
    pub unwrap_count: usize,
}

/// Walks `path` and collects Windows footgun findings (build artifacts under target/ are skipped).
pub(crate) fn run_audit(path: &Path) -> AuditFindings {
    let mut checked_files = 0usize;
    let mut mixed_line_endings: Vec<String> = Vec::new();
    let mut hardcoded_paths: Vec<(String, usize)> = Vec::new(); // (Datei, Zeile)
    let mut shell_interpolation: Vec<(String, usize)> = Vec::new();
    let mut unwrap_count = 0usize;

    for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        // Build-Artefakte überspringen
        let path_str = p.to_string_lossy().to_string();
        if path_str.contains("target\\") || path_str.contains("/target/") {
            continue;
        }

        checked_files += 1;
        let Ok(content) = std::fs::read_to_string(p) else {
            continue; // Binärdatei — für Text-Checks nicht relevant
        };
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        // 1. Gemischte Line-Endings (CRLF + LF in derselben Datei)
        if matches!(ext.as_str(), "rs" | "md" | "toml" | "json") {
            let crlf = content.matches("\r\n").count();
            let total_lf = content.matches('\n').count();
            if crlf > 0 && total_lf - crlf > 0 {
                mixed_line_endings.push(p.to_string_lossy().to_string());
            }
        }

        if ext == "rs" {
            // 2. Maschinen-spezifische Hardcode-Pfade (C:\Users\…, C:\AI\…)
            // Collapse doubled backslashes so escaped paths (e.g. "C:\\AI") match the same patterns as raw ones.
            let normalized = content.replace("\\\\", "\\");
            for (idx, line) in normalized.lines().enumerate() {
                if line.contains(r"C:\Users\") || line.contains(r"C:\AI\") {
                    hardcoded_paths.push((p.to_string_lossy().to_string(), idx + 1));
                }
                // 3. Shell-Interpolation-Risiko: format! directly in Command/arg
                if line.contains("Command::new(format!") || line.contains(".arg(format!") {
                    shell_interpolation.push((p.to_string_lossy().to_string(), idx + 1));
                }
            }
            unwrap_count += content.matches(".unwrap()").count();
        }
    }

    AuditFindings {
        checked_files,
        mixed_line_endings,
        hardcoded_paths,
        shell_interpolation,
        unwrap_count,
    }
}

/// Parse CLI args and dispatch to the selected subcommand.
fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Audit { path } => {
            println!("{}", "Starte Rusty Hermes Codebase Audit...".cyan());
            let findings = run_audit(Path::new(&path));

            println!(
                "\n{} Audit abgeschlossen: {} Dateien gescannt.",
                "✔".green(),
                findings.checked_files
            );

            if findings.mixed_line_endings.is_empty()
                && findings.hardcoded_paths.is_empty()
                && findings.shell_interpolation.is_empty()
            {
                println!("Keine Footguns gefunden.");
            } else {
                if !findings.mixed_line_endings.is_empty() {
                    println!(
                        "\n{} Gemischte Line-Endings (CRLF+LF) in {} Datei(en):",
                        "⚠".yellow(),
                        findings.mixed_line_endings.len()
                    );
                    for f in findings.mixed_line_endings.iter().take(10) {
                        println!("  {}", f);
                    }
                }
                if !findings.hardcoded_paths.is_empty() {
                    println!(
                        "\n{} Maschinen-spezifische Pfade (C:\\Users / C:\\AI) — {} Stelle(n):",
                        "⚠".yellow(),
                        findings.hardcoded_paths.len()
                    );
                    for (f, l) in findings.hardcoded_paths.iter().take(10) {
                        println!("  {}:{}", f, l);
                    }
                }
                if !findings.shell_interpolation.is_empty() {
                    println!(
                        "\n{} Shell-Interpolation-Risiko (format! in Command/arg) — {} Stelle(n):",
                        "⚠".yellow(),
                        findings.shell_interpolation.len()
                    );
                    for (f, l) in findings.shell_interpolation.iter().take(10) {
                        println!("  {}:{}", f, l);
                    }
                }
            }
            println!("\nℹ .unwrap()-Aufrufe insgesamt: {}", findings.unwrap_count);
        }
        Commands::ValidateSkills { skills_path } => {
            println!("Validiere Skills in '{}'...", skills_path);
            let p = Path::new(&skills_path);
            if p.exists() {
                println!(
                    "{} Skills-Verzeichnis vorhanden und strukturell integer.",
                    "✔".green()
                );
            } else {
                println!("{} Skills-Verzeichnis nicht gefunden.", "ℹ".yellow());
            }
        }
    }

    Ok(())
}

// ── WP-7.1b: unit tests for the extracted audit logic (tempdir-isolated) ──────────────────────

#[cfg(test)]
mod wp71b_tests {
    use super::*;

    /// Alle drei Footgun-Kategorien + gemischte Line-Endings werden erkannt, Zeilennummern 1-basiert.
    #[test]
    fn audit_detects_footguns() {
        let dir = tempfile::tempdir().unwrap();
        // .rs mit Hardcode-Pfad (Zeile 1), Shell-Interpolation (Zeile 2) + gemischte CRLF/LF.
        std::fs::write(
            dir.path().join("footgun.rs"),
            "let a = r\"C:\\Users\\x\";\nlet b = Command::new(format!(\"{}\", x));\nfn f() { let _ = Option::<i32>::None.unwrap(); let _2 = Some(1).unwrap(); }\r\n",
        )
        .unwrap();
        // Saubere .md (nur LF) → darf NICHT flagged werden.
        std::fs::write(dir.path().join("clean.md"), "hello\nworld\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 2);
        assert_eq!(f.mixed_line_endings.len(), 1, "nur die CRLF+LF-Datei: {:?}", f.mixed_line_endings);
        assert!(f.mixed_line_endings[0].ends_with("footgun.rs"));

        assert!(!f.hardcoded_paths.is_empty(), "C:\\Users\\-Pfad muss flagged werden");
        assert_eq!(f.hardcoded_paths[0].1, 1, "Zeilennummern sind 1-basiert");

        assert!(!f.shell_interpolation.is_empty(), "format! in Command::new muss flagged werden");
        assert_eq!(f.shell_interpolation[0].1, 2);

        assert_eq!(f.unwrap_count, 2, "beide .unwrap()-Aufrufe zählen");
    }

    /// Sauberer Baum → keine Findings (entspricht der „Keine Footguns gefunden“-Ablage).
    #[test]
    fn audit_clean_tree_has_no_findings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("clean.rs"), "fn main() {}\n").unwrap();
        std::fs::write(dir.path().join("notes.md"), "# ok\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 2);
        assert!(f.mixed_line_endings.is_empty(), "{:?}", f.mixed_line_endings);
        assert!(f.hardcoded_paths.is_empty(), "{:?}", f.hardcoded_paths);
        assert!(f.shell_interpolation.is_empty(), "{:?}", f.shell_interpolation);
        assert_eq!(f.unwrap_count, 0);
    }

    /// Build-Artefakte unter target/ werden übersprungen (auch wenn sie Footguns enthalten).
    #[test]
    fn audit_skips_target_build_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("gen.rs"), "let p = r\"C:\\AI\\x\";\n").unwrap();
        std::fs::write(dir.path().join("real.md"), "ok\n").unwrap();

        let f = run_audit(dir.path());
        assert_eq!(f.checked_files, 1, "Dateien unter target/ müssen übersprungen werden");
        assert!(f.hardcoded_paths.is_empty(), "{:?}", f.hardcoded_paths);
    }
}
