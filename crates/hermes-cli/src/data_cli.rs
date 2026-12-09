//! WP-6.3 — Data-/Management-CLI: 14 subcommands ported from the upstream Python CLI
//! (`backup`, `checkpoints`, `import`, `bundles`, `curator`, `pets`, `journey`,
//! `computer-use`, `connectors`, `insights`, `usage`, `monitoring`, `vault`, `verify`).
//!
//! Design rules (WP-6.3, same as WP-6.1/6.2):
//! * Every subcommand either wraps a real fork backend (StateDb, SkillsStore/Curator,
//!   ConnectorRegistry, config CRUD, gateway REST) or is an HONEST seam: it prints why the
//!   capability is not available in the Rust fork and exits non-zero. No fake success (G1).
//! * Upstream subaction names/flags are preserved; help strings are German.
//! * Fork-specific backends differ from upstream where documented inline (e.g. `checkpoints`
//!   manages StateDb message-history checkpoints, not the file-based /rollback store).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::*;
use hermes_state::StateDb;
use serde_json::{json, Value};

// ─────────────────────────────── shared helpers ──────────────────────────────

/// HERMES_HOME-Auflösung (identisch zu `ops_cli::hermes_home`).
fn home_root() -> PathBuf {
    crate::ops_cli::hermes_home()
}

/// State-Root-Auflösung (profil-aware, identisch zu `ops_cli::state_root`).
fn state_root() -> PathBuf {
    crate::ops_cli::state_root()
}

/// Interaktive Bestätigung `[y/N]` von stdin. EOF/Ctrl-C → false (kein TTY-Blocking).
fn confirm(prompt: &str) -> bool {
    print!("{prompt} [y/N]: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) => false, // EOF (z. B. stdin_null in Golden-Tests) → Abbruch
        Ok(_) => line.trim().to_lowercase() == "y" || line.trim().to_lowercase() == "yes",
        Err(_) => false,
    }
}

/// Relatives Alter aus Unix-Sekunden (Parität zu upstream `_fmt_age`).
fn fmt_age(ts: f64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let age = now - ts;
    if age < 0.0 {
        return "now".to_string();
    }
    if age < 60.0 {
        format!("{}s ago", age as i64)
    } else if age < 3600.0 {
        format!("{}m ago", (age / 60.0) as i64)
    } else if age < 86400.0 {
        format!("{}h ago", (age / 3600.0) as i64)
    } else {
        format!("{}d ago", (age / 86400.0) as i64)
    }
}

/// Unix-Sekunden "jetzt".
fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Ehrliche Seam-Meldung (G1): Grund + Exit-Code 1.
fn seam_error(capability: &str, reason: &str) -> i32 {
    eprintln!(
        "✗ {} — nicht verfügbar in der Rust-Fork: {}",
        capability.bold(),
        reason
    );
    1
}

// ─────────────────────────────── backup / import ─────────────────────────────

/// Verzeichnisse, die ein Backup überspringt (Parität zu upstream `_EXCLUDED_DIRS`,
/// auf den Fork-Layout zugeschnitten).
const BACKUP_EXCLUDED_DIRS: &[&str] = &[
    ".git", "node_modules", "__pycache__", ".venv", "venv", "browser_profiles", "target",
    ".worktrees",
];

/// Dateien, die ein Backup überspringt (PID-Dateien, Locks, frühere Backups).
fn backup_excluded_file(name: &str) -> bool {
    matches!(name, "gateway.pid" | "cron.pid" | ".backup.lock") || name.starts_with("hermes-backup-")
}

/// Rekursiver Datei-Sammeler mit Ausschlüssen. `quick` = nur Root-Ebene-Kritikdateien.
fn collect_backup_files(root: &Path, quick: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    fn walk(dir: &Path, _root: &Path, quick: bool, depth: usize, out: &mut Vec<PathBuf>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if quick && depth > 0 {
                continue; // Quick-Snapshot: nur Root-Ebene (kritische State-Dateien)
            }
            if path.is_dir() {
                // Versteckte Verzeichnisse (`.git`, `.cache`, …) und Laufzeit-Verzeichnisse überspringen.
                if BACKUP_EXCLUDED_DIRS.contains(&name.as_str()) || name.starts_with('.') {
                    continue;
                }
                walk(&path, _root, quick, depth + 1, out);
            } else if path.is_file() {
                if backup_excluded_file(&name) {
                    continue;
                }
                // Quick-Modus: nur die kritischen State-/Auth-Dateien.
                if quick && !matches!(
                    name.as_str(),
                    "hermes.db" | "hermes.db-wal" | "hermes.db-shm" | "connectors.json" | "auth.json"
                        | "config.yaml" | "MEMORY.md" | "SOUL.md"
                ) {
                    continue;
                }
                out.push(path);
            }
        }
    }
    walk(root, root, quick, 0, &mut out);
    out.sort();
    out
}

/// `hermes backup` — zippt State-Root (+ Auth-Home) nach `<home>/hermes-backup-<ts>.zip`.
pub fn cmd_backup(output: Option<String>, quick: bool, label: Option<String>, keep: u32) -> Result<i32> {
    let state = state_root();
    let home = home_root();

    // Sektionen: State-Root immer; Auth-Home nur, wenn es ein anderes Verzeichnis ist.
    let same = state.to_string_lossy().eq_ignore_ascii_case(&home.to_string_lossy());
    let sections: Vec<(&str, PathBuf)> = if same {
        vec![("state", state.clone())]
    } else {
        vec![("state", state.clone()), ("home", home.clone())]
    };

    let mut files: Vec<(String, PathBuf)> = Vec::new(); // (arcname, abs_path)
    for (prefix, root) in &sections {
        for f in collect_backup_files(root, quick) {
            let rel = f.strip_prefix(root).unwrap_or(&f);
            // Zip-Arcnames immer mit Slash-Separatoren (Windows-Kompatibilität).
            let arcname = format!("{}/{}", prefix, rel.to_string_lossy().replace('\\', "/"));
            files.push((arcname, f));
        }
    }

    // Ausgabepfad (Parität: ~/hermes-backup-<timestamp>.zip; --label nur mit --quick).
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let mut fname = format!("hermes-backup-{ts}.zip");
    if quick
        && let Some(l) = label.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            fname = format!("hermes-backup-{ts}-{l}.zip");
        }
    let out_path = match output {
        Some(p) => PathBuf::from(p),
        None => home.join(fname),
    };
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("could not create {}", parent.display()))?;
    }

    // Zip schreiben (Deflate, wie hermes-pm).
    let tmp_path = out_path.with_extension("zip.part");
    {
        let file = std::fs::File::create(&tmp_path)
            .with_context(|| format!("could not create {}", tmp_path.display()))?;
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (arcname, path) in &files {
            zip.start_file(arcname.clone(), options)
                .with_context(|| format!("zip entry {}", arcname))?;
            let mut src = std::fs::File::open(path).with_context(|| format!("read {}", path.display()))?;
            std::io::copy(&mut src, &mut zip)?;
        }
        zip.finish()?;
    }
    std::fs::rename(&tmp_path, &out_path)
        .with_context(|| format!("publish backup {}", out_path.display()))?;

    let size = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "{} {} — {} file(s), {} bytes{}",
        "✔".green(),
        "Backup created:".bold(),
        files.len(),
        size,
        if quick { " (quick snapshot)".dimmed().to_string() } else { String::new() }
    );
    println!("  {}", out_path.display().to_string().cyan());

    // Retention: nach vollem Backup ältere hermes-backup-*.zip über N hinaus löschen.
    if keep > 0 && !quick {
        let dir = out_path.parent().unwrap_or(Path::new("."));
        let mut existing: Vec<(PathBuf, std::time::SystemTime)> = dir
            .read_dir()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("hermes-backup-")
                    && e.path().extension().map(|x| x == "zip").unwrap_or(false)
            })
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                Some((e.path(), m.modified().ok()?))
            })
            .collect();
        existing.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
        for (p, _) in existing.into_iter().skip(keep as usize) {
            if let Err(e) = std::fs::remove_file(&p) {
                eprintln!("  {} altes Backup konnte nicht gelöscht werden: {} — {}", "⚠".yellow(), p.display(), e);
            } else {
                println!("  {} removed old backup: {}", "·".dimmed(), p.file_name().unwrap_or_default().to_string_lossy());
            }
        }
    }
    Ok(0)
}

const MAX_IMPORT_ENTRIES: usize = 50_000;
const MAX_IMPORT_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_IMPORT_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn ensure_no_symlinks_under_root(root: &Path, rel_path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "Import-Zielwurzel ist ein Symlink (blockiert): {}",
            root.display()
        );
    }
    let mut cur = root.to_path_buf();
    for comp in rel_path.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            anyhow::bail!(
                "Import-Zielpfad enthält einen Symlink (blockiert): {}",
                cur.display()
            );
        }
    }
    Ok(())
}

/// `hermes import <zipfile>` — stellt ein Fork-Backup wieder her (state/ + home/-Prefixe).
pub fn cmd_import(zipfile: &Path, force: bool) -> Result<i32> {
    import_zip_with_limits(
        zipfile,
        force,
        MAX_IMPORT_ENTRIES,
        MAX_IMPORT_FILE_BYTES,
        MAX_IMPORT_TOTAL_BYTES,
    )
}

fn import_zip_with_limits(
    zipfile: &Path,
    force: bool,
    max_entries: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> Result<i32> {
    if !zipfile.is_file() {
        eprintln!("✗ Backup-Datei nicht gefunden: {}", zipfile.display());
        return Ok(1);
    }
    let file = std::fs::File::open(zipfile).with_context(|| format!("could not open {}", zipfile.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| "not a valid zip archive".to_string())?;

    if archive.len() > max_entries {
        anyhow::bail!(
            "Import-Archiv enthält zu viele Einträge ({} > Limit {})",
            archive.len(),
            max_entries
        );
    }

    let state = state_root();
    let home = home_root();
    let same = state.to_string_lossy().eq_ignore_ascii_case(&home.to_string_lossy());

    let mut restored = 0usize;
    let mut skipped = 0usize;
    let mut total_extracted_bytes: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let arcname = entry.name()?.to_string();
        if entry.is_symlink() {
            anyhow::bail!("Symlink-Eintrag im Backup-Archiv blockiert: {}", arcname);
        }
        // Zip-Slip-Schutz: enclosed_name() blockt abs., `..`, Backslashes & Null-Bytes; ':' blockt Drive-Relative.
        let Some(enclosed) = entry.enclosed_name() else {
            eprintln!("  {} unvertrauter Pfad übersprungen: {}", "⚠".yellow(), arcname);
            continue;
        };
        if arcname.contains(':') {
            eprintln!("  {} unvertrauter Pfad übersprungen: {}", "⚠".yellow(), arcname);
            continue;
        }
        let mut comps = enclosed.components();
        let Some(first) = comps.next() else { continue };
        let prefix = first.as_os_str().to_string_lossy();
        let rel_path: std::path::PathBuf = comps.collect();
        if rel_path.as_os_str().is_empty() || !entry.is_file() {
            continue;
        }
        let root = match prefix.as_ref() {
            "state" => &state,
            "home" if !same => &home,
            _ => continue, // unbekannte Sektion (fremdes Backup-Format) → überspringen
        };
        ensure_no_symlinks_under_root(root, &rel_path)?;
        let dest = root.join(&rel_path);
        if std::fs::symlink_metadata(&dest).is_ok() && !force {
            skipped += 1;
            continue;
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        use std::io::Read as _;
        let remaining_total = max_total_bytes.saturating_sub(total_extracted_bytes);
        let read_cap = max_file_bytes.min(remaining_total);
        let mut limited = entry.take(read_cap.saturating_add(1));
        let mut out_file = std::fs::File::create(&dest)?;
        let copied = std::io::copy(&mut limited, &mut out_file)?;
        if copied > max_file_bytes {
            drop(out_file);
            let _ = std::fs::remove_file(&dest);
            anyhow::bail!("Import-Eintrag '{}' überschreitet 512 MiB-Limit", arcname);
        }
        if total_extracted_bytes.saturating_add(copied) > max_total_bytes {
            drop(out_file);
            let _ = std::fs::remove_file(&dest);
            anyhow::bail!(
                "Import-Archiv überschreitet kumulatives Extraktionslimit ({} Bytes)",
                max_total_bytes
            );
        }
        total_extracted_bytes += copied;
        restored += 1;
    }

    println!(
        "{} {} file(s) restored into {}{}",
        "✔".green(),
        restored,
        state.display().to_string().cyan(),
        if same { String::new() } else { format!(" + {}", home.display()) }
    );
    if skipped > 0 {
        println!(
            "  {} file(s) already present — skipped (use --force to overwrite)",
            skipped
        );
    }
    Ok(0)
}

// ─────────────────────────────── checkpoints ─────────────────────────────────

/// `hermes checkpoints` — Message-History-Checkpoints der StateDb.
///
/// Fork-Semantik (dokumentierte Abweichung): Upstream verwaltet hier den dateibasierten
/// /rollback-Store (git shadow repos). Der Rust-Fork hat keinen solchen Store; die
/// Checkpoint-Infrastruktur lebt in der StateDb (`checkpoints`-Tabelle, Phase 2.3).
/// `status`/`list`/`create`/`rewind`/`prune`/`clear` arbeiten daher auf echten DB-Daten;
/// `clear-legacy` meldet ehrlich, dass es keine Legacy-Archive gibt (es gab keinen v1-Store).
#[derive(Subcommand)]
pub enum CheckpointAction {
    /// Gesamtstatus: alle Checkpoints aller Sessions
    Status {
        /// Max. gezeigte Zeilen (Default 50)
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Alias für status; optional auf eine Session beschränken
    List {
        /// Nur Checkpoints dieser Session-ID
        session: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Checkpoint für den aktuellen Stand einer Session anlegen (Fork-Erweiterung)
    Create {
        /// Session-ID des Checkpoints
        session: String,
        /// Optionales Label
        #[arg(long)]
        label: Option<String>,
    },
    /// Auf einen Checkpoint zurückdrehen (deaktiviert spätere Messages weich)
    Rewind {
        /// Checkpoint-ID (aus `checkpoints list`)
        checkpoint_id: i64,
    },
    /// Checkpoints älter als N Tage löschen (Default 7, wie upstream)
    Prune {
        #[arg(long, default_value_t = 7)]
        retention_days: u32,
        /// Bestätigung überspringen
        #[arg(short, long)]
        force: bool,
    },
    /// ALLE Checkpoints löschen (gesamter /rollback-Verlauf)
    Clear {
        /// Bestätigung überspringen
        #[arg(short, long)]
        force: bool,
    },
    /// Legacy-Archive aus der v1-Migration löschen (Fork: existieren nicht)
    ClearLegacy,
}

fn print_checkpoints(db: &StateDb, session_id: Option<&str>, limit: usize) -> Result<()> {
    let mut rows: Vec<hermes_state::Checkpoint> = Vec::new();
    if let Some(sid) = session_id {
        rows = db.list_checkpoints(sid)?;
    } else {
        for s in db.list_sessions()? {
            rows.extend(db.list_checkpoints(&s.id)?);
        }
        rows.sort_by(|a, b| b.created_at.partial_cmp(&a.created_at).unwrap_or(std::cmp::Ordering::Equal));
    }
    if rows.is_empty() {
        println!("No checkpoints found.");
        return Ok(());
    }
    println!(
        "{:<8} {:<24} {:<16} {:>9}  {}",
        "ID".bold(), "SESSION".bold(), "LABEL".bold(), "MESSAGES".bold(), "CREATED".bold()
    );
    for c in rows.into_iter().take(limit) {
        println!(
            "{:<8} {:<24.24} {:<16.16} {:>9}  {}",
            c.id,
            c.session_id,
            c.label.clone().unwrap_or_else(|| "—".into()),
            c.message_count,
            fmt_age(c.created_at)
        );
    }
    Ok(())
}

pub fn cmd_checkpoints(db: &StateDb, action: CheckpointAction) -> Result<i32> {
    match action {
        CheckpointAction::Status { limit } => {
            print_checkpoints(db, None, limit)?;
            Ok(0)
        }
        CheckpointAction::List { session, limit } => {
            print_checkpoints(db, session.as_deref(), limit)?;
            Ok(0)
        }
        CheckpointAction::Create { session, label } => {
            // Cap 50 pro Session (älteste werden automatisch verdrängt).
            // FK-Parität: ein Checkpoint braucht eine existierende Session — fehlt sie,
            // wird sie angelegt (source=cli), statt mit rohem FK-Fehler zu enden.
            let exists = db.list_sessions()?.iter().any(|s| s.id == session);
            if !exists {
                db.create_session(&session, "cli", None)?;
            }
            let id = db.create_checkpoint(&session, label.as_deref(), 50)?;
            println!(
                "{} checkpoint #{} created for session {}{}",
                "✔".green(),
                id,
                session.bold(),
                label.map(|l| format!(" (label: {l})")).unwrap_or_default()
            );
            Ok(0)
        }
        CheckpointAction::Rewind { checkpoint_id } => match db.rewind_to_checkpoint(checkpoint_id) {
            Ok(n) => {
                println!(
                    "{} rewound to checkpoint #{checkpoint_id} — {} message(s) deactivated.",
                    "✔".green(),
                    n
                );
                Ok(0)
            }
            Err(_) => {
                eprintln!("✗ Checkpoint #{checkpoint_id} nicht gefunden.");
                Ok(1)
            }
        },
        CheckpointAction::Prune { retention_days, force } => {
            let cutoff = now_secs() - (retention_days as f64 * 86400.0);
            if !force && !confirm(&format!(
                "Delete all checkpoints older than {retention_days} days?"
            )) {
                println!("Abgebrochen.");
                return Ok(1);
            }
            let deleted = db.delete_checkpoints_older_than(cutoff)?;
            println!(
                "{} pruned {} checkpoint(s) older than {} day(s).",
                "✔".green(),
                deleted,
                retention_days
            );
            Ok(0)
        }
        CheckpointAction::Clear { force } => {
            if !force && !confirm("Delete ALL checkpoints (every session)?") {
                println!("Abgebrochen.");
                return Ok(1);
            }
            let deleted = db.clear_all_checkpoints()?;
            println!("{} cleared {} checkpoint(s).", "✔".green(), deleted);
            Ok(0)
        }
        CheckpointAction::ClearLegacy => {
            // Ehrlich: Der Fork hatte nie einen v1-Datei-Store, also gibt es nichts zu löschen.
            // (Upstream druckt exakt diese Meldung, wenn keine Legacy-Archive existieren.)
            println!("No legacy archives to clear.");
            Ok(0)
        }
    }
}

// ─────────────────────────────── bundles ─────────────────────────────────────

/// `hermes bundles` — Skill-Bundles als JSON-Dateien unter `<state_root>/skill-bundles/`.
///
/// Fork-Semantik (dokumentierte Abweichung): Upstream speichert YAML unter
/// `<HERMES_HOME>/skill-bundles/`; der Fork hat kein yaml-Crate und nutzt JSON mit demselben
/// Feldsatz (`name`, `skills[]`, `description?`, `instruction?`) im State-Root.
#[derive(Subcommand)]
pub enum BundleAction {
    /// Installierte Skill-Bundles auflisten
    List,
    /// Inhalt eines Bundles anzeigen
    Show {
        /// Bundle-Name (oder Slug)
        name: String,
    },
    /// Neues Skill-Bundle anlegen
    Create {
        /// Bundle-Name (wird zum /Slash-Kommando)
        name: String,
        /// Enthaltene Skills (wiederholbar)
        #[arg(short = 's', long)]
        skill: Vec<String>,
        /// Beschreibung für `bundles list` und /help
        #[arg(short, long)]
        description: Option<String>,
        /// Zusätzliche Anleitung vor dem Skill-Inhalt
        #[arg(short, long)]
        instruction: Option<String>,
        /// Vorhandenes Bundle mit gleichem Namen überschreiben
        #[arg(short, long)]
        force: bool,
    },
    /// Skill-Bundle löschen
    Delete {
        /// Bundle-Name (oder Slug)
        name: String,
    },
    /// Bundles-Verzeichnis neu scannen und melden
    Reload,
}

/// Upstream `_slugify`: Kleinschreibung, Nicht-Alphanumerik → Bindestrich.
fn bundle_slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn bundles_dir() -> PathBuf {
    if let Ok(p) = std::env::var("HERMES_BUNDLES_DIR") {
        return PathBuf::from(p);
    }
    state_root().join("skill-bundles")
}

#[derive(serde::Deserialize, serde::Serialize)]
struct BundleFile {
    name: String,
    skills: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    instruction: String,
}

fn scan_bundles() -> Result<Vec<(PathBuf, BundleFile)>> {
    let dir = bundles_dir();
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(&dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") || !p.is_file() {
            continue;
        }
        match std::fs::read_to_string(&p).ok().and_then(|raw| serde_json::from_str::<BundleFile>(&raw).ok()) {
            Some(b) => out.push((p, b)),
            None => eprintln!("  {} Bundle konnte nicht gelesen werden: {}", "⚠".yellow(), p.display()),
        }
    }
    out.sort_by(|a, b| a.1.name.cmp(&b.1.name));
    Ok(out)
}

fn find_bundle(name: &str) -> Option<(PathBuf, BundleFile)> {
    let slug = bundle_slug(name);
    scan_bundles().ok()?.into_iter().find(|(_, b)| {
        b.name.eq_ignore_ascii_case(name) || bundle_slug(&b.name) == slug
    })
}

pub fn cmd_bundles(action: BundleAction) -> Result<i32> {
    match action {
        BundleAction::List => {
            let bundles = scan_bundles()?;
            if bundles.is_empty() {
                println!("No bundles installed yet. Create one with:\n  hermes bundles create <name> --skill skill1 --skill skill2");
                println!("Bundles directory: {}", bundles_dir().display());
                return Ok(0);
            }
            println!(
                "{:<16} {:<24} {:>7}  {}",
                "COMMAND".bold(), "NAME".bold(), "SKILLS".bold(), "DESCRIPTION".bold()
            );
            for (_, b) in &bundles {
                let slug = bundle_slug(&b.name);
                println!(
                    "{:<16} {:<24.24} {:>7}  {}",
                    format!("/{slug}"),
                    b.name,
                    b.skills.len(),
                    if b.description.is_empty() { "—".into() } else { b.description.clone() }
                );
            }
            println!("\nBundles directory: {}", bundles_dir().display());
            Ok(0)
        }
        BundleAction::Show { name } => match find_bundle(&name) {
            Some((path, b)) => {
                let slug = bundle_slug(&b.name);
                println!("//{}  {}", slug.cyan(), b.name.bold());
                if !b.description.is_empty() {
                    println!("  {}", b.description);
                }
                println!("  File: {}", path.display());
                println!("  Skills ({}):", b.skills.len());
                for s in &b.skills {
                    println!("    - {s}");
                }
                if !b.instruction.is_empty() {
                    println!("  Instruction:\n    {}", b.instruction);
                }
                Ok(0)
            }
            None => {
                eprintln!("✗ Bundle '{name}' nicht gefunden.");
                Ok(1)
            }
        },
        BundleAction::Create { name, skill, description, instruction, force } => {
            let skills: Vec<String> = skill.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if skills.is_empty() {
                eprintln!("✗ Ein Bundle muss mindestens ein Skill referenzieren (--skill).");
                return Ok(1);
            }
            let slug = bundle_slug(&name);
            if slug.is_empty() {
                eprintln!("✗ Bundle-Name '{name}' ergibt einen leeren Slug.");
                return Ok(1);
            }
            let dir = bundles_dir();
            std::fs::create_dir_all(&dir)?;
            let path = dir.join(format!("{slug}.json"));
            if path.exists() && !force {
                eprintln!("✗ Bundle existiert bereits unter {}\n  Mit --force überschreiben.", path.display());
                return Ok(1);
            }
            let b = BundleFile {
                name: name.trim().to_string(),
                skills,
                description: description.unwrap_or_default(),
                instruction: instruction.unwrap_or_default(),
            };
            std::fs::write(&path, serde_json::to_string_pretty(&b)?)?;
            println!("{} {}", "Created bundle:".green().bold(), path.display());
            println!("  Invoke with: /{slug} (loads {} skill(s))", b.skills.len());
            Ok(0)
        }
        BundleAction::Delete { name } => match find_bundle(&name) {
            Some((path, _)) => {
                std::fs::remove_file(&path)?;
                println!("{} {}", "Deleted bundle:".green().bold(), path.display());
                Ok(0)
            }
            None => {
                eprintln!("✗ Kein Bundle namens '{name}' gefunden.");
                Ok(1)
            }
        },
        BundleAction::Reload => {
            let bundles = scan_bundles()?;
            println!(
                "{} {} bundle(s) loaded from {}",
                "✔".green(),
                bundles.len(),
                bundles_dir().display()
            );
            Ok(0)
        }
    }
}

// ─────────────────────────────── curator ─────────────────────────────────────

/// `hermes curator` — Skill-Lebenszyklus (WP-4.1 Backend: hermes-skills Curator + SkillsStore).
///
/// Fork-Semantik: Der Review-Pass ist deterministisch (kein LLM-Merge); Usage-Telemetrie
/// beschränkt sich auf den `usage`-Zähler des Stores. Ledger/Adopt/Pin/Backup/Rollback
/// existieren im Fork nicht → ehrliche Seams (G1).
#[derive(Subcommand)]
pub enum CuratorAction {
    /// Status + Skill-Statistik anzeigen
    Status,
    /// Usage-Telemetrie aller Skills (mit Provenance)
    Usage {
        /// Sortierung: activity | recent | name (Default: activity)
        #[arg(long, default_value = "activity")]
        sort: String,
        /// Nur Skills dieser Herkunft (agent|bundled|hub|external)
        #[arg(long)]
        provenance: Option<String>,
        /// Volles Report als JSON statt Tabelle
        #[arg(long)]
        json_flag: bool,
    },
    /// Curator-Review jetzt ausführen
    Run {
        /// Nur melden — keine Zustandsänderungen
        #[arg(long)]
        dry_run: bool,
    },
    /// Curator pausieren (bis resume)
    Pause,
    /// Pausierten Curator fortsetzen
    Resume,
    /// Skill manuell archivieren
    Archive {
        /// Skill-Name
        skill: String,
    },
    /// Archivierten Skill wiederherstellen
    Restore {
        /// Skill-Name
        skill: String,
    },
    /// Archivierte Skills auflisten
    ListArchived,
    /// Bulk-Archivierung inaktiver Skills (idle >= N Tage)
    Prune {
        /// Idle-Schwelle in Tagen (Default 30)
        #[arg(long)]
        days: Option<u32>,
        /// Bestätigung überspringen
        #[arg(short, long)]
        yes: bool,
        /// Nur anzeigen — nichts ändern
        #[arg(long)]
        dry_run: bool,
    },
    // ── Ehrliche Seams (Fork-Backend fehlt) ────────────────────────────────
    /// Skill pinnen (Fork: kein skill_usage-Ledger)
    Pin { skill: String },
    /// Skill entpinnen (Fork: kein skill_usage-Ledger)
    Unpin { skill: String },
    /// Nicht verwaltete Skills auflisten (Fork: kein Provenance-Marker)
    ListUnmanaged,
    /// Skills in die Curator-Verwaltung übernehmen (Fork: kein Ledger)
    Adopt {
        #[arg(long)]
        all_unmanaged: bool,
    },
    /// Audit-Ledger anzeigen (Fork: existiert nicht)
    Ledger,
    /// Archivierte Skills endgültig löschen (Fork: `prune` deckt GC ab)
    Purge {
        #[arg(long)]
        days: Option<u32>,
    },
    /// Manueller Skills-Tree-Snapshot (Fork: kein curator_backup)
    BackupCmd,
    /// Rollback aus Snapshot/Ledger (Fork: kein curator_backup)
    Rollback {
        #[arg(long)]
        list: bool,
    },
}

/// Skills-Verzeichnis auflösen — identisch zur Gateway-Auflösung (WP-4.1):
/// `<RUSTY_HERMES_HOME oder %LOCALAPPDATA%\rusty-hermes>/skills`.
fn curator_skills_dir() -> PathBuf {
    home_root().join("skills")
}

pub fn cmd_curator(action: CuratorAction) -> Result<i32> {
    let dir = curator_skills_dir();
    match action {
        CuratorAction::Status => {
            let curator = hermes_skills::Curator::new(dir.clone());
            let st = curator.get_status();
            let status_line = if st.paused { "PAUSED" } else { "ENABLED" };
            println!("curator: {status_line}");
            println!("  runs:           {}", st.run_count);
            println!(
                "  last run:       {}",
                st.last_run_at.map(|t| fmt_age(t.timestamp() as f64)).unwrap_or_else(|| "never".into())
            );
            println!("  last summary:   {}", st.last_run_summary.as_deref().unwrap_or("(none)"));

            let store = hermes_skills::SkillsStore::new(dir.clone());
            let skills = store.list_skills()?;
            if skills.is_empty() {
                println!("\nno curator-managed skills");
                return Ok(0);
            }
            let archived_dir = dir.join(".archive");
            let archived = archived_dir
                .read_dir()
                .map(|d| d.filter_map(|e| e.ok()).count())
                .unwrap_or(0);
            println!(
                "\ncurator-managed skills: {} total  (active={}  archived={})",
                skills.len(),
                skills.len(),
                archived
            );
            println!("{:<40} {:>6}  {}", "SKILL".bold(), "USE".bold(), "DESCRIPTION".bold());
            for s in &skills {
                println!(
                    "{:<40.40} {:>6}  {}",
                    s.name,
                    s.usage,
                    if s.description.is_empty() { "—".into() } else { s.description.clone() }
                );
            }
            Ok(0)
        }
        CuratorAction::Usage { sort, provenance, json_flag } => {
            let store = hermes_skills::SkillsStore::new(dir);
            let mut skills = store.list_skills()?;
            if let Some(p) = &provenance {
                skills.retain(|s| s.provenance.as_ref().map(|v| format!("{v:?}").to_lowercase()).as_deref() == Some(p.to_lowercase().as_str()));
            }
            match sort.as_str() {
                "name" => skills.sort_by_key(|a| a.name.clone()),
                "recent" => skills.sort_by(|a, b| {
                    let ta = std::fs::metadata(Path::new(&a.path)).and_then(|m| m.modified()).ok();
                    let tb = std::fs::metadata(Path::new(&b.path)).and_then(|m| m.modified()).ok();
                    tb.cmp(&ta) // neueste zuerst
                }),
                _ => skills.sort_by_key(|a| std::cmp::Reverse(a.usage)), // activity (Default)
            }
            if json_flag {
                let rows: Vec<Value> = skills
                    .iter()
                    .map(|s| {
                        json!({
                            "name": s.name,
                            "provenance": s.provenance.as_ref().map(|p| format!("{p:?}").to_lowercase()),
                            "use_count": s.usage,
                            "description": s.description,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(0);
            }
            if skills.is_empty() {
                println!("curator: no skills found");
                return Ok(0);
            }
            println!(
                "skills: {} total\n",
                skills.len()
            );
            println!("{:<40} {:<8} {:>5}  {}", "SKILL".bold(), "ORIGIN".bold(), "USE".bold(), "DESCRIPTION".bold());
            for s in &skills {
                let origin = s.provenance.as_ref().map(|p| format!("{p:?}").to_lowercase()).unwrap_or_else(|| "agent".into());
                println!(
                    "{:<40.40} {:<8} {:>5}  {}",
                    s.name,
                    origin,
                    s.usage,
                    if s.description.is_empty() { "—".into() } else { s.description.clone() }
                );
            }
            Ok(0)
        }
        CuratorAction::Run { dry_run } => {
            let curator = hermes_skills::Curator::new(dir.clone());
            if dry_run {
                println!("curator: running DRY-RUN (report only, no mutations)...");
            } else {
                println!("curator: running review pass...");
            }
            // Deterministischer Review-Pass (Fork): Reports aus dem Store bauen.
            let store = hermes_skills::SkillsStore::new(dir.clone());
            let skills = store.list_skills()?;
            let reports: Vec<hermes_skills::CuratedSkillReport> = skills
                .iter()
                .map(|s| {
                    // Fork hat keine Activity-Timestamps → last_activity_at=None (Anchor=now,
                    // d. h. frische Skills werden nie automatisch gestalted — ehrlich).
                    hermes_skills::CuratedSkillReport {
                        name: s.name.clone(),
                        state: None,
                        pinned: false,
                        use_count: s.usage,
                        activity_count: s.usage,
                        last_activity_at: None,
                        provenance: s.provenance.clone(),
                    }
                })
                .collect();
            let counts = curator.apply_automatic_transitions(&reports);
            if !dry_run {
                let result = curator.run_review(&reports, counts.clone());
                curator.record_run(&result.summary, 0.0)?;
            }
            println!(
                "auto: checked={} stale={} archived={} reactivated={}",
                counts.checked, counts.marked_stale, counts.archived, counts.reactivated
            );
            if dry_run {
                println!("dry-run: no changes applied.");
            }
            Ok(0)
        }
        CuratorAction::Pause => {
            let curator = hermes_skills::Curator::new(dir);
            curator.set_paused(true)?;
            println!("curator: paused");
            Ok(0)
        }
        CuratorAction::Resume => {
            let curator = hermes_skills::Curator::new(dir);
            curator.set_paused(false)?;
            println!("curator: resumed");
            Ok(0)
        }
        CuratorAction::Archive { skill } => {
            let store = hermes_skills::SkillsStore::new(dir);
            match store.archive_skill(&skill) {
                Ok(dest) => {
                    println!("{} archived '{}' → {}", "✔".green(), skill, dest.display());
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("✗ curator: {e}");
                    Ok(1)
                }
            }
        }
        CuratorAction::Restore { skill } => match hermes_skills::SkillsStore::new(dir).restore_skill(&skill) {
            Ok(()) => {
                println!("{} restored '{}'", "✔".green(), skill);
                Ok(0)
            }
            Err(e) => {
                eprintln!("✗ curator: {e}");
                Ok(1)
            }
        },
        CuratorAction::ListArchived => {
            let archive_dir = dir.join(".archive");
            let mut names: Vec<String> = archive_dir
                .read_dir()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect();
            names.sort();
            if names.is_empty() {
                println!("curator: no archived skills");
            } else {
                for n in &names {
                    println!("{n}");
                }
            }
            Ok(0)
        }
        CuratorAction::Prune { days, yes, dry_run } => {
            let days = days.unwrap_or(30);
            if days < 1 {
                eprintln!("✗ curator: --days muss >= 1 sein (ist {days})");
                return Ok(2);
            }
            let curator = hermes_skills::Curator::new(dir.clone());
            // Kandidaten = archivierten Skills älter als `days` (mtime-basiert, wie Backend).
            let archive_dir = dir.join(".archive");
            let cutoff = now_secs() - (days as f64 * 86400.0);
            let mut candidates: Vec<String> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&archive_dir) {
                for e in entries.flatten() {
                    if let Ok(m) = e.metadata()
                        && let Ok(modified) = m.modified()
                        && let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH)
                        && dur.as_secs_f64() < cutoff
                    {
                        candidates.push(e.file_name().to_string_lossy().to_string());
                    }
                }
            }
            if candidates.is_empty() {
                println!("curator: nothing to prune (no archived skills idle >= {days}d)");
                return Ok(0);
            }
            println!("curator: {} skill(s) idle >= {days}d:", candidates.len());
            for c in &candidates {
                println!("  {:<40}", c);
            }
            if dry_run {
                println!("\n(dry run — no changes made)");
                return Ok(0);
            }
            if !yes && !confirm(&format!("Archive {} skill(s)?", candidates.len())) {
                println!("curator: aborted");
                return Ok(1);
            }
            let pruned = curator.prune_archived(u64::from(days))?;
            println!("\ncurator: archived {} skill(s) removed from .archive/", pruned.len());
            Ok(0)
        }
        // ── Ehrliche Seams (G1): Fork-Backend fehlt, dokumentiert. ─────────
        CuratorAction::Pin { skill } => Ok(seam_error(
            &format!("curator pin '{skill}'"),
            "no skill_usage ledger in the Rust fork — skills cannot be pinned against auto-transitions",
        )),
        CuratorAction::Unpin { skill } => Ok(seam_error(
            &format!("curator unpin '{skill}'"),
            "no skill_usage ledger in the Rust fork",
        )),
        CuratorAction::ListUnmanaged => Ok(seam_error(
            "curator list-unmanaged",
            "no provenance markers / usage telemetry in the Rust fork skills store",
        )),
        CuratorAction::Adopt { all_unmanaged: _ } => Ok(seam_error(
            "curator adopt",
            "adoption requires the skill_usage ledger, which the Rust fork does not have yet",
        )),
        CuratorAction::Ledger => Ok(seam_error(
            "curator ledger",
            "the per-mutation audit ledger (skill_ledger) is not implemented in the Rust fork",
        )),
        CuratorAction::Purge { days: _ } => Ok(seam_error(
            "curator purge",
            "purge with ledger capture needs skill_ledger; use `curator prune` for .archive GC",
        )),
        CuratorAction::BackupCmd => Ok(seam_error(
            "curator backup",
            "whole-tree snapshotting (curator_backup) is not implemented in the Rust fork",
        )),
        CuratorAction::Rollback { list: _ } => Ok(seam_error(
            "curator rollback",
            "no curator snapshots or ledger entries exist in the Rust fork to roll back from",
        )),
    }
}

// ─────────────────────────────── pets ────────────────────────────────────────

/// `hermes pets` — Petdex-Verwaltung & Multi-Protokoll-Sprite-Renderer (A-15c).
///
/// Config-Teile (`display.pet.*`) laufen über die StateDb; installierte Pets liegen unter
/// `<home>/pets/<slug>/` (`pet.json` + `sprite.rgba.json`). Die eingebaute Pixel-Art-Gallery
/// (`boba`, `kira`, `jule`, `luna`, `darcy`, `hermes`) sowie der Terminal-Sprite-Renderer
/// (Unicode Half-Block, Kitty, iTerm2, Sixel) stammen direkt aus `hermes_tui::sprite`.
#[derive(Subcommand)]
pub enum PetAction {
    /// Built-in-Gallery & installierte Pets auflisten
    List {
        /// Filter nach Slug/Name/Tagline
        query: Option<String>,
        /// Nur lokal installierte Pets anzeigen
        #[arg(long)]
        installed: bool,
        /// Max. Zeilen (0 = alle; Default 40)
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Built-in-Pet aus der Gallery lokal installieren
    Install {
        /// Pet-Slug (z. B. boba, kira, jule, luna, darcy, hermes)
        slug: String,
        #[arg(short, long)]
        force: bool,
        #[arg(long)]
        select: bool,
    },
    /// Aktives Pet setzen (schreibt display.pet.*)
    Select {
        /// Pet-Slug (Default: erstes installiertes)
        slug: Option<String>,
    },
    /// Aktives oder angegebenes Pet im Terminal rendern (Unicode/Kitty/iTerm2/Sixel)
    Show {
        slug: Option<String>,
    },
    /// Pet-Anzeige deaktivieren
    Off,
    /// Pet-Skalierung setzen (display.pet.scale, clamp 0.1–3.0)
    Scale {
        /// Skalierungsfaktor, z. B. 0.5
        factor: String,
    },
    /// Installiertes Pet löschen
    Remove {
        /// Pet-Slug
        slug: String,
    },
    /// Pet-Setup + Terminal-Grafikprotokoll prüfen
    Doctor,
}

fn is_valid_pet_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn pets_dir() -> PathBuf {
    home_root().join("pets")
}

/// Installierte Pets = Unterverzeichnisse von `<home>/pets/` (optional mit pet.json).
fn installed_pets() -> Vec<(String, String)> {
    let dir = pets_dir();
    let mut out: Vec<(String, String)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if !e.path().is_dir() {
                continue;
            }
            let slug = e.file_name().to_string_lossy().to_string();
            // Display-Name aus pet.json (`display_name` oder `name`), falls vorhanden.
            let display = std::fs::read_to_string(e.path().join("pet.json"))
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|v| {
                    v["display_name"]
                        .as_str()
                        .or_else(|| v["name"].as_str())
                        .map(String::from)
                })
                .unwrap_or(slug.clone());
            out.push((slug, display));
        }
    }
    out.sort();
    out
}

fn pet_config_get(db: &StateDb, key: &str) -> Option<String> {
    db.get_config(&format!("display.pet.{key}")).ok().flatten().filter(|v| !v.trim().is_empty())
}

fn sprite_protocol_label(proto: hermes_tui::sprite::SpriteProtocol) -> &'static str {
    match proto {
        hermes_tui::sprite::SpriteProtocol::UnicodeHalfBlock => "unicode-halfblock",
        hermes_tui::sprite::SpriteProtocol::Kitty => "kitty",
        hermes_tui::sprite::SpriteProtocol::ITerm2 => "iterm2",
        hermes_tui::sprite::SpriteProtocol::Sixel => "sixel",
    }
}

pub fn cmd_pets(db: &StateDb, action: PetAction) -> Result<i32> {
    use hermes_tui::sprite::{
        RgbaGrid, builtin_pets, detect_sprite_protocol, find_builtin_pet,
        render_builtin_pet_grid, render_sprite,
    };

    match action {
        PetAction::List { query, installed, limit } => {
            let active_slug = pet_config_get(db, "slug").unwrap_or_default();
            let q_filter = query
                .as_deref()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());

            if installed {
                let mut pets = installed_pets();
                if let Some(ref q) = q_filter {
                    pets.retain(|(slug, name)| {
                        slug.to_lowercase().contains(q) || name.to_lowercase().contains(q)
                    });
                }
                if pets.is_empty() {
                    println!("No pets installed. Try: hermes pets install boba");
                    return Ok(0);
                }
                let shown = if limit > 0 {
                    &pets[..pets.len().min(limit)]
                } else {
                    pets.as_slice()
                };
                println!("Installed pets ({}):", shown.len());
                for (slug, name) in shown {
                    let active_tag = if slug == &active_slug { " [active]" } else { "" };
                    println!("{:<24} {}{}", slug, name, active_tag);
                }
                return Ok(0);
            }

            // Built-in Gallery gemerged mit lokal installierten Pets (A-15c).
            let local_installed = installed_pets();
            let installed_slugs: std::collections::HashSet<String> = local_installed
                .iter()
                .map(|(s, _)| s.to_ascii_lowercase())
                .collect();

            let mut rows: Vec<(String, String, String, bool, bool)> = Vec::new();
            let mut seen_slugs: std::collections::HashSet<String> =
                std::collections::HashSet::new();

            for bp in builtin_pets() {
                let is_inst = installed_slugs.contains(bp.slug);
                let is_act = active_slug.eq_ignore_ascii_case(bp.slug);
                seen_slugs.insert(bp.slug.to_string());
                rows.push((
                    bp.slug.to_string(),
                    bp.name.to_string(),
                    bp.tagline.to_string(),
                    is_inst,
                    is_act,
                ));
            }
            for (slug, name) in local_installed {
                if seen_slugs.insert(slug.to_ascii_lowercase()) {
                    let is_act = active_slug.eq_ignore_ascii_case(&slug);
                    rows.push((slug, name, "Local custom pet".to_string(), true, is_act));
                }
            }

            if let Some(ref q) = q_filter {
                rows.retain(|(slug, name, tagline, _, _)| {
                    slug.to_lowercase().contains(q)
                        || name.to_lowercase().contains(q)
                        || tagline.to_lowercase().contains(q)
                });
            }
            if limit > 0 && rows.len() > limit {
                rows.truncate(limit);
            }
            if rows.is_empty() {
                println!("No pets matched the query.");
                return Ok(0);
            }
            println!("Pet gallery ({}):", rows.len());
            for (slug, name, tagline, is_inst, is_act) in rows {
                let mut tags = String::new();
                if is_inst {
                    tags.push_str(" [installed]");
                }
                if is_act {
                    tags.push_str(" [active]");
                }
                println!("{:<16} {:<12} {}{}", slug, name, tagline, tags);
            }
            Ok(0)
        }
        PetAction::Install { slug, force, select } => {
            if !is_valid_pet_slug(&slug) {
                eprintln!(
                    "✗ Ungültiger Pet-Slug '{slug}' (erlaubt: A-Z, a-z, 0-9, -, _)"
                );
                return Ok(1);
            }
            let Some(pet) = find_builtin_pet(&slug) else {
                let avail = builtin_pets()
                    .iter()
                    .map(|p| p.slug)
                    .collect::<Vec<_>>()
                    .join(", ");
                eprintln!(
                    "✗ Unknown pet '{slug}'. Available built-in pets: {avail}"
                );
                return Ok(1);
            };
            let Some(grid) = render_builtin_pet_grid(pet.slug) else {
                eprintln!("✗ Failed to render built-in sprite grid for '{}'", pet.slug);
                return Ok(1);
            };

            let target_dir = pets_dir().join(pet.slug);
            if target_dir.exists() && !force {
                eprintln!(
                    "✗ '{}' is already installed at {} (use --force to overwrite)",
                    pet.slug,
                    target_dir.display()
                );
                return Ok(1);
            }
            std::fs::create_dir_all(&target_dir)?;

            let meta = json!({
                "slug": pet.slug,
                "name": pet.name,
                "display_name": pet.name,
                "tagline": pet.tagline,
                "builtin": true,
            });
            std::fs::write(
                target_dir.join("pet.json"),
                format!("{}\n", serde_json::to_string_pretty(&meta)?),
            )?;
            let rgba_json = grid.to_json()?;
            std::fs::write(target_dir.join("sprite.rgba.json"), rgba_json)?;

            if select {
                db.set_config("display.pet.slug", pet.slug)?;
                db.set_config("display.pet.enabled", "true")?;
            }
            println!(
                "✓ installed {} ({}) into {}{}",
                pet.name,
                pet.slug,
                target_dir.display(),
                if select { " [active]" } else { "" }
            );
            Ok(0)
        }
        PetAction::Select { slug } => {
            let installed = installed_pets();
            if installed.is_empty() {
                eprintln!("✗ keine Pets installiert — Aufruf: hermes pets install boba");
                return Ok(1);
            }
            let slug = match slug {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => installed[0].0.clone(), // Fork: kein interaktiver Picker → erstes installiertes
            };
            if !installed.iter().any(|(s, _)| *s == slug) {
                eprintln!("✗ '{slug}' ist nicht installiert — Aufruf: hermes pets install {slug}");
                return Ok(1);
            }
            db.set_config("display.pet.slug", &slug)?;
            db.set_config("display.pet.enabled", "true")?;
            let name = installed.into_iter().find(|(s, _)| *s == slug).map(|(_, n)| n).unwrap_or(slug.clone());
            println!("✓ active pet set to {name} (display.pet.slug={slug}, enabled)");
            Ok(0)
        }
        PetAction::Show { slug } => {
            let target_slug = slug
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| pet_config_get(db, "slug"))
                .or_else(|| installed_pets().into_iter().next().map(|(s, _)| s))
                .unwrap_or_else(|| "hermes".to_string());

            if !is_valid_pet_slug(&target_slug) {
                eprintln!(
                    "✗ Ungültiger Pet-Slug '{target_slug}' (erlaubt: A-Z, a-z, 0-9, -, _)"
                );
                return Ok(1);
            }

            let installed_sprite = pets_dir().join(&target_slug).join("sprite.rgba.json");
            let grid = if installed_sprite.is_file() {
                let raw = std::fs::read_to_string(&installed_sprite)?;
                RgbaGrid::from_json(&raw)
                    .map_err(|e| anyhow::anyhow!("invalid sprite.rgba.json for '{target_slug}': {e}"))?
            } else if let Some(builtin_grid) = render_builtin_pet_grid(&target_slug) {
                builtin_grid
            } else {
                let avail = builtin_pets()
                    .iter()
                    .map(|p| p.slug)
                    .collect::<Vec<_>>()
                    .join(", ");
                eprintln!(
                    "✗ Unknown pet '{target_slug}'. Available built-in pets: {avail}"
                );
                return Ok(1);
            };

            let scale = pet_config_get(db, "scale")
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(1.0);
            let scaled = grid.scale(scale);
            let proto = detect_sprite_protocol();
            let rendered = render_sprite(&scaled, proto);
            println!("{rendered}");
            Ok(0)
        }
        PetAction::Off => {
            db.set_config("display.pet.enabled", "false")?;
            println!("✓ pet disabled (display.pet.enabled=false)");
            Ok(0)
        }
        PetAction::Scale { factor } => match factor.trim().parse::<f64>() {
            Ok(mut v) => {
                // clamp_scale-Parität: 0.1..=3.0
                v = v.clamp(0.1, 3.0);
                db.set_config("display.pet.scale", &format!("{v}"))?;
                println!("✓ pet scale set to {v} (display.pet.scale)");
                Ok(0)
            }
            Err(_) => {
                eprintln!("✗ keine Zahl: {factor:?} — z. B. 0.5 verwenden");
                Ok(1)
            }
        },
        PetAction::Remove { slug } => {
            if !is_valid_pet_slug(&slug) {
                eprintln!("✗ Ungültiger Pet-Slug '{slug}' (erlaubt: A-Z, a-z, 0-9, -, _)");
                return Ok(1);
            }
            let dir = pets_dir().join(&slug);
            if !dir.is_dir() {
                eprintln!("✗ '{slug}' ist nicht installiert");
                return Ok(1);
            }
            std::fs::remove_dir_all(&dir)?;
            // Aktives Pet war es? → Config räumen (Parität `_clear_active_if`).
            if pet_config_get(db, "slug").as_deref() == Some(slug.as_str()) {
                db.set_config("display.pet.slug", "")?;
                db.set_config("display.pet.enabled", "false")?;
            }
            println!("✓ removed {slug}");
            Ok(0)
        }
        PetAction::Doctor => {
            let installed = installed_pets();
            let enabled = pet_config_get(db, "enabled").as_deref() == Some("true");
            let slug = pet_config_get(db, "slug").unwrap_or_default();
            let scale = pet_config_get(db, "scale").unwrap_or_else(|| "1".into());
            let proto = detect_sprite_protocol();
            println!("petdex doctor");
            println!("  pets dir:        {}", pets_dir().display());
            println!(
                "  installed:       {} ({})",
                installed.len(),
                if installed.is_empty() { "none".into() } else { installed.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>().join(", ") }
            );
            println!("  display.pet.enabled:     {enabled}");
            println!("  display.pet.slug:        {}", if slug.is_empty() { "(unset)".into() } else { slug.clone() });
            let active = installed.iter().find(|(s, _)| s.as_str() == slug);
            println!(
                "  active (resolved):       {}",
                active.map(|(_, n)| n.clone()).unwrap_or_else(|| "(none)".into())
            );
            println!("  display.pet.scale:       {scale}");
            println!("  detected graphics:       {}", sprite_protocol_label(proto));
            if installed.is_empty() {
                println!("  → no pets installed. Run: hermes pets install boba");
            } else if active.is_none() {
                println!("  → active pet unresolved. Run: hermes pets select <slug>");
            } else if !enabled {
                println!("  → pet display is disabled. Run: hermes pets select {}", active.unwrap().0);
            }
            Ok(0)
        }
    }
}

// ─────────────────────────────── journey ─────────────────────────────────────

/// `hermes journey` — Lern-Timeline aus Skills + Memory des aktiven Profils.
///
/// Fork-Semantik: Upstream baut einen Learning-Graph (Skills mit Learning-Signal + Memory-Chunks).
/// Der Fork nutzt dieselbe Datenbasis, die er hat: Profile-Skills unter `<home>/skills/`
/// (Base-Skills liegen im Repo und zählen nicht als gelernt) plus MEMORY.md. Rendering ist eine
/// Text-Timeline statt des farbigen ASCII-Grafik-Layouts; `--json` liefert den Graph-Payload.
#[derive(Subcommand)]
pub enum JourneyAction {
    /// Node-IDs auflisten (für delete/edit)
    List,
    /// Gelernten Skill oder Memory nach Node-ID löschen
    Delete {
        /// Node-ID (Skill-Name oder `memory`)
        node: String,
        /// Bestätigung überspringen
        #[arg(short, long)]
        yes: bool,
    },
    /// Gelernten Skill oder Memory im Editor öffnen ($EDITOR)
    Edit {
        /// Node-ID (Skill-Name oder `memory`)
        node: String,
    },
}

struct JourneyNode {
    id: String,
    kind: &'static str, // "skill" | "memory"
    label: String,
    timestamp: f64,
    path: PathBuf,
}

fn journey_nodes() -> Vec<JourneyNode> {
    let mut nodes = Vec::new();
    // Gelernte Skills = Profile-Skills (home/skills), wie Gateway-Auflösung.
    let skills_dir = home_root().join("skills");
    if let Ok(entries) = std::fs::read_dir(&skills_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() || e.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let skill_md = p.join("SKILL.md");
            if !skill_md.exists() {
                continue;
            }
            let ts = std::fs::metadata(&p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let name = e.file_name().to_string_lossy().to_string();
            nodes.push(JourneyNode {
                id: name.clone(),
                kind: "skill",
                label: name,
                timestamp: ts,
                path: skill_md,
            });
        }
    }
    // Memory-Chunk (vereinfacht: eine Node für MEMORY.md).
    let memory_path = StateDb::active_profile_file("MEMORY.md")
        .filter(|p| p.exists())
        .unwrap_or_else(|| state_root().join("MEMORY.md"));
    if memory_path.is_file() && std::fs::metadata(&memory_path).map(|m| m.len() > 0).unwrap_or(false) {
        let ts = std::fs::metadata(&memory_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        nodes.push(JourneyNode {
            id: "memory".into(),
            kind: "memory",
            label: "MEMORY.md".into(),
            timestamp: ts,
            path: memory_path,
        });
    }
    nodes.sort_by(|a, b| a.timestamp.partial_cmp(&b.timestamp).unwrap_or(std::cmp::Ordering::Equal));
    nodes
}

/// `hermes journey` (ohne Subaktion) — Timeline rendern.
pub fn cmd_journey_show(json_flag: bool) -> Result<i32> {
    let nodes = journey_nodes();
    if json_flag {
        let payload = json!({
            "nodes": nodes.iter().map(|n| json!({
                "id": n.id, "kind": n.kind, "label": n.label, "timestamp": n.timestamp,
            })).collect::<Vec<_>>(),
            "stats": { "learned_skills": nodes.iter().filter(|n| n.kind == "skill").count(), "memory_nodes": nodes.iter().filter(|n| n.kind == "memory").count() },
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(0);
    }
    if nodes.is_empty() {
        println!("No learning data yet (no profile skills, no MEMORY.md).");
        return Ok(0);
    }
    println!("{}", "Hermes Journey — what has been learned".bold());
    for n in &nodes {
        let date = chrono::DateTime::from_timestamp(n.timestamp as i64, 0)
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "—".into());
        println!("  {}  [{:<6}] {}", date.dimmed(), n.kind.yellow(), n.label.bold());
    }
    Ok(0)
}

pub fn cmd_journey(action: JourneyAction) -> Result<i32> {
    match action {
        JourneyAction::List => {
            let nodes = journey_nodes();
            if nodes.is_empty() {
                println!("No learning data yet.");
                return Ok(0);
            }
            for n in &nodes {
                println!("{}", n.id);
            }
            Ok(0)
        }
        JourneyAction::Delete { node, yes } => {
            let nodes = journey_nodes();
            let Some(target) = nodes.into_iter().find(|n| n.id == node) else {
                eprintln!("✗ unbekannter Node '{node}' (siehe `hermes journey list`)");
                return Ok(1);
            };
            if !yes && !confirm(&format!("Delete '{}'?", target.label)) {
                println!("Abgebrochen.");
                return Ok(1);
            }
            if target.kind == "skill" {
                let skill_dir = target.path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
                std::fs::remove_dir_all(&skill_dir)?;
                println!("✓ deleted skill '{}'", target.label);
            } else {
                // Memory-Node: Datei leeren (Parität: Memory wird gelöscht, nicht die DB).
                std::fs::write(&target.path, "")?;
                println!("✓ cleared memory ('{}')", target.label);
            }
            Ok(0)
        }
        JourneyAction::Edit { node } => {
            let nodes = journey_nodes();
            let Some(target) = nodes.into_iter().find(|n| n.id == node) else {
                eprintln!("✗ unbekannter Node '{node}' (siehe `hermes journey list`)");
                return Ok(1);
            };
            if !target.path.exists() {
                eprintln!("✗ Datei nicht gefunden: {}", target.path.display());
                return Ok(1);
            }
            let editor = std::env::var("EDITOR").ok().filter(|e| !e.trim().is_empty())
                .or_else(|| std::env::var("VISUAL").ok().filter(|e| !e.trim().is_empty()));
            match editor {
                Some(ed) => {
                    // Editor-Wert als Token-Liste (z. B. `code --wait` → ["code", "--wait"]).
                    let tokens: Vec<String> = ed.split_whitespace().map(String::from).collect();
                    if tokens.is_empty() {
                        eprintln!("✗ $EDITOR ist leer");
                        return Ok(1);
                    }
                    let mut cmd = std::process::Command::new(&tokens[0]);
                    for t in &tokens[1..] {
                        cmd.arg(t);
                    }
                    cmd.arg(&target.path).status()?;
                    Ok(0)
                }
                None => {
                    // Kein Editor konfiguriert → Inhalt direkt ausgeben (ehrlich, kein Fake-Exit).
                    println!("{} {}", target.path.display().to_string().bold(), "─".repeat(20).dimmed());
                    println!("{}", std::fs::read_to_string(&target.path)?);
                    Ok(0)
                }
            }
        }
    }
}

// ─────────────────────────────── computer-use ────────────────────────────────

/// `hermes computer-use` — Verwaltung des Computer-Use-Backends.
///
/// Fork-Semantik: Der Fork steuert das `computer_use`-Toolset über Config-Keys
/// (`computer_use.enabled`, `computer_use.backend`) und prüft die `cua-driver`-Binary auf dem
/// PATH (inkl. `HERMES_CUA_DRIVER_CMD`-Override, wie upstream). PM-Pin-Installation, macOS-TCC
/// Grants und das Screen-Subsystem fehlen → ehrliche Seams (G1).
#[derive(Subcommand)]
pub enum ComputerUseAction {
    /// Pinneden cua-driver installieren (Fork: kein PM-Paket)
    Install {
        /// Upgrade statt fresh install
        #[arg(long)]
        upgrade: bool,
    },
    /// Installationsstatus des Backends anzeigen
    Status,
    /// Diagnose: Plattform, Binary, Config
    Doctor,
    /// Computer Use aktivieren (computer_use.enabled=true)
    Enable,
    /// Computer Use deaktivieren (computer_use.enabled=false)
    Disable,
    /// macOS-Permissions prüfen oder anfordern
    Permissions {
        #[command(subcommand)]
        action: Option<ComputerUsePermsAction>,
    },
}

#[derive(Subcommand)]
pub enum ComputerUsePermsAction {
    /// Grant-State anzeigen (read-only)
    Status,
    /// Grants anfordern (öffnet den macOS-Dialog)
    Grant,
}

/// `cua-driver` auf dem PATH auflösen (mit HERMES_CUA_DRIVER_CMD-Override, wie upstream).
fn resolve_cua_driver() -> Option<PathBuf> {
    if let Ok(override_cmd) = std::env::var("HERMES_CUA_DRIVER_CMD") {
        let override_cmd = override_cmd.trim();
        if !override_cmd.is_empty() {
            // Direkter Pfad oder PATH-Lookup.
            let p = PathBuf::from(override_cmd);
            if p.is_file() {
                return Some(p);
            }
            if let Some(found) = which_on_path(override_cmd) {
                return Some(found);
            }
            return None; // Override gesetzt, aber nicht auflösbar (upstream: Fehlerfall)
        }
    }
    which_on_path("cua-driver")
}

fn which_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for suffix in ["", ".exe"] {
            let candidate = dir.join(format!("{bin}{suffix}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn cua_backend(db: &StateDb) -> String {
    db.get_config("computer_use.backend").ok().flatten().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "cua-driver".into())
}

pub fn cmd_computer_use(db: &StateDb, action: ComputerUseAction) -> Result<i32> {
    match action {
        ComputerUseAction::Install { upgrade } => Ok(seam_error(
            &format!("computer-use install{}", if upgrade { " --upgrade" } else { "" }),
            "no pinned cua-driver package in the Rust fork's PM catalog — install the binary manually and set HERMES_CUA_DRIVER_CMD",
        )),
        ComputerUseAction::Status => {
            let active = hermes_tools::active_computer_use_backend();
            let backend = cua_backend(db);
            if active.is_available() {
                println!(
                    "Native Computer-Use backend: {} (bereit / aktiv)",
                    active.name()
                );
            }
            if backend != "cua-driver" {
                println!(
                    "Computer Use backend: {backend} — cua-driver checks do not apply to this backend."
                );
                return Ok(0);
            }
            match resolve_cua_driver() {
                Some(path) => {
                    let override_note = std::env::var("HERMES_CUA_DRIVER_CMD")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .map(|_| " [custom binary from HERMES_CUA_DRIVER_CMD]")
                        .unwrap_or_default();
                    println!("cua-driver: installed at {}{override_note}", path.display());
                    println!("  ✓ Runtime contract ready.");
                    Ok(0)
                }
                None => {
                    println!("cua-driver: not installed");
                    println!("  Run: hermes computer-use install");
                    Ok(1)
                }
            }
        }
        ComputerUseAction::Doctor => {
            let active = hermes_tools::active_computer_use_backend();
            let backend = cua_backend(db);
            let enabled = db.get_config("computer_use.enabled").ok().flatten() == Some("true".into());
            println!("computer-use doctor");
            println!(
                "  platform:      {} (supported)",
                if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" }
            );
            println!(
                "  native_os:     {} ({})",
                active.name(),
                if active.is_available() { "ready" } else { "unavailable" }
            );
            println!("  backend:       {backend}");
            println!("  enabled:       {enabled} (computer_use.enabled)");
            let mut rc = 0;
            if backend == "cua-driver" {
                match resolve_cua_driver() {
                    Some(p) => println!("  driver:        ✓ {}", p.display()),
                    None => {
                        println!("  driver:        ✗ cua-driver not found on PATH");
                        rc = 2; // upstream: 2 = binary missing/unreachable
                    }
                }
            } else {
                println!("  driver:        (plugin backend — no cua-driver checks)");
            }
            if !enabled && rc == 0 {
                println!("  → computer use is disabled. Run: hermes computer-use enable");
                rc = 1; // degraded
            }
            Ok(rc)
        }
        ComputerUseAction::Enable => {
            db.set_config("computer_use.enabled", "true")?;
            println!("✓ computer-use enabled (computer_use.enabled=true)");
            Ok(0)
        }
        ComputerUseAction::Disable => {
            db.set_config("computer_use.enabled", "false")?;
            println!("✓ computer-use disabled (computer_use.enabled=false)");
            Ok(0)
        }
        ComputerUseAction::Permissions { action } => match action.unwrap_or(ComputerUsePermsAction::Status) {
            ComputerUsePermsAction::Status => {
                let platform = if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" };
                println!("cua-driver: permissions ({platform})");
                if platform == "macos" {
                    // Fork: kein TCC-Reader → ehrliche Meldung statt erfundener Grant-State.
                    println!("  • Accessibility / Screen Recording: not probed in the Rust fork (no TCC API binding)");
                    Ok(1)
                } else {
                    // Kein TCC-Modell → Readiness = Driver-Gesundheit (upstream-Semantik).
                    match resolve_cua_driver() {
                        Some(_) => {
                            println!("  ✓ driver health (no permission toggles on {platform})");
                            Ok(0)
                        }
                        None => {
                            println!("  ✗ driver not installed — run: hermes computer-use install");
                            Ok(1)
                        }
                    }
                }
            }
            ComputerUsePermsAction::Grant => {
                if cfg!(target_os = "macos") {
                    Ok(seam_error(
                        "computer-use permissions grant",
                        "no LaunchServices/TCC integration in the Rust fork — open System Settings > Privacy & Security manually",
                    ))
                } else {
                    // Auf Windows/Linux gibt es nichts zu gewähren → ehrliche Null-Operation.
                    println!("No permission dialog needed on this platform (no TCC model).");
                    Ok(0)
                }
            }
        },
    }
}

// ─────────────────────────────── connectors ──────────────────────────────────

/// `hermes connectors` — Hosted-App-Connectoren über das lokale Registry
/// (`<state_root>/connectors.json`, WP-1.2 Backend aus hermes-tools).
///
/// Fork-Semantik: `list`/`accounts`/`rename` laufen echt gegen das lokale Registry;
/// `connect` braucht das Portal-Gateway (fehlt im Fork) → ehrliche Seam (G1);
/// `disconnect` entfernt den Account-Eintrag aus dem lokalen Registry.
#[derive(Subcommand)]
pub enum ConnectorAction {
    /// Alle Connectoren + Verbindungsstatus anzeigen
    List,
    /// Verbundene Accounts anzeigen
    Accounts {
        /// Nur Accounts dieser App (z. B. gmail)
        app: Option<String>,
        /// Auch inaktive/retired Accounts zeigen
        #[arg(long)]
        all: bool,
    },
    /// App-Account im Browser verbinden (Fork: kein Portal-Gateway)
    Connect {
        /// App zum Verbinden (z. B. gmail)
        app: String,
        /// Name für den neuen Account
        #[arg(long)]
        alias: Option<String>,
        /// Account reparieren statt neu verbinden
        #[arg(long)]
        reconnect: bool,
        /// Mit --reconnect: erneut anmelden, auch wenn verbunden
        #[arg(long)]
        force: bool,
    },
    /// Account umbenennen
    Rename {
        /// App des Accounts
        app: String,
        /// Aktueller Name/Label des Accounts
        name: String,
        /// Neuer Name
        #[arg(long = "to", required = true)]
        to: String,
    },
    /// Account entfernen (lokal aus dem Registry)
    Disconnect {
        /// App des Accounts
        app: String,
        /// Name/Label des zu entfernenden Accounts
        #[arg(long)]
        alias: Option<String>,
        /// Bestätigung überspringen
        #[arg(short, long)]
        yes: bool,
    },
}

fn connectors_path() -> PathBuf {
    state_root().join("connectors.json")
}

fn read_connectors() -> Value {
    std::fs::read_to_string(connectors_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| json!({ "hosted": [], "mcp": [] }))
}

pub fn cmd_connectors(action: ConnectorAction) -> Result<i32> {
    match action {
        ConnectorAction::List => {
            let reg = read_connectors();
            let hosted = reg["hosted"].as_array().cloned().unwrap_or_default();
            if hosted.is_empty() {
                println!("No connectors are available.");
                return Ok(0);
            }
            let width = hosted.iter().map(|c| c["slug"].as_str().unwrap_or("").len()).max().unwrap_or(9);
            for c in &hosted {
                let slug = c["slug"].as_str().unwrap_or("?");
                let state = if c["connected"].as_bool().unwrap_or(false) { "connected" } else { "not connected" };
                println!("{:<width$}  {state}", slug);
            }
            Ok(0)
        }
        ConnectorAction::Accounts { app, all: _ } => {
            let reg = read_connectors();
            let hosted = reg["hosted"].as_array().cloned().unwrap_or_default();
            let app_l = app.as_deref().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
            let mut rows: Vec<(String, String)> = Vec::new(); // (app, display_name)
            for c in &hosted {
                let slug = c["slug"].as_str().unwrap_or("");
                if let Some(a) = &app_l
                    && !slug.eq_ignore_ascii_case(a) {
                        continue;
                    }
                for acc in c["accounts"].as_array().cloned().unwrap_or_default() {
                    let name = acc["alias"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .or_else(|| acc["label"].as_str().map(String::from))
                        .unwrap_or_else(|| "(unnamed)".into());
                    rows.push((slug.to_string(), name));
                }
            }
            if rows.is_empty() {
                println!(
                    "{}",
                    match &app_l {
                        Some(a) => format!("You have no {a} account."),
                        None => "You have no connected accounts.".to_string(),
                    }
                );
                return Ok(0);
            }
            rows.sort();
            let app_w = rows.iter().map(|(a, _)| a.len()).max().unwrap_or(4);
            let name_w = rows.iter().map(|(_, n)| n.len()).max().unwrap_or(5);
            for (app_name, name) in &rows {
                println!("{:<app_w$}  {:<name_w$}", app_name, name);
            }
            Ok(0)
        }
        ConnectorAction::Connect { app, alias: _, reconnect: _, force: _ } => Ok(seam_error(
            &format!("connectors connect '{app}'"),
            "the Nous Portal connector gateway is not available in the Rust fork — manage accounts via `hermes portal` or the Desktop-App",
        )),
        ConnectorAction::Rename { app, name, to } => {
            // Echten Fork-Backend nutzen: run_manage_connections (WP-1.2) mit rename-Aktion.
            let mut reg = hermes_tools::connectors::ConnectorRegistry::open(&connectors_path());
            let args = json!({ "action": "rename", "connectors": [{ "name": app, "alias": name, "to": to }] });
            let out: Value = serde_json::from_str(&hermes_tools::connectors::run_manage_connections(&args, &mut reg))
                .unwrap_or_else(|_| json!({ "error": "unexpected registry response" }));
            if let Some(err) = out["error"].as_str() {
                eprintln!("✗ {err}");
                return Ok(1);
            }
            println!("Renamed {} account {name} to {to}.", app);
            Ok(0)
        }
        ConnectorAction::Disconnect { app, alias, yes } => {
            let path = connectors_path();
            let reg = read_connectors();
            let Some(hosted) = reg["hosted"].as_array() else {
                eprintln!("✗ Kein {app}-Account vorhanden.");
                return Ok(1);
            };
            let app_l = app.trim().to_lowercase();
            let mut found: Option<(usize, usize, String)> = None; // (connector_idx, account_idx, display)
            for (ci, c) in hosted.iter().enumerate() {
                if !c["slug"].as_str().unwrap_or("").eq_ignore_ascii_case(&app_l) {
                    continue;
                }
                let accounts = c["accounts"].as_array().cloned().unwrap_or_default();
                for (ai, acc) in accounts.iter().enumerate() {
                    let alias_v = acc["alias"].as_str().map(String::from);
                    let label_v = acc["label"].as_str().map(String::from);
                    let matches = match &alias {
                        Some(a) => alias_v.as_deref() == Some(a.trim()) || (alias_v.is_none() && label_v.as_deref() == Some(a.trim())),
                        None => true, // ohne --alias: einziger Account muss es sein (Prüfung unten)
                    };
                    if matches {
                        let display = alias_v.or(label_v).unwrap_or_else(|| "(unnamed)".into());
                        found = Some((ci, ai, display));
                        break;
                    }
                }
            }
            match found {
                None => {
                    eprintln!("✗ Kein {app}-Account vorhanden.");
                    Ok(1)
                }
                Some((ci, ai, display)) => {
                    if !yes && !confirm(&format!("Remove {} account {display}? This signs Hermes out of it.", app)) {
                        println!("Nothing removed.");
                        return Ok(0);
                    }
                    let mut new_reg = reg.clone();
                    if let Some(hosted) = new_reg["hosted"].as_array_mut()
                        && let Some(accs) = hosted.get_mut(ci).and_then(|c| c["accounts"].as_array_mut())
                    {
                        accs.remove(ai);
                    }
                    std::fs::write(&path, serde_json::to_string_pretty(&new_reg)?)?;
                    println!("Removed {} account {display}.", app);
                    Ok(0)
                }
            }
        }
    }
}

// ─────────────────────────────── insights ────────────────────────────────────

/// `hermes insights` — Nutzungs-Analyse aus der StateDb (echte SQL-Aggregationen).
pub fn cmd_insights(db: &StateDb, days: i64, source: Option<String>) -> Result<i32> {
    if db.session_count()? == 0 {
        println!("Keine Session-Daten vorhanden (state.db ist leer).");
        return Ok(0);
    }
    let report = db.get_usage_analytics(days)?;

    // Source-Filter: Sessions aus list_sessions() nach last_activity + source filtern.
    let window_start = now_secs() - (days.max(1) as f64 * 86400.0);
    let sessions_all = db.list_sessions()?;
    let in_window: Vec<_> = sessions_all.iter().filter(|s| s.last_activity_at >= window_start).collect();
    let source_l = source.as_deref().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let (sess_total, sess_source) = match &source_l {
        Some(src) => (in_window.len(), in_window.iter().filter(|s| s.source.to_lowercase() == *src).count()),
        None => (in_window.len(), 0),
    };

    println!("{}", format!("Hermes Insights — last {} day(s)", days.max(1)).bold());
    match &source_l {
        Some(src) => println!("  Sessions:      {sess_total} total, {sess_source} from source '{src}'"),
        None => println!("  Sessions:      {sess_total} (in window)"),
    }
    println!("  API calls:     {}", report["api_calls"].as_i64().unwrap_or(0));
    println!(
        "  Tokens in:     {:.0}",
        report["input_tokens"].as_f64().unwrap_or(0.0)
    );
    println!(
        "  Tokens out:    {:.0}",
        report["output_tokens"].as_f64().unwrap_or(0.0)
    );

    if let Some(models) = report["top_models"].as_array()
        && !models.is_empty() {
            println!("\n  Top models:");
            for m in models.iter().take(5) {
                println!(
                    "    {:<40} {:>12.0} tokens  ({} calls)",
                    m["name"].as_str().unwrap_or("?"),
                    m["tokens"].as_f64().unwrap_or(0.0),
                    m["count"].as_i64().unwrap_or(0)
                );
            }
        }
    if let Some(skills) = report["top_skills"].as_array()
        && !skills.is_empty() {
            println!("\n  Top tools/skills:");
            for s in skills.iter().take(5) {
                println!("    {:<40} {} actions", s["name"].as_str().unwrap_or("?"), s["actions"].as_i64().unwrap_or(0));
            }
        }
    if let Some(daily) = report["daily"].as_array()
        && !daily.is_empty() {
            println!("\n  Daily activity:");
            for d in daily.iter().rev().take(14) {
                println!(
                    "    {}  in={:.0} out={:.0}",
                    d["date"].as_str().unwrap_or("?"),
                    d["input_tokens"].as_f64().unwrap_or(0.0),
                    d["output_tokens"].as_f64().unwrap_or(0.0)
                );
            }
        }
    Ok(0)
}

// ─────────────────────────────── usage ───────────────────────────────────────

/// `hermes usage` — Provider-Konten-Limits (Quota-Fenster).
///
/// Ehrliche Seam (G1): Upstream holt die Quota-Daten live von den Provider-Endpoints
/// (Anthropic/OpenRouter/Codex/Nous). Der Rust-Fork hat noch keine account_usage-Integration,
/// daher kein Fake-Erfolg — stattdessen Hinweis auf `hermes insights` (lokale Token-Statistik).
pub fn cmd_usage(provider: Option<String>) -> Result<i32> {
    let p = provider.unwrap_or_else(|| "configured".into());
    eprintln!(
        "✗ Keine Account-Nutzung für Provider '{p}' verfügbar — die Rust-Fork hat noch keine \
         Provider-Usage-Endpoints (keine Credential-/Quota-Integration). Nutze `hermes insights` \
         für lokale Token-Statistiken."
    );
    Ok(1)
}

// ─────────────────────────────── monitoring ──────────────────────────────────

/// `hermes monitoring status` — Gateway-Monitoring-Postur aus der Config.
///
/// Fork-Semantik: Die Settings (`monitoring.*`) werden echt aus der StateDb-Config gelesen;
/// der OTel/OTLP-Exporter selbst existiert im Fork nicht → ehrliche Zeile statt Fake-Status (G1).
#[derive(Subcommand)]
pub enum MonitoringAction {
    /// Monitoring-Einstellungen, Export-State und Redaktions-Postur anzeigen
    Status,
}

pub fn cmd_monitoring_action(db: &StateDb, action: MonitoringAction) -> Result<i32> {
    match action {
        MonitoringAction::Status => cmd_monitoring_status(db),
    }
}

fn cmd_monitoring_status(db: &StateDb) -> Result<i32> {
    let cfg = |key: &str| db.get_config(key).ok().flatten();

    let gh_enabled = cfg("monitoring.gateway_health_export.enabled").as_deref() == Some("true");
    println!("{}", "Gateway monitoring".bold());
    println!(
        "  Health export:  {} (monitoring.gateway_health_export.enabled)",
        if gh_enabled { "enabled" } else { "disabled" }
    );
    if gh_enabled {
        let metrics = cfg("monitoring.gateway_health_export.metrics_enabled").as_deref() != Some("false");
        let interval = cfg("monitoring.gateway_health_export.export_interval_seconds")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        let diag = cfg("monitoring.gateway_health_export.diagnostic_events_enabled").as_deref() != Some("false");
        let warn_err = cfg("monitoring.gateway_health_export.warning_error_events_enabled").as_deref() != Some("false");
        let logs_interval = cfg("monitoring.gateway_health_export.logs_export_interval_seconds")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(5);
        println!(
            "    Metrics:            {} (interval {interval}s)",
            if metrics { "on" } else { "off" }
        );
        println!("    Diagnostic events:  {}", if diag { "on" } else { "off" });
        println!(
            "    Warning/error logs: {} (interval {logs_interval}s)",
            if warn_err { "on" } else { "off" }
        );
        println!("    Content safety:     always on (rendered messages are never exported)");
    }
    let otlp_enabled = cfg("monitoring.export.otlp.enabled").as_deref() == Some("true");
    match cfg("monitoring.export.otlp.endpoint") {
        Some(endpoint) if !endpoint.trim().is_empty() && otlp_enabled => {
            println!("  OTLP endpoint:  {endpoint}");
        }
        _ => println!("  OTLP endpoint:  not configured (monitoring.export.otlp)"),
    }
    // Ehrlich: Der Fork hat keinen OTel-SDK/OTLP-Exporter.
    println!("  OTel SDK:       not available in the Rust fork (no OTLP exporter yet — settings are stored, export is a seam)");
    println!("\n  Scope: gateway service health + redacted diagnostics only.");
    println!("  No prompts, messages, tool args/results, usage analytics, or traces.");
    Ok(0)
}

// ─────────────────────────────── vault ───────────────────────────────────────

/// `hermes vault` — Credential-/Secret-Speicher der StateDb (Stage B Backend).
///
/// Fork-Semantik (dokumentierte Abweichung): Upstream verwaltet ein verschlüsseltes
/// Autofill-Vault (Kinden/Labels/TCC-Keys) für browser_vault. Der Rust-Fork speichert
/// flache Key/Value-Credentials mit Owner/Source-Metadaten in der StateDb (`vault_items`,
/// identisch zum Gateway-RPC `vault.add/list/remove`). Werte werden standardmäßig maskiert,
/// wie upstream ("passwords are never shown").
#[derive(Subcommand)]
pub enum VaultAction {
    /// Credential/Secret speichern (key + value)
    Add {
        /// Schlüssel des Eintrags
        key: String,
        /// Wert (Secret)
        value: String,
        /// Owner-Metadatum (Default: admin)
        #[arg(long)]
        owner: Option<String>,
        /// Source-Metadatum (z. B. "cli")
        #[arg(long)]
        source: Option<String>,
    },
    /// Vault-Einträge anzeigen (Werte maskiert, außer --show-values)
    List {
        /// Werte unmaskiert anzeigen
        #[arg(long)]
        show_values: bool,
    },
    /// Eintrag nach Key entfernen
    Rm {
        /// Schlüssel des Eintrags
        key: String,
    },
    /// Vault sperren (Config-Flag vault.locked)
    Lock,
    /// Entsperrtes Vault wieder freigeben
    Unlock,
    /// Bekannte Sources auflisten
    Sources,
}

pub fn cmd_vault(db: &StateDb, action: VaultAction) -> Result<i32> {
    match action {
        VaultAction::Add { key, value, owner, source } => {
            if key.trim().is_empty() || value.is_empty() {
                eprintln!("✗ vault add: key und value erforderlich");
                return Ok(1);
            }
            db.vault_add(&key, &value, owner.as_deref(), source.as_deref())?;
            println!(
                "{} '{}' saved (owner={}, source={})",
                "✔".green(),
                key.bold(),
                owner.unwrap_or_else(|| "admin".into()),
                source.unwrap_or_else(|| "-".into())
            );
            Ok(0)
        }
        VaultAction::List { show_values } => {
            let items = db.vault_list(show_values)?;
            if items.is_empty() {
                println!("No vault items.");
                return Ok(0);
            }
            println!(
                "{:<32} {:<10} {:<12} {}",
                "KEY".bold(), "OWNER".bold(), "SOURCE".bold(), "VALUE".bold()
            );
            for i in &items {
                let value = match &i.value {
                    Some(v) => v.clone(),
                    None => "***".to_string(), // maskiert (Default, wie upstream)
                };
                println!(
                    "{:<32.32} {:<10.10} {:<12.12} {}",
                    i.key,
                    i.owner,
                    i.source.clone().unwrap_or_else(|| "-".into()),
                    value
                );
            }
            Ok(0)
        }
        VaultAction::Rm { key } => match db.vault_remove(&key)? {
            true => {
                println!("{} '{}' removed", "✔".green(), key);
                Ok(0)
            }
            false => {
                eprintln!("✗ '{key}' nicht im Vault gefunden.");
                Ok(1)
            }
        },
        VaultAction::Lock => {
            db.set_config("vault.locked", "1")?;
            println!("✓ Vault locked (vault.locked=1).");
            Ok(0)
        }
        VaultAction::Unlock => {
            db.set_config("vault.locked", "0")?;
            println!("✓ Vault unlocked (vault.locked=0).");
            Ok(0)
        }
        VaultAction::Sources => {
            let items = db.vault_list(false)?;
            let mut sources: Vec<String> = items.iter().filter_map(|i| i.source.clone()).collect();
            sources.sort();
            sources.dedup();
            if sources.is_empty() {
                println!("No sources recorded.");
            } else {
                for s in &sources {
                    println!("{s}");
                }
            }
            Ok(0)
        }
    }
}

// ─────────────────────────────── verify ──────────────────────────────────────

/// `hermes verify` — Projekt-Run-Rezept erkennen und Smoke-Testen.
///
/// Fork-Semantik: Parität zu upstream (Manifest `.hermes/environment.json` → statische
/// Erkennung; Phasen bootstrap→build→test→start+Readiness-Poll). Der Runner nutzt Shell-Ausführung
/// + HTTP-Polling (reqwest) — keine grok-cli-Abhängigkeiten.
#[derive(serde::Deserialize, serde::Serialize)]
struct VerifyRecipe {
    name: String,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    bootstrap: Vec<String>,
    #[serde(default)]
    build: Vec<String>,
    #[serde(default)]
    test: Vec<String>,
    start: Option<String>,
    port: Option<u16>,
    #[serde(default = "default_readiness")]
    readiness_path: String,
    #[serde(default)]
    evidence: Vec<String>,
}

fn default_kind() -> String {
    "unknown".into()
}
fn default_readiness() -> String {
    "/".into()
}

impl VerifyRecipe {
    /// Toleranter Loader (Parität `normalizeVerifyRecipe`: snake_case + camelCase-Aliase).
    fn from_value(v: &Value) -> Option<Self> {
        let name = v.get("name").or_else(|| v.get("appLabel"))?.as_str()?.trim().to_string();
        if name.is_empty() {
            return None;
        }
        // `kind` optional (Default "unknown", wie upstream normalizeVerifyRecipe).
        let kind = v
            .get("kind")
            .or_else(|| v.get("appKind"))
            .and_then(|k| k.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let as_strings = |key: &str, alias: &str| -> Vec<String> {
            let raw = v.get(key).or_else(|| v.get(alias));
            match raw {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(arr)) => arr.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                _ => Vec::new(),
            }
        };
        let port = v
            .get("port")
            .or_else(|| v.get("startPort"))
            .and_then(|p| p.as_u64())
            .filter(|p| *p > 0 && *p < 65536)
            .map(|p| p as u16);
        let readiness = v
            .get("readinessPath")
            .or_else(|| v.get("readiness_path"))
            .and_then(|r| r.as_str())
            .filter(|r| r.starts_with('/'))
            .unwrap_or("/")
            .to_string();
        Some(Self {
            name,
            kind: if kind.is_empty() { "unknown".into() } else { kind.to_string() },
            bootstrap: as_strings("bootstrap", "installCommands"),
            build: as_strings("build", "buildCommands"),
            test: as_strings("test", "testCommands"),
            start: v.get("start").or_else(|| v.get("startCommand")).and_then(|s| s.as_str()).map(String::from),
            port,
            readiness_path: readiness,
            evidence: as_strings("evidence", "evidence"),
        })
    }

    fn to_value(&self) -> Value {
        json!({
            "name": self.name,
            "kind": self.kind,
            "bootstrap": self.bootstrap,
            "build": self.build,
            "test": self.test,
            "start": self.start,
            "port": self.port,
            "readinessPath": self.readiness_path,
            "evidence": self.evidence,
        })
    }
}

fn manifest_path(root: &Path) -> PathBuf {
    root.join(".hermes").join("environment.json")
}

/// Manifest laden (gewinnt über Erkennung), sonst statische Erkennung.
fn load_or_detect_recipe(root: &Path) -> (Option<VerifyRecipe>, &'static str) {
    if let Ok(raw) = std::fs::read_to_string(manifest_path(root))
        && let Ok(v) = serde_json::from_str::<Value>(&raw) {
            // Verpackte Form {version, recipe} oder bare Recipe.
            let inner = v.get("recipe").unwrap_or(&v);
            if let Some(recipe) = VerifyRecipe::from_value(inner) {
                return (Some(recipe), "manifest");
            }
        }
    (detect_recipe(root), "detected")
}

/// Statische Rezept-Erkennung (vereinfachte Parität zu upstream `recipes.py`).
fn detect_recipe(root: &Path) -> Option<VerifyRecipe> {
    // Node.js
    if let Ok(pkg_raw) = std::fs::read_to_string(root.join("package.json"))
        && let Ok(pkg) = serde_json::from_str::<Value>(&pkg_raw) {
            let scripts = pkg.get("scripts").and_then(|s| s.as_object());
            let start_script = scripts.and_then(|s| s.get("start")).or_else(|| scripts.and_then(|s| s.get("dev")));
            let mut recipe = VerifyRecipe {
                name: "Node.js project".into(),
                kind: "node".into(),
                bootstrap: vec!["npm install".into()],
                build: Vec::new(),
                test: Vec::new(),
                start: None,
                port: Some(3000),
                readiness_path: "/".into(),
                evidence: vec!["Detected package.json".into()],
            };
            if scripts.map(|s| s.contains_key("test")).unwrap_or(false) {
                recipe.test.push("npm test".into());
            }
            if let Some(s) = start_script.and_then(|v| v.as_str()) {
                recipe.start = Some(format!("npm run {s}"));
            }
            return Some(recipe);
        }
    // Python
    let pyproject = std::fs::read_to_string(root.join("pyproject.toml")).ok();
    let requirements = std::fs::read_to_string(root.join("requirements.txt")).ok();
    if pyproject.is_some() || requirements.is_some() || root.join("setup.py").exists() {
        let install = if pyproject.is_some() && requirements.is_none() {
            "pip install -e ."
        } else {
            "pip install -r requirements.txt"
        };
        let mut recipe = VerifyRecipe {
            name: "Python project".into(),
            kind: "python".into(),
            bootstrap: vec![install.into()],
            build: Vec::new(),
            test: Vec::new(),
            start: None,
            port: None,
            readiness_path: "/".into(),
            evidence: vec!["Detected pyproject.toml/requirements.txt".into()],
        };
        if root.join("manage.py").exists() {
            recipe.test.push("python manage.py test".into());
        } else {
            let lower = format!("{:?}\n{:?}", pyproject, requirements).to_lowercase();
            if lower.contains("pytest") || root.join("tests").is_dir() {
                recipe.test.push("pytest".into());
            }
        }
        return Some(recipe);
    }
    // Single-Manifest-Toolchains (Reihenfolge wie upstream)
    let simple: &[(&str, &str, &str, &str, Option<&str>)] = &[
        ("go.mod", "Go project", "go build ./...", "go test ./...", Some("go run .")),
        ("Cargo.toml", "Rust project", "cargo build", "cargo test", Some("cargo run")),
    ];
    for (manifest, label, build, test, start) in simple {
        if root.join(manifest).exists() {
            return Some(VerifyRecipe {
                name: (*label).into(),
                kind: manifest.split('.').next().unwrap_or("").to_lowercase(),
                bootstrap: Vec::new(),
                build: vec![(*build).into()],
                test: vec![(*test).into()],
                start: start.map(|s| s.to_string()),
                port: None,
                readiness_path: "/".into(),
                evidence: vec![format!("Detected {manifest}")],
            });
        }
    }
    if root.join("pom.xml").exists() {
        return Some(VerifyRecipe {
            name: "Maven project".into(),
            kind: "maven".into(),
            bootstrap: Vec::new(),
            build: vec!["mvn package".into()],
            test: vec!["mvn test".into()],
            start: None,
            port: None,
            readiness_path: "/".into(),
            evidence: vec!["Detected pom.xml".into()],
        });
    }
    if root.join("build.gradle").exists() || root.join("build.gradle.kts").exists() {
        let gradle = if cfg!(windows) && root.join("gradlew.bat").exists() { "gradlew.bat" } else if root.join("gradlew").exists() { "./gradlew" } else { "gradle" };
        return Some(VerifyRecipe {
            name: "Gradle project".into(),
            kind: "gradle".into(),
            bootstrap: Vec::new(),
            build: vec![format!("{gradle} build")],
            test: vec![format!("{gradle} test")],
            start: None,
            port: None,
            readiness_path: "/".into(),
            evidence: vec!["Detected build.gradle".into()],
        });
    }
    if root.join("Makefile").exists() {
        return Some(VerifyRecipe {
            name: "Makefile-driven project".into(),
            kind: "make".into(),
            bootstrap: Vec::new(),
            build: vec!["make".into()],
            test: Vec::new(),
            start: None,
            port: None,
            readiness_path: "/".into(),
            evidence: vec!["Detected Makefile".into()],
        });
    }
    None
}

struct PhaseResult {
    phase: String,
    command: String,
    ok: bool,
    timed_out: bool,
    duration_secs: f64,
    output_tail: String,
}

/// Shell-Befehl mit Timeout ausführen (Windows: `cmd /C`, Unix: `sh -c`).
/// Output geht in Temp-Dateien (keine Pipes → kein Buffer-Deadlock bei langen Builds).
async fn run_phase(phase: &str, command: &str, cwd: &Path, timeout_secs: f64) -> PhaseResult {
    let started = std::time::Instant::now();
    let scratch = std::env::temp_dir().join(format!("hermes-verify-{}-{}", phase, std::process::id()));
    let out_file = scratch.with_extension("out");
    let err_file = scratch.with_extension("err");

    // Output in Temp-Dateien (keine Pipes → kein Buffer-Deadlock bei langen Builds);
    // falls die Datei nicht angelegt werden kann, fällt auf /dev/null zurück.
    let out_stdio: std::process::Stdio = match std::fs::File::create(&out_file) {
        Ok(f) => f.into(),
        Err(_) => std::process::Stdio::null(),
    };
    let err_stdio: std::process::Stdio = match std::fs::File::create(&err_file) {
        Ok(f) => f.into(),
        Err(_) => std::process::Stdio::null(),
    };

    let spawn = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", command])
            .current_dir(cwd)
            .stdout(out_stdio)
            .stderr(err_stdio)
            .spawn()
    } else {
        std::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .current_dir(cwd)
            .stdout(out_stdio)
            .stderr(err_stdio)
            .spawn()
    };

    let mut child = match spawn {
        Ok(c) => c,
        Err(e) => {
            return PhaseResult {
                phase: phase.into(),
                command: command.into(),
                ok: false,
                timed_out: false,
                duration_secs: started.elapsed().as_secs_f64(),
                output_tail: format!("spawn failed: {e}"),
            };
        }
    };

    // Polling-Loop mit Deadline (try_wait statt blockierendem wait; async tokio::time::sleep).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(timeout_secs);
    let mut status: Option<std::process::ExitStatus> = None;
    while status.is_none() {
        match child.try_wait() {
            Ok(Some(s)) => status = Some(s),
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&out_file);
                    let _ = std::fs::remove_file(&err_file);
                    return PhaseResult {
                        phase: phase.into(),
                        command: command.into(),
                        ok: false,
                        timed_out: true,
                        duration_secs: started.elapsed().as_secs_f64(),
                        output_tail: format!("timed out after {:.0}s", timeout_secs),
                    };
                }
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
            Err(e) => {
                let _ = std::fs::remove_file(&out_file);
                let _ = std::fs::remove_file(&err_file);
                return PhaseResult {
                    phase: phase.into(),
                    command: command.into(),
                    ok: false,
                    timed_out: false,
                    duration_secs: started.elapsed().as_secs_f64(),
                    output_tail: format!("wait error: {e}"),
                };
            }
        }
    }
    let Some(status) = status else {
        let _ = std::fs::remove_file(&out_file);
        let _ = std::fs::remove_file(&err_file);
        return PhaseResult {
            phase: phase.into(),
            command: command.into(),
            ok: false,
            timed_out: false,
            duration_secs: started.elapsed().as_secs_f64(),
            output_tail: "process exited without status".into(),
        };
    };

    // Output-Tail sammeln (letzte ~2 KB von stdout + stderr bei Fehlern).
    let mut tail = String::new();
    if let Ok(raw) = std::fs::read(&out_file) {
        tail.push_str(&String::from_utf8_lossy(&raw));
    }
    if !status.success()
        && let Ok(raw) = std::fs::read(&err_file) {
            tail.push('\n');
            tail.push_str(&String::from_utf8_lossy(&raw));
        }
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_file(&err_file);
    let tail: String = tail.chars().rev().take(2048).collect::<String>().chars().rev().collect();
    PhaseResult {
        phase: phase.into(),
        command: command.into(),
        ok: status.success(),
        timed_out: false,
        duration_secs: started.elapsed().as_secs_f64(),
        output_tail: tail.trim_end().to_string(),
    }
}

/// Readiness-Poll: HTTP-GET bis 2xx oder Timeout (async — reqwest).
async fn poll_readiness(port: u16, path: &str, timeout_secs: f64) -> (bool, String) {
    let url = format!("http://127.0.0.1:{port}{path}");
    let client = match reqwest::Client::builder().timeout(std::time::Duration::from_millis(1500)).build() {
        Ok(c) => c,
        Err(e) => return (false, format!("client error: {e}")),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(timeout_secs);
    loop {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => return (true, format!("ready (HTTP {})", resp.status())),
            _ => {}
        }
        if std::time::Instant::now() > deadline {
            return (false, "timeout".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// `hermes verify` — Rezept erkennen + Phasen ausführen.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_verify(
    path: Option<PathBuf>,
    detect_only: bool,
    save: bool,
    skip_start: bool,
    phases_filter: Vec<String>,
    port_override: Option<u16>,
    phase_timeout: f64,
    ready_timeout: f64,
    json_flag: bool,
) -> Result<i32> {
    let root = path.unwrap_or_else(|| PathBuf::from(".")).canonicalize().unwrap_or_else(|_| PathBuf::from("."));
    if !root.is_dir() {
        eprintln!("Fehler: kein Verzeichnis: {}", root.display());
        return Ok(2);
    }

    let (recipe_opt, source) = load_or_detect_recipe(&root);
    let Some(mut recipe) = recipe_opt else {
        if json_flag {
            println!("{}", json!({ "ok": false, "error": "no-recipe", "root": root.to_string_lossy() }));
        } else {
            eprintln!(
                "No recognizable project found at {}.\nCreate {} to define a recipe manually.",
                root.display(),
                manifest_path(&root).display()
            );
        }
        return Ok(1);
    };

    if let Some(p) = port_override {
        recipe.port = Some(p);
    }
    if save {
        std::fs::create_dir_all(root.join(".hermes"))?;
        let payload = json!({ "version": 1, "recipe": recipe.to_value(), "updatedAt": chrono::Utc::now().to_rfc3339() });
        std::fs::write(manifest_path(&root), serde_json::to_string_pretty(&payload)?)?;
        if !json_flag {
            println!("Saved manifest: {}", manifest_path(&root).display());
        }
    }

    if detect_only {
        let out = json!({ "source": source, "recipe": recipe.to_value() });
        println!("{}", if json_flag { out.to_string() } else { serde_json::to_string_pretty(&out)? });
        return Ok(0);
    }

    // Phasen zusammenstellen (Reihenfolge bootstrap→build→test→start), Filter anwenden.
    let mut phases: Vec<(String, String)> = Vec::new();
    for c in &recipe.bootstrap {
        phases.push(("bootstrap".into(), c.clone()));
    }
    for c in &recipe.build {
        phases.push(("build".into(), c.clone()));
    }
    for c in &recipe.test {
        phases.push(("test".into(), c.clone()));
    }
    if let Some(s) = &recipe.start
        && !skip_start {
            phases.push(("start".into(), s.clone()));
        }
    let filtered: Vec<(String, String)> = if phases_filter.is_empty() {
        phases
    } else {
        phases.into_iter().filter(|(p, _)| phases_filter.iter().any(|f| f == p)).collect()
    };

    let mut results: Vec<PhaseResult> = Vec::new();
    let mut readiness: Option<(bool, String)> = None;
    for (phase_name, command) in &filtered {
        if phase_name == "start"
            && let Some(port) = recipe.port
        {
            // Start-Phase mit Readiness-Poll: Prozess im Hintergrund starten.
            let mut child = if cfg!(windows) {
                std::process::Command::new("cmd")
                    .args(["/C", command])
                    .current_dir(&root)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            } else {
                std::process::Command::new("sh")
                    .arg("-c")
                    .arg(command)
                    .current_dir(&root)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            };
            let started = std::time::Instant::now();
            match &mut child {
                Ok(c) => {
                    let (ready, detail) = poll_readiness(port, &recipe.readiness_path, ready_timeout).await;
                    let _ = c.kill();
                    let _ = c.wait();
                    readiness = Some((ready, detail));
                    results.push(PhaseResult {
                        phase: "start".into(),
                        command: command.clone(),
                        ok: ready,
                        timed_out: !ready,
                        duration_secs: started.elapsed().as_secs_f64(),
                        output_tail: String::new(),
                    });
                }
                Err(e) => {
                    results.push(PhaseResult {
                        phase: "start".into(),
                        command: command.clone(),
                        ok: false,
                        timed_out: false,
                        duration_secs: started.elapsed().as_secs_f64(),
                        output_tail: format!("spawn failed: {e}"),
                    });
                }
            }
        } else if phase_name == "start" {
            // Start ohne Port: Prozess muss kurz überleben (vereinfachte Readiness).
            let r = run_phase("start", command, &root, ready_timeout.min(15.0)).await;
            results.push(r);
        } else {
            let r = run_phase(phase_name, command, &root, phase_timeout).await;
            if !r.ok && json_flag {
                // JSON-Modus: trotzdem weiter (Report enthält alle Phasen).
            }
            results.push(r);
        }
    }

    let ok = results.iter().all(|r| r.ok) && readiness.as_ref().map(|(ready, _)| *ready).unwrap_or(true);

    if json_flag {
        let payload = json!({
            "ok": ok,
            "source": source,
            "recipe": recipe.to_value(),
            "phases": results.iter().map(|r| json!({
                "phase": r.phase, "command": r.command, "ok": r.ok,
                "timed_out": r.timed_out, "duration": (r.duration_secs * 10.0).round() / 10.0,
            })).collect::<Vec<_>>(),
            "readiness": readiness.as_ref().map(|(ready, detail)| json!({ "ready": ready, "detail": detail })),
        });
        println!("{}", payload);
    } else {
        println!("Recipe: {} ({}) — source: {}", recipe.name.bold(), recipe.kind, source);
        println!();
        if results.is_empty() {
            println!("  (no phases executed)");
        } else {
            let width = results.iter().map(|r| r.phase.len()).max().unwrap_or(5).max(5);
            for r in &results {
                let status = if r.ok { "PASS" } else if r.timed_out { "TIMEOUT" } else { "FAIL" };
                println!(
                    "  {:width$}  {:<7}  {:>6.1}s  {}",
                    r.phase,
                    status,
                    r.duration_secs,
                    r.command
                );
            }
        }
        if let Some((ready, detail)) = &readiness {
            println!();
            println!("Readiness: {} -> {}", format!("http://127.0.0.1:{}/", recipe.port.unwrap_or(8000)).cyan(), if *ready { "ready" } else { detail });
        }
        let failed: Vec<&PhaseResult> = results.iter().filter(|r| !r.ok).collect();
        println!();
        println!("Result: {}", if ok { "OK".green() } else { "FAILED".red() });
        for r in &failed {
            if !r.output_tail.is_empty() {
                println!("\n--- output tail: {} ({}) ---", r.phase, r.command);
                println!("{}", r.output_tail);
            }
        }
    }
    Ok(if ok { 0 } else { 1 })
}

// ─────────────────────────────── Phase 6: analyze logs ───────────────────────

#[derive(Subcommand)]
pub(crate) enum AnalyzeAction {
    /// Analysiert lokale Chat-Logs (streng lesend) auf KV-Cache, Tool-Loops, Feedback & Config-Konflikte
    Logs {
        /// Zeitraum in Tagen (0 = gesamter Verlauf, Default: 30)
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// Vollständigen Bericht als JSON ausgeben
        #[arg(long)]
        json: bool,
        /// Optionaler Zielpfad für Markdown-Bericht
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
}

pub(crate) fn cmd_analyze(db: &StateDb, action: AnalyzeAction) -> Result<i32> {
    match action {
        AnalyzeAction::Logs {
            days,
            json: as_json,
            markdown,
        } => {
            let report = db.get_chat_log_optimization_report(days)?;
            if let Some(md_path) = markdown {
                if let Some(parent) = md_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&md_path, report.to_markdown())
                    .with_context(|| format!("Konnte Markdown-Bericht nicht schreiben: {}", md_path.display()))?;
                println!(
                    "{} Markdown-Optimierungsbericht geschrieben: {}",
                    "✓".green().bold(),
                    md_path.display()
                );
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", report.to_markdown());
            }
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pets_remove_rejects_traversal_and_empty_slugs() {
        let _lock = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());
        let canary = tmp.path().join("canary.txt");
        std::fs::write(&canary, "must-survive").unwrap();
        let db = StateDb::open_in_memory().unwrap();

        for bad in ["", ".", "..", "../canary.txt", "a/b", "a\\b", "foo:bar"] {
            let code = cmd_pets(&db, PetAction::Remove { slug: bad.to_string() }).unwrap();
            assert_eq!(code, 1, "bad slug must fail cleanly: {bad}");
            assert!(canary.exists(), "bad slug must never delete outside pets_dir");
        }
    }

    #[test]
    fn cmd_import_rejects_zip_traversal_and_drive_prefixes_and_imports_clean() {
        let _lock = crate::test_env::ENV_LOCK.blocking_lock();
        let tmp = tempfile::tempdir().unwrap();
        let _guard = crate::test_env::EnvGuard::set_isolated(tmp.path());

        let evil_zip = tmp.path().join("evil.zip");
        {
            let f = std::fs::File::create(&evil_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"pwn").unwrap();
            zw.start_file("state/C:drive.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"pwn").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(cmd_import(&evil_zip, true).unwrap(), 0);
        assert!(!tmp.path().parent().unwrap().join("escape.txt").exists());
        assert!(!tmp.path().join("C:drive.txt").exists());

        let clean_zip = tmp.path().join("clean.zip");
        {
            let f = std::fs::File::create(&clean_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("state/SOUL.md", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"# Clean Persona\n").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(cmd_import(&clean_zip, true).unwrap(), 0);
        assert!(tmp.path().join("SOUL.md").is_file());

        // M-7a: Reject zip archives containing symlink entries
        let symlink_zip = tmp.path().join("symlink.zip");
        {
            let f = std::fs::File::create(&symlink_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.add_symlink(
                "state/evil_link",
                "/etc/passwd",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let sym_err = cmd_import(&symlink_zip, true).unwrap_err();
        assert!(sym_err.to_string().contains("Symlink"));

        // M-7b: Enforce max entry count and cumulative extracted byte limit (zip-bomb defense)
        let bomb_zip = tmp.path().join("bomb.zip");
        {
            let f = std::fs::File::create(&bomb_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            for idx in 0..3 {
                zw.start_file(
                    format!("state/f{idx}.txt"),
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
                zw.write_all(&[b'x'; 40]).unwrap();
            }
            zw.finish().unwrap();
        }
        let entry_err = import_zip_with_limits(&bomb_zip, true, 2, 1024, 4096).unwrap_err();
        assert!(entry_err.to_string().contains("zu viele Einträge"));

        let byte_err = import_zip_with_limits(&bomb_zip, true, 100, 1024, 80).unwrap_err();
        assert!(byte_err.to_string().contains("kumulatives Extraktionslimit"));
        assert!(!tmp.path().join("f2.txt").exists());
    }

    #[tokio::test]
    async fn v059_run_phase_async_reports_success_and_failure_without_panicking() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_res = run_phase("test_ok", "echo hello_phase", tmp.path(), 10.0).await;
        assert!(ok_res.ok, "expected success: {}", ok_res.output_tail);
        assert!(!ok_res.timed_out);
        assert!(ok_res.output_tail.contains("hello_phase"));

        let fail_res = run_phase("test_fail", "exit 1", tmp.path(), 10.0).await;
        assert!(!fail_res.ok);
        assert!(!fail_res.timed_out);
    }
}
