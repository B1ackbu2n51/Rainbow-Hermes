//! Build-Script für Build-Info-Stamping (WP-9.1): `GIT_SHA_SHORT`.
//!
//! Reine std-Umsetzung ohne zusätzliche Dependencies: löst `.git/HEAD` des
//! Workspace-Roots in eine kurze SHA auf; liefert "unknown", wenn kein VCS
//! vorhanden ist (z. B. Quell-Tarball). Bewusst OHNE Build-Datum, damit
//! Builds reproduzierbar bleiben — die SHA ist das aussagekräftige Merkmal.

use std::path::{Path, PathBuf};

fn repo_root() -> Option<PathBuf> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    // crates/hermes-gateway → Workspace-Root (Hermes_rust)
    Some([Path::new(&manifest), Path::new(".."), Path::new("..")].iter().collect())
}

fn git_short_sha(root: &Path) -> Option<String> {
    let git = root.join(".git");
    let head = std::fs::read_to_string(git.join("HEAD")).ok()?;
    let line = head.trim();
    let sha_full = if let Some(ref_path) = line.strip_prefix("ref: ") {
        let direct = git.join(ref_path);
        match std::fs::read_to_string(&direct).ok() {
            Some(c) => c.trim().to_string(),
            None => {
                // packed-refs: Zeilen "<sha> <vollständiger ref>"
                for l in std::fs::read_to_string(git.join("packed-refs")).ok()?.lines() {
                    let mut parts = l.splitn(2, ' ');
                    let (sha, r) = match (parts.next(), parts.next()) {
                        (Some(s), Some(r)) => (s.trim(), r.trim()),
                        _ => continue,
                    };
                    if r == ref_path && !sha.starts_with('#') {
                        return Some(sha.chars().take(12).collect());
                    }
                }
                return None;
            }
        }
    } else {
        // Detached HEAD: SHA liegt direkt in der Datei.
        line.to_string()
    };
    if sha_full.len() < 7 {
        return None;
    }
    Some(sha_full.chars().take(12).collect())
}

fn main() {
    let sha = repo_root()
        .and_then(|r| git_short_sha(&r))
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=GIT_SHA_SHORT={sha}");
    println!("cargo:rerun-if-changed=../hermes-desktop/ui");
    if let Some(r) = &repo_root() {
        // Rebuild-Trigger bei neuen Commits. WICHTIG: .git/HEAD enthält bei Branch-Checkout
        // nur "ref: refs/heads/<name>" und ändert sich dabei NICHT — ohne die zusätzlich
        // überwachte Ref-Datei (und packed-refs) würde das Skript nie neu laufen und der
        // SHA-Stempel veralten.
        let git = r.join(".git");
        println!("cargo:rerun-if-changed={}", git.join("HEAD").display());
        if let Ok(head) = std::fs::read_to_string(git.join("HEAD"))
            && let Some(ref_path) = head.trim().strip_prefix("ref: ")
        {
            println!("cargo:rerun-if-changed={}", git.join(ref_path).display());
        }
        println!("cargo:rerun-if-changed={}", git.join("packed-refs").display());
    }
}
