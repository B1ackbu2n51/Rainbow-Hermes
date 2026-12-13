//! Build-Script für den Self-Contained-Installer.
//!
//! Der Installer EMBEDDET die benötigten Komponenten (hermes-desktop.exe, hermes-cli.exe)
//! per `include_bytes!`, damit eine einzige EXE offline alles in das Setup-Verzeichnis
//! legt. WP-9.1: Die Einbettquelle ist das SNAPSHOT-Verzeichnis crates/hermes-installer/payload/,
//! das build.ps1 VOR dem Build aus target/<triple>/<profile>/ syncht (Hash-vergleichsgesteuert).
//! Grund: include_bytes! im selben cargo-Lauf wie die Komponenten ist ein Race (keine
//! Dep-Kante), und tauri_build lässt hermes-desktop pro cargo-Prozess neu validieren.

use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    // crates/hermes-installer → Workspace-Root (Hermes_rust)
    let workspace_root: PathBuf = Path::new(&manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            [Path::new(&manifest_dir), Path::new(".."), Path::new("..")]
                .iter()
                .collect()
        });
        // ── WP-9.1: Payload aus Snapshot-Verzeichnis (crates/hermes-installer/payload/) ──
    // build.ps1 syncht VOR dem Build target/<triple>/<profile>/ → payload/ (nur bei Hash-
    // Änderung). Installer UND bin/-Kopien speisen aus derselben Quelle — die eingebettete
    // Payload ist damit pro Lauf deterministisch und konsistent, egal ob cargo im selben
    // Run Komponenten neu validiert/verlinkt.
    // ── WP-9.1 + Linux: Payload aus passendem Snapshot-Verzeichnis laden ──
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_else(|_| "windows".to_string());
    let (payload_dir, components): (PathBuf, [(&str, &str); 2]) = if target_os == "windows" {
        (
            workspace_root
                .join("crates")
                .join("hermes-installer")
                .join("payload"),
            [
                ("hermes-desktop.exe", "HERMES_DESKTOP_EXE"),
                ("hermes-cli.exe", "HERMES_CLI_EXE"),
            ],
        )
    } else {
        (
            workspace_root
                .join("crates")
                .join("hermes-installer")
                .join("payload-linux"),
            [
                ("hermes-desktop", "HERMES_DESKTOP_EXE"),
                ("hermes-cli", "HERMES_CLI_EXE"),
            ],
        )
    };

    for (file, var) in components {
        let p = payload_dir.join(file);
        if !p.is_file() {
            let hint = if target_os == "windows" {
                "Erst `build.ps1` ausführen (syncht die Komponenten nach crates/hermes-installer/payload/)."
            } else {
                "Erst `build-linux.ps1` bzw. `scripts/build-linux-inner.sh` ausführen (syncht die Linux-Binaries nach crates/hermes-installer/payload-linux/)."
            };
            eprintln!(
                "\n[hermes-installer] Payload fehlt: {}\n  → {hint}",
                p.display()
            );
            std::process::exit(1);
        }
        println!("cargo:rerun-if-changed={}", p.display());
        println!("cargo:rustc-env={}={}", var, p.display());
    }

    // Rebuild-Trigger ist oben je aufgelöstem Pfad gesetzt (preset oder Kandidat).

    // ── Default-State-Bundle (Skills, Plugins, Config-Saat) ────────────────
    // default-state/ wird rekursiv eingebettet; build.rs generiert OUT_DIR/state_files.rs
    // mit `pub const EMBEDDED_STATE: &[(&str, &[u8])]` (relativer Pfad → Bytes).
    // HERMES_BUILD_VARIANT=standard (Default): ohne private timeline-* Skills.
    // HERMES_BUILD_VARIANT=tl: mischt zusätzlich local-tl/skills & local-tl/default-state-skills ein.
    println!("cargo:rerun-if-env-changed=HERMES_BUILD_VARIANT");
    println!("cargo:rerun-if-env-changed=HERMES_TL_DIR");
    let variant = std::env::var("HERMES_BUILD_VARIANT")
        .unwrap_or_else(|_| "standard".to_string())
        .trim()
        .to_ascii_lowercase();
    let is_tl = variant == "tl";
    println!(
        "cargo:rustc-env=HERMES_BUILD_VARIANT={}",
        if is_tl { "tl" } else { "standard" }
    );

    let state_dir = workspace_root.join("default-state");
    if !state_dir.is_dir() {
        eprintln!("\n[hermes-installer] Fehlschlag: {:?} fehlt.\n", state_dir);
        std::process::exit(1);
    }

    let mut file_map: std::collections::BTreeMap<String, PathBuf> = std::collections::BTreeMap::new();
    fn walk_state(
        dir: &Path,
        base: &Path,
        prefix: &str,
        skip_timeline: bool,
        out: &mut std::collections::BTreeMap<String, PathBuf>,
    ) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk_state(&p, base, prefix, skip_timeline, out);
                } else if let Ok(rel) = p.strip_prefix(base) {
                    let rel_norm = format!("{}{}", prefix, rel.to_string_lossy().replace('\\', "/"));
                    if rel_norm.ends_with(".db")
                        || rel_norm.ends_with(".db-shm")
                        || rel_norm.ends_with(".db-wal")
                        || rel_norm.ends_with(".db-journal")
                    {
                        continue;
                    }
                    if let Some(fname) = p.file_name().and_then(|s| s.to_str())
                        && matches!(
                            fname.to_ascii_lowercase().as_str(),
                            "memory.md" | "user.md" | "memory_archive.md" | "folder_memory.md"
                        )
                    {
                        continue;
                    }
                    if skip_timeline
                        && (rel_norm.starts_with("skills/timeline-")
                            || rel_norm.starts_with("skills/tl-path-init/"))
                    {
                        continue;
                    }
                    out.insert(rel_norm, p);
                }
            }
        }
    }
    walk_state(&state_dir, &state_dir, "", !is_tl, &mut file_map);

    if is_tl {
        let local_tl = std::env::var("HERMES_TL_DIR")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| {
                let p = workspace_root.join("local-tl");
                p.is_dir().then_some(p)
            })
            .or_else(|| {
                workspace_root
                    .parent()
                    .map(|p| p.join("Hermes_releases").join("local-tl"))
                    .filter(|p| p.is_dir())
            })
            .or_else(|| {
                let p = PathBuf::from("/local-tl");
                p.is_dir().then_some(p)
            });

        if let Some(tl_root) = local_tl {
            let tl_skills = tl_root.join("skills");
            if tl_skills.is_dir() {
                println!("cargo:rerun-if-changed={}", tl_skills.display());
                walk_state(&tl_skills, &tl_skills, "skills/", false, &mut file_map);
            }
            let tl_default_skills = tl_root.join("default-state-skills");
            if tl_default_skills.is_dir() {
                println!("cargo:rerun-if-changed={}", tl_default_skills.display());
                walk_state(
                    &tl_default_skills,
                    &tl_default_skills,
                    "skills/",
                    false,
                    &mut file_map,
                );
            }
        }
    }

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");

    if is_tl {
        let base_seed_path = state_dir.join("capability-seed.json");
        if let Ok(raw_seed) = std::fs::read_to_string(&base_seed_path) {
            let tl_seed = raw_seed
                .replace("\"build.variant\": \"standard\"", "\"build.variant\": \"tl\"")
                .replace(
                    "\"plugin.timeline-erp-sync.enabled\": \"false\"",
                    "\"plugin.timeline-erp-sync.enabled\": \"true\"",
                )
                .replace(
                    "\"skill.timeline-customization.enabled\": \"false\"",
                    "\"skill.timeline-customization.enabled\": \"true\"",
                )
                .replace(
                    "\"toolset.timeline\": \"false\"",
                    "\"toolset.timeline\": \"true\"",
                );
            let tl_seed_out = Path::new(&out_dir).join("capability-seed-tl.json");
            std::fs::write(&tl_seed_out, tl_seed)
                .expect("OUT_DIR/capability-seed-tl.json nicht schreibbar");
            println!("cargo:rerun-if-changed={}", base_seed_path.display());
            file_map.insert("capability-seed.json".to_string(), tl_seed_out);
        }
    }

    let files: Vec<(String, PathBuf)> = file_map.into_iter().collect();

    let mut rs = String::from(
        "// Auto-generiert von build.rs — Default-State-Bundle (default-state/).\n\
         pub const EMBEDDED_STATE: &[(&str, &[u8])] = &[\n",
    );
    for (i, (rel, abs)) in files.iter().enumerate() {
        let var = format!("STATE_FILE_{}", i);
        println!("cargo:rustc-env={}={}", var, abs.display());
        rs.push_str(&format!(
            "    ({:?}, include_bytes!(env!(\"{}\"))),\n",
            rel, var
        ));
    }
    rs.push_str("];\n");
    std::fs::write(Path::new(&out_dir).join("state_files.rs"), rs)
        .expect("OUT_DIR/state_files.rs nicht schreibbar");

    for (_, abs) in &files {
        println!("cargo:rerun-if-changed={}", abs.display());
    }
}
