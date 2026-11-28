//! WP-7.1a: Integration tests für die Skills-Hub-/Curator-Routen (alle 13 Handler).
//!
//! Jeder Test startet ein isoliertes Gateway mit `RUSTY_HERMES_HOME=<tempdir>` — der
//! Skills-Store liegt dann unter `<tempdir>/skills` und berührt nie das echte Verzeichnis.
//! Die Mock-Source (`mock`) liefert deterministisch drei Skills:
//! `mock/test-skill-alpha|beta|gamma`.

use std::time::Duration;

use anyhow::{Context, Result};
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};
use tempfile::TempDir;

/// Serialisiert die RUSTY_HERMES_HOME-manipulierenden Tests (Env ist prozessglobal).
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Starts a rig whose skills dir is isolated under a fresh tempdir.
async fn start_isolated_rig() -> Result<(hermes_testkit::GatewayHandle, TempDir)> {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().context("temp skills root")?;
    unsafe { std::env::set_var("RUSTY_HERMES_HOME", tmp.path()) };
    let handle = GatewayRig::start()
        .await
        .inspect_err(|_| unsafe { std::env::remove_var("RUSTY_HERMES_HOME") })?;
    Ok((handle, tmp))
}

/// Runs `fut` under a timeout; on expiry fails with `{label} timed out`.
async fn run_with_timeout<F>(secs: u64, label: &str, fut: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
}

/// GET /api/skills/hub/official + /sources — Mock-Katalog (3 Skills) und Adapter-Liste.
#[tokio::test]
async fn hub_official_and_sources() -> Result<()> {
    run_with_timeout(120, "hub official/sources test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        let official: Value = client
            .get(format!("{base}/api/skills/hub/official"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(official["ok"], true, "{official}");
        let skills = official["skills"].as_array().context("skills array")?;
        assert_eq!(skills.len(), 3, "{official}");
        for s in skills {
            assert_eq!(s["source"], "official");
            assert!(s["identifier"].as_str().unwrap().starts_with("mock/"), "{s}");
        }

        let sources: Value = client
            .get(format!("{base}/api/skills/hub/sources"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(sources["ok"], true);
        let ids: Vec<&str> = sources["sources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert!(ids.contains(&"mock"), "{sources}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// GET /api/skills/hub/search — leer ohne Query, Treffer mit Query, Limit wird beachtet.
#[tokio::test]
async fn hub_search_empty_and_hit() -> Result<()> {
    run_with_timeout(120, "hub search test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Ohne Query → leeres Ergebnis (aber ok).
        let empty: Value = client
            .get(format!("{base}/api/skills/hub/search"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(empty["ok"], true);
        assert_eq!(empty["results"].as_array().unwrap().len(), 0);

        // Query "alpha" → genau ein Treffer.
        let hit: Value = client
            .get(format!("{base}/api/skills/hub/search"))
            .query(&[("q", "alpha")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(hit["ok"], true, "{hit}");
        let results = hit["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{hit}");
        assert_eq!(results[0]["identifier"], "mock/test-skill-alpha");

        // Limit=1 begrenzt die Trefferzahl (alle drei Namen enthalten "test").
        let limited: Value = client
            .get(format!("{base}/api/skills/hub/search"))
            .query(&[("q", "test"), ("limit", "1")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(limited["results"].as_array().unwrap().len(), 1, "{limited}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Install → (visible locally) → update → uninstall → Fehlerpfade.
#[tokio::test]
async fn hub_install_update_uninstall_roundtrip() -> Result<()> {
    run_with_timeout(180, "hub install roundtrip test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Install aus der Mock-Source.
        let installed: Value = client
            .post(format!("{base}/api/skills/hub/install"))
            .json(&json!({ "identifier": "mock/test-skill-beta" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(installed["ok"], true, "{installed}");
        assert_eq!(installed["name"], "test-skill-beta");
        let path = installed["path"].as_str().context("missing path")?.to_string();
        assert!(std::path::Path::new(&path).exists(), "installierte Datei muss existieren: {path}");

        // Lokal sichtbar.
        let list: Value = client.get(format!("{base}/api/skills")).send().await?.json().await?;
        assert_eq!(list["count"], 1, "{list}");
        assert_eq!(list["skills"][0]["name"], "test-skill-beta");

        // Update: Mock-Source liefert das installierte Skill erneut → 1 aktualisiert.
        let updated: Value = client
            .post(format!("{base}/api/skills/hub/update"))
            .json(&json!({}))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(updated["ok"], true, "{updated}");
        assert_eq!(updated["updated"], 1, "{updated}");
        assert_eq!(updated["names"][0], "test-skill-beta");

        // Uninstall → weg; zweites Mal → 404.
        let uninstalled: Value = client
            .post(format!("{base}/api/skills/hub/uninstall"))
            .json(&json!({ "name": "test-skill-beta" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(uninstalled["ok"], true, "{uninstalled}");
        let list: Value = client.get(format!("{base}/api/skills")).send().await?.json().await?;
        assert_eq!(list["count"], 0);

        let status = client
            .post(format!("{base}/api/skills/hub/uninstall"))
            .json(&json!({ "name": "test-skill-beta" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        // Fehlerpfade: leerer Identifier → 400; unbekanntes Skill → 404.
        let status = client
            .post(format!("{base}/api/skills/hub/install"))
            .json(&json!({ "identifier": "   " }))
            .send()
            .await?
            .status();
        assert_eq!(status, 400);
        let missing: Value = client
            .post(format!("{base}/api/skills/hub/install"))
            .json(&json!({ "identifier": "mock/does-not-exist" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(missing["ok"], false);
        assert!(missing["error"].as_str().unwrap().contains("nicht gefunden"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// GET /api/skills/hub/preview + /scan — Content-Vorschau, Security-Scan, Fehlerpfade.
#[tokio::test]
async fn hub_preview_and_scan() -> Result<()> {
    run_with_timeout(120, "hub preview/scan test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        let preview: Value = client
            .get(format!("{base}/api/skills/hub/preview"))
            .query(&[("identifier", "mock/test-skill-alpha")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(preview["ok"], true, "{preview}");
        assert_eq!(preview["name"], "test-skill-alpha");
        assert!(preview["skill_md"].as_str().unwrap().contains("# test-skill-alpha"));
        let files: Vec<&str> = preview["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f.as_str())
            .collect();
        assert!(files.contains(&"SKILL.md"), "{preview}");

        let scan: Value = client
            .get(format!("{base}/api/skills/hub/scan"))
            .query(&[("identifier", "mock/test-skill-alpha")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(scan["ok"], true, "{scan}");
        assert_eq!(scan["verdict"], "pass");
        assert_eq!(scan["policy"], "allow");
        assert_eq!(scan["findings"].as_array().unwrap().len(), 0);

        // Fehlender Identifier → 400; unbekanntes Skill → 404.
        for path in ["/api/skills/hub/preview", "/api/skills/hub/scan"] {
            let status = client.get(format!("{base}{path}")).send().await?.status();
            assert_eq!(status, 400, "{path}: fehlender identifier");
            let missing: Value = client
                .get(format!("{base}{path}"))
                .query(&[("identifier", "mock/nope")])
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(missing["ok"], false, "{path}: {missing}");
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Lokale Skills: create → content-Read/Update → toggle + Fehlerpfade.
#[tokio::test]
async fn local_create_content_update_toggle() -> Result<()> {
    run_with_timeout(180, "local skills test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Create.
        let created: Value = client
            .post(format!("{base}/api/skills"))
            .json(&json!({ "name": "wp71a-local", "content": "# Local\n\nErste Version." }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");
        let path = created["path"].as_str().context("missing path")?.to_string();
        assert!(std::path::Path::new(&path).exists(), "SKILL.md muss existieren: {path}");

        // Content lesen.
        let content: Value = client
            .get(format!("{base}/api/skills/content"))
            .query(&[("name", "wp71a-local")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(content["ok"], true);
        assert_eq!(content["content"], "# Local\n\nErste Version.");

        // Content aktualisieren → neue Version lesbar.
        let updated: Value = client
            .put(format!("{base}/api/skills/content"))
            .json(&json!({ "name": "wp71a-local", "content": "# Neu" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(updated["ok"], true, "{updated}");
        let content: Value = client
            .get(format!("{base}/api/skills/content"))
            .query(&[("name", "wp71a-local")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(content["content"], "# Neu");

        // Toggle (aktivieren/deaktivieren) + unbekanntes Skill → 404.
        let toggled: Value = client
            .put(format!("{base}/api/skills/toggle"))
            .json(&json!({ "name": "wp71a-local", "enabled": false }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(toggled["ok"], true, "{toggled}");
        assert_eq!(toggled["enabled"], false);
        let status = client
            .put(format!("{base}/api/skills/toggle"))
            .json(&json!({ "name": "ghost-skill", "enabled": true }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);

        // Fehlerpfade: Update unbekanntes Skill → 404; leere Felder → 400.
        let status = client
            .put(format!("{base}/api/skills/content"))
            .json(&json!({ "name": "ghost-skill", "content": "x" }))
            .send()
            .await?
            .status();
        assert_eq!(status, 404);
        for bad in [json!({ "name": "", "content": "x" }), json!({ "name": "n", "content": "" })] {
            let status = client.post(format!("{base}/api/skills")).json(&bad).send().await?.status();
            assert_eq!(status, 400, "{bad}");
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Update ohne installierte Skills (updated=0) + Uninstall-Validierung (400/404).
#[tokio::test]
async fn hub_update_empty_and_uninstall_validation() -> Result<()> {
    run_with_timeout(120, "hub update-empty test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Update ohne installierte Skills → ok mit updated=0.
        let v: Value = client.post(format!("{base}/api/skills/hub/update")).json(&json!({})).send().await?.json().await?;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["updated"], 0, "{v}");
        assert_eq!(v["names"].as_array().unwrap().len(), 0);

        // Uninstall mit leerem Namen → 400; unbekanntes Skill → 404.
        let status = client.post(format!("{base}/api/skills/hub/uninstall")).json(&json!({ "name": "" })).send().await?.status();
        assert_eq!(status, 400);
        let missing: Value = client
            .post(format!("{base}/api/skills/hub/uninstall"))
            .json(&json!({ "name": "ghost" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(missing["ok"], false, "{missing}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Lokale Create-Overwrite-Semantik + Content-Read-Validierung (400/404).
#[tokio::test]
async fn local_create_overwrite_and_content_validation() -> Result<()> {
    run_with_timeout(120, "local overwrite test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Create v1 → ok.
        let created: Value = client
            .post(format!("{base}/api/skills"))
            .json(&json!({ "name": "wp71a-ow", "content": "# V1" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");

        // Create mit gleichem Namen → Overwrite (ok), neuer Content lesbar.
        let created2: Value = client
            .post(format!("{base}/api/skills"))
            .json(&json!({ "name": "wp71a-ow", "content": "# V2" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created2["ok"], true, "{created2}");
        let content: Value = client
            .get(format!("{base}/api/skills/content"))
            .query(&[("name", "wp71a-ow")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(content["content"], "# V2", "{content}");

        // Content-Read: fehlender Name → 400, unbekanntes Skill → 404.
        let status = client.get(format!("{base}/api/skills/content")).send().await?.status();
        assert_eq!(status, 400);
        let missing: Value = client
            .get(format!("{base}/api/skills/content"))
            .query(&[("name", "ghost")])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(missing["ok"], false, "{missing}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Curator: Status (frisch) → Review-Run (run_count++) → Archive/Restore-Roundtrip.
#[tokio::test]
async fn curator_status_review_archive_restore() -> Result<()> {
    run_with_timeout(180, "curator test timed out", async {
        let (handle, _tmp) = start_isolated_rig().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Frischer Status: noch nie gelaufen.
        let status: Value = client
            .get(format!("{base}/api/skills/curator/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["run_count"], 0);
        assert!(status["last_run_at"].is_null());

        // Skill anlegen (für Archive/Restore).
        let created: Value = client
            .post(format!("{base}/api/skills"))
            .json(&json!({ "name": "wp71a-curator", "content": "# Curator-Test" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");

        // Review-Run: Summary + run_count wird inkrementiert.
        let review: Value = client
            .post(format!("{base}/api/skills/curator/review"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(review["ok"], true, "{review}");
        assert!(!review["summary"].as_str().unwrap().is_empty());
        let status: Value = client
            .get(format!("{base}/api/skills/curator/status"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(status["run_count"], 1, "{status}");
        assert!(!status["last_run_at"].is_null());

        // Archive → Skill verschwindet aus der Liste, Ziel-Pfad existiert.
        let archived: Value = client
            .post(format!("{base}/api/skills/curator/archive"))
            .json(&json!({ "name": "wp71a-curator" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(archived["ok"], true, "{archived}");
        assert_eq!(archived["archived"], true);
        let archive_path = archived["archive_path"].as_str().context("missing path")?.to_string();
        assert!(std::path::Path::new(&archive_path).exists(), "Archive-Pfad muss existieren: {archive_path}");
        let list: Value = client.get(format!("{base}/api/skills")).send().await?.json().await?;
        assert_eq!(list["count"], 0, "{list}");

        // Restore → Skill ist wieder da.
        let restored: Value = client
            .post(format!("{base}/api/skills/curator/restore"))
            .json(&json!({ "name": "wp71a-curator" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(restored["ok"], true, "{restored}");
        let list: Value = client.get(format!("{base}/api/skills")).send().await?.json().await?;
        assert_eq!(list["count"], 1, "{list}");

        // Fehlerpfade: Archive/Restore unbekanntes Skill → 404.
        for (method, path) in [
            (reqwest::Method::POST, "/api/skills/curator/archive"),
            (reqwest::Method::POST, "/api/skills/curator/restore"),
        ] {
            let status = client
                .request(method, format!("{base}{path}"))
                .json(&json!({ "name": "ghost" }))
                .send()
                .await?
                .status();
            assert_eq!(status, 404, "{path}");
        }

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
