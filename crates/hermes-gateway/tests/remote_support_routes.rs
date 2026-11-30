//! WP-7.1a: Integration tests für die Remote-Support-Routen (RemoteSessionManager + HTTP).
//!
//! Deckt ab: Token-Erstellung/Format, Session-Lookup, Connect→Consent→Exec-Zyklus über
//! HTTP (inkl. Client-Polling), Verweigerung ohne Freigabe, Not-Aus-Abort sowie die
//! Installer-/Client-Skript-Downloads.

use std::time::Duration;

use anyhow::{Context, Result};
use hermes_testkit::GatewayRig;
use serde_json::{Value, json};

fn client() -> reqwest::Client {
    reqwest::Client::new()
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

/// HERMES-XXXXX-XXXXX-XXXXX aus dem 32er-Alphabet (ohne I/L/O/U/0/1).
fn valid_token(token: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";
    let parts: Vec<&str> = token.split('-').collect();
    if parts.len() != 4 || parts[0] != "HERMES" {
        return false;
    }
    parts[1..].iter().all(|block| {
        block.len() == 5 && block.bytes().all(|b| ALPHABET.contains(&b))
    })
}

/// POST /api/remote/token/create — Shape, Token-Format, Session-Lookup (bekannt/unbekannt/Liste).
#[tokio::test]
async fn token_create_shape_and_session_lookup() -> Result<()> {
    run_with_timeout(120, "token create test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let created: Value = client
            .post(format!("{base}/api/remote/token/create"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(created["ok"], true, "{created}");
        let token = created["token"].as_str().context("missing token")?.to_string();
        assert!(valid_token(&token), "Token-Format ungültig: {token}");
        assert_eq!(created["expires_in_seconds"], 600);
        assert_eq!(created["status"], "pending", "{created}");
        // M-10: empfohlener Server nutzt den tatsächlichen Gateway-Port.
        let server = created["recommended_server"].as_str().unwrap_or("");
        assert!(server.starts_with("http://"), "{server}");
        assert!(server.ends_with(&format!(":{}", handle.port)), "{server}");

        // GET /api/remote/session?token= — bekannte Session.
        let got: Value = client
            .get(format!("{base}/api/remote/session?token={token}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(got["ok"], true, "{got}");
        assert_eq!(got["session"]["status"], "pending");
        assert_eq!(got["session"]["activity_log"].as_array().unwrap().len(), 1);

        // Unbekannter Token → ok:false mit deutscher Fehlermeldung.
        let missing: Value = client
            .get(format!("{base}/api/remote/session?token=HERMES-XXXXX-XXXXX-XXXXX"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(missing["ok"], false);
        assert!(missing["error"].as_str().unwrap().contains("nicht gefunden"));

        // Ohne Token-Parameter → Liste aller Sessions (Token ist sicherheitsbedingt redigiert).
        let list: Value = client
            .get(format!("{base}/api/remote/session"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(list["ok"], true);
        let tokens: Vec<&str> = list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["token"].as_str())
            .collect();
        assert!(!tokens.is_empty(), "{list}");
        assert!(
            tokens.iter().any(|t| t.starts_with("«redacted:")),
            "expected redacted token in session list: {list}"
        );
        assert!(
            !tokens.contains(&token.as_str()),
            "raw secret token must not leak in unauthenticated session list: {list}"
        );

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Vollständiger Zyklus über HTTP: Connect → (Exec verweigert) → Consent → Exec mit
/// Client-Polling/Result-Roundtrip.
#[tokio::test]
async fn connect_consent_exec_roundtrip() -> Result<()> {
    run_with_timeout(180, "exec roundtrip test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        let created: Value = client
            .post(format!("{base}/api/remote/token/create"))
            .send()
            .await?
            .json()
            .await?;
        let token = created["token"].as_str().unwrap().to_string();

        // Exec vor Verbindung → verweigert.
        let r: Value = client
            .post(format!("{base}/api/remote/exec"))
            .json(&json!({ "token": &token, "cmd": "dir" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], false, "{r}");
        assert!(r["error"].as_str().unwrap().contains("Ausführung verweigert"));

        // Connect → AwaitingConsent.
        let reg: Value = client
            .post(format!("{base}/api/remote/connect"))
            .json(&json!({ "token": &token, "hostname": "Ziel-PC", "os_info": "Windows 11" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(reg["ok"], true, "{reg}");
        assert_eq!(reg["session"]["status"], "awaiting_consent");
        assert_eq!(reg["session"]["target_hostname"], "Ziel-PC");

        // Exec vor Consent → weiterhin verweigert.
        let r: Value = client
            .post(format!("{base}/api/remote/exec"))
            .json(&json!({ "token": &token, "cmd": "dir" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], false);

        // Consent → Active (30-Min-Fenster).
        let cons: Value = client
            .post(format!("{base}/api/remote/consent"))
            .json(&json!({ "token": &token, "approved": true }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(cons["session"]["status"], "active", "{cons}");
        assert_eq!(cons["session"]["expires_in_seconds"], 1800);

        // Simulierter Zielrechner: pollt Befehle und meldet das Ergebnis.
        let base2 = base.clone();
        let token2 = token.clone();
        tokio::spawn(async move {
            let c = reqwest::Client::new();
            for _ in 0..400 {
                if let Ok(resp) = c
                    .get(format!("{base2}/api/remote/client/poll?token={token2}"))
                    .send()
                    .await
                {
                    if let Ok(v) = resp.json::<Value>().await {
                        if v["has_command"] == true {
                            let cmd_id = v["command"]["id"].as_str().unwrap_or("").to_string();
                            assert!(!cmd_id.is_empty(), "{v}");
                            let _ = c
                                .post(format!("{base2}/api/remote/client/result"))
                                .json(&json!({
                                    "token": token2,
                                    "command_id": cmd_id,
                                    "output": "hello-from-target",
                                    "exit_code": 0
                                }))
                                .send()
                                .await;
                            return;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        // Exec wartet auf das Result des Zielrechners (max. 30 s).
        let r: Value = client
            .post(format!("{base}/api/remote/exec"))
            .json(&json!({ "token": &token, "cmd": "echo hello" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["output"], "hello-from-target", "{r}");
        assert_eq!(r["code"], 0);

        // Danach: kein ausstehender Befehl mehr.
        let p: Value = client
            .get(format!("{base}/api/remote/client/poll?token={token}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(p["has_command"], false, "{p}");

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Exec mit unbekanntem Token → Fehler; Not-Aus-Abort trennt die Sitzung sofort.
#[tokio::test]
async fn exec_unknown_token_and_abort() -> Result<()> {
    run_with_timeout(120, "abort test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Unbekannter Token → ok:false + code 1.
        let r: Value = client
            .post(format!("{base}/api/remote/exec"))
            .json(&json!({ "token": "HERMES-XXXXX-XXXXX-XXXXX", "cmd": "dir" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], false);
        assert_eq!(r["code"], 1);

        // Aktive Sitzung aufbauen, dann Not-Aus.
        let created: Value = client
            .post(format!("{base}/api/remote/token/create"))
            .send()
            .await?
            .json()
            .await?;
        let token = created["token"].as_str().unwrap().to_string();
        client
            .post(format!("{base}/api/remote/connect"))
            .json(&json!({ "token": &token, "hostname": "Ziel-PC" }))
            .send()
            .await?;
        client
            .post(format!("{base}/api/remote/consent"))
            .json(&json!({ "token": &token, "approved": true }))
            .send()
            .await?;

        let aborted: Value = client
            .post(format!("{base}/api/remote/abort"))
            .json(&json!({ "token": &token, "reason": "Test-Not-Aus" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(aborted["ok"], true, "{aborted}");
        assert_eq!(aborted["session"]["status"], "terminated");
        assert_eq!(aborted["session"]["termination_reason"], "Test-Not-Aus");

        // Nach dem Abort: Exec verweigert, Poll liefert nichts.
        let r: Value = client
            .post(format!("{base}/api/remote/exec"))
            .json(&json!({ "token": &token, "cmd": "dir" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], false);
        let p: Value = client
            .get(format!("{base}/api/remote/client/poll?token={token}"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(p["has_command"], false);

        // Abort unbekannter Session → ok:false.
        let r: Value = client
            .post(format!("{base}/api/remote/abort"))
            .json(&json!({ "token": "HERMES-XXXXX-XXXXX-XXXXX" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(r["ok"], false);

        handle.shutdown().await?;
        Ok(())
    })
    .await
}

/// Installer-DL (.cmd mit Token/Server) + PowerShell-Client-Skript.
#[tokio::test]
async fn installer_and_client_script_endpoints() -> Result<()> {
    run_with_timeout(120, "installer endpoints test timed out", async {
        let handle = GatewayRig::start().await?;
        let client = client();
        let base = handle.base_url.clone();

        // Installer: attachment mit Token im Dateinamen + Body enthält Token & Server.
        let resp = client
            .get(format!("{base}/api/remote/installer.cmd"))
            .query(&[("token", "HERMES-TESTT-OKEN1"), ("server", base.as_str())])
            .send()
            .await?;
        assert_eq!(resp.status(), 200);
        let ctype = resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap().to_str()?;
        assert!(ctype.starts_with("application/cmd"), "{ctype}");
        let disp = resp.headers().get(reqwest::header::CONTENT_DISPOSITION).unwrap().to_str()?;
        assert!(disp.contains("Hermes-RemoteSupport-HERMES-TESTT-OKEN1.cmd"), "{disp}");
        let body = resp.text().await?;
        assert!(body.contains("HERMES-TESTT-OKEN1"));
        assert!(body.contains(&base));

        // Client-Skript: PowerShell mit Connect-Hermes-Funktion.
        let script = client.get(format!("{base}/api/remote/client.ps1")).send().await?.text().await?;
        assert!(script.contains("Connect-Hermes"), "Skript muss Connect-Hermes enthalten");
        assert!(script.contains("/api/remote/connect"));

        handle.shutdown().await?;
        Ok(())
    })
    .await
}
