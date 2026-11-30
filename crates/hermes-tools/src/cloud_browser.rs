//! Cloud-Browser-Adapter (`Browserbase`, `Browser Use`, `Firecrawl`) -> liefert eine
//! Remote-CDP-WebSocket-URL (`connectUrl` / `cdpUrl`), die direkt über
//! `BrowserSession::connect_remote_cdp` gesteuert wird.

use crate::guardrails::GuardrailConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudBrowserSession {
    pub provider: String,
    pub session_id: String,
    pub cdp_ws_url: String,
}

fn cfg_or_env(configs: &HashMap<String, String>, key: &str, env_key: &str) -> Option<String> {
    configs
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(env_key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

async fn validate_cloud_url(raw: &str, allow_private: bool) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|e| format!("Ungültige Cloud-Browser-URL: {e}"))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err("Nur http/https erlaubt".to_string());
    }
    let host = url.host_str().ok_or_else(|| "Host fehlt".to_string())?;
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if clean.eq_ignore_ascii_case("metadata.google.internal") {
        return Err("Cloud-Metadata blockiert".to_string());
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        if GuardrailConfig::is_cloud_metadata_ip(ip) {
            return Err("Cloud-Metadata-IP blockiert".to_string());
        }
        if !allow_private && GuardrailConfig::is_ssrf_blocked_ip(ip) {
            return Err(format!("Private/Loopback-IP '{ip}' blockiert (SSRF-Schutz)"));
        }
    } else if !allow_private && (clean.eq_ignore_ascii_case("localhost") || clean.ends_with(".local")) {
        return Err("Lokaler Host blockiert (SSRF-Schutz)".to_string());
    }
    Ok(url)
}

pub async fn create_cloud_browser_session(
    configs: &HashMap<String, String>,
    provider_override: Option<&str>,
) -> Result<CloudBrowserSession, String> {
    let provider = provider_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            configs
                .get("browser.cloud_provider")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            if cfg_or_env(configs, "BROWSERBASE_API_KEY", "BROWSERBASE_API_KEY").is_some() {
                "browserbase".to_string()
            } else if cfg_or_env(configs, "BROWSER_USE_API_KEY", "BROWSER_USE_API_KEY").is_some() {
                "browser_use".to_string()
            } else if cfg_or_env(configs, "FIRECRAWL_API_KEY", "FIRECRAWL_API_KEY").is_some() {
                "firecrawl".to_string()
            } else {
                String::new()
            }
        });
    if provider.is_empty() {
        return Err(
            "Kein Cloud-Browser-Provider konfiguriert (BROWSERBASE_API_KEY, BROWSER_USE_API_KEY oder FIRECRAWL_API_KEY erforderlich)."
                .to_string(),
        );
    }

    let allow_private = configs
        .get("browser.allow_private_endpoints")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;

    match provider.as_str() {
        "browserbase" => {
            let api_key = cfg_or_env(configs, "BROWSERBASE_API_KEY", "BROWSERBASE_API_KEY")
                .ok_or_else(|| "BROWSERBASE_API_KEY fehlt".to_string())?;
            let project_id = cfg_or_env(configs, "BROWSERBASE_PROJECT_ID", "BROWSERBASE_PROJECT_ID")
                .unwrap_or_default();
            let base = cfg_or_env(configs, "browser.browserbase_api_url", "BROWSERBASE_API_URL")
                .unwrap_or_else(|| "https://api.browserbase.com".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!("{}/v1/sessions", base_url.as_str().trim_end_matches('/'));
            let mut body = json!({});
            if !project_id.is_empty() {
                body["projectId"] = json!(project_id);
            }
            let resp = client
                .post(&url)
                .header("x-bb-api-key", &api_key)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Browserbase-Anfrage fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.map_err(|e| format!("Browserbase JSON ({status}): {e}"))?;
            if !status.is_success() {
                return Err(format!("Browserbase HTTP {}: {v}", status.as_u16()));
            }
            let ws = v["connectUrl"]
                .as_str()
                .or_else(|| v["cdpUrl"].as_str())
                .ok_or_else(|| "Browserbase-Antwort enthält keine connectUrl".to_string())?
                .to_string();
            let sid = v["id"].as_str().unwrap_or("bb_session").to_string();
            Ok(CloudBrowserSession { provider: "browserbase".into(), session_id: sid, cdp_ws_url: ws })
        }
        "browser_use" | "browseruse" => {
            let api_key = cfg_or_env(configs, "BROWSER_USE_API_KEY", "BROWSER_USE_API_KEY")
                .ok_or_else(|| "BROWSER_USE_API_KEY fehlt".to_string())?;
            let base = cfg_or_env(configs, "browser.browser_use_api_url", "BROWSER_USE_API_URL")
                .unwrap_or_else(|| "https://api.browser-use.com".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!("{}/api/v2/browsers", base_url.as_str().trim_end_matches('/'));
            let resp = client
                .post(&url)
                .header("X-Browser-Use-API-Key", &api_key)
                .bearer_auth(&api_key)
                .json(&json!({}))
                .send()
                .await
                .map_err(|e| format!("Browser-Use-Anfrage fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.map_err(|e| format!("Browser-Use JSON ({status}): {e}"))?;
            if !status.is_success() {
                return Err(format!("Browser-Use HTTP {}: {v}", status.as_u16()));
            }
            let ws = v["cdpUrl"]
                .as_str()
                .or_else(|| v["connectUrl"].as_str())
                .ok_or_else(|| "Browser-Use-Antwort enthält keine cdpUrl".to_string())?
                .to_string();
            let sid = v["id"].as_str().unwrap_or("bu_session").to_string();
            Ok(CloudBrowserSession { provider: "browser_use".into(), session_id: sid, cdp_ws_url: ws })
        }
        "firecrawl" => {
            let api_key = cfg_or_env(configs, "FIRECRAWL_API_KEY", "FIRECRAWL_API_KEY")
                .ok_or_else(|| "FIRECRAWL_API_KEY fehlt".to_string())?;
            let base = cfg_or_env(configs, "browser.firecrawl_api_url", "FIRECRAWL_API_URL")
                .unwrap_or_else(|| "https://api.firecrawl.dev".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!("{}/v1/browser/session", base_url.as_str().trim_end_matches('/'));
            let resp = client
                .post(&url)
                .bearer_auth(&api_key)
                .json(&json!({}))
                .send()
                .await
                .map_err(|e| format!("Firecrawl-Browser-Anfrage fehlgeschlagen: {e}"))?;
            let status = resp.status();
            let v: Value = resp.json().await.map_err(|e| format!("Firecrawl JSON ({status}): {e}"))?;
            if !status.is_success() {
                return Err(format!("Firecrawl Browser HTTP {}: {v}", status.as_u16()));
            }
            let ws = v["cdpUrl"]
                .as_str()
                .or_else(|| v["data"]["cdpUrl"].as_str())
                .ok_or_else(|| "Firecrawl-Antwort enthält keine cdpUrl".to_string())?
                .to_string();
            let sid = v["id"].as_str().or_else(|| v["data"]["id"].as_str()).unwrap_or("fc_session").to_string();
            Ok(CloudBrowserSession { provider: "firecrawl".into(), session_id: sid, cdp_ws_url: ws })
        }
        other => Err(format!("Unbekannter Cloud-Browser-Provider '{other}'")),
    }
}

/// Schließt (best-effort) eine Cloud-Browser-Session bei `browser_exec(action="close")`.
pub async fn close_cloud_browser_session(
    provider: &str,
    session_id: &str,
    configs: &HashMap<String, String>,
) -> Result<(), String> {
    let sid = session_id.trim();
    if sid.is_empty()
        || sid.contains("..")
        || !sid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!("Ungültige Cloud-Session-ID '{sid}'"));
    }
    let allow_private = configs
        .get("browser.allow_private_endpoints")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    match provider.trim().to_ascii_lowercase().as_str() {
        "browserbase" => {
            let api_key = cfg_or_env(configs, "BROWSERBASE_API_KEY", "BROWSERBASE_API_KEY")
                .ok_or_else(|| "BROWSERBASE_API_KEY fehlt".to_string())?;
            let project_id =
                cfg_or_env(configs, "BROWSERBASE_PROJECT_ID", "BROWSERBASE_PROJECT_ID")
                    .unwrap_or_default();
            let base = cfg_or_env(configs, "browser.browserbase_api_url", "BROWSERBASE_API_URL")
                .unwrap_or_else(|| "https://api.browserbase.com".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!(
                "{}/v1/sessions/{}",
                base_url.as_str().trim_end_matches('/'),
                sid
            );
            let mut body = json!({ "status": "REQUEST_RELEASE" });
            if !project_id.is_empty() {
                body["projectId"] = json!(project_id);
            }
            let _ = client
                .post(&url)
                .header("x-bb-api-key", &api_key)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Browserbase-Close fehlgeschlagen: {e}"))?;
            Ok(())
        }
        "browser_use" | "browseruse" => {
            let api_key = cfg_or_env(configs, "BROWSER_USE_API_KEY", "BROWSER_USE_API_KEY")
                .ok_or_else(|| "BROWSER_USE_API_KEY fehlt".to_string())?;
            let base = cfg_or_env(configs, "browser.browser_use_api_url", "BROWSER_USE_API_URL")
                .unwrap_or_else(|| "https://api.browser-use.com".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!(
                "{}/api/v2/browsers/{}",
                base_url.as_str().trim_end_matches('/'),
                sid
            );
            let _ = client
                .delete(&url)
                .header("X-Browser-Use-API-Key", &api_key)
                .bearer_auth(&api_key)
                .send()
                .await
                .map_err(|e| format!("Browser-Use-Close fehlgeschlagen: {e}"))?;
            Ok(())
        }
        "firecrawl" => {
            let api_key = cfg_or_env(configs, "FIRECRAWL_API_KEY", "FIRECRAWL_API_KEY")
                .ok_or_else(|| "FIRECRAWL_API_KEY fehlt".to_string())?;
            let base = cfg_or_env(configs, "browser.firecrawl_api_url", "FIRECRAWL_API_URL")
                .unwrap_or_else(|| "https://api.firecrawl.dev".to_string());
            let base_url = validate_cloud_url(&base, allow_private).await?;
            let url = format!(
                "{}/v1/browser/session/{}",
                base_url.as_str().trim_end_matches('/'),
                sid
            );
            let _ = client
                .delete(&url)
                .bearer_auth(&api_key)
                .send()
                .await
                .map_err(|e| format!("Firecrawl-Close fehlgeschlagen: {e}"))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn browserbase_browser_use_and_firecrawl_create_sessions_and_block_ssrf() {
        let mut cfgs = HashMap::new();
        cfgs.insert("BROWSERBASE_API_KEY".into(), "bb-key".into());
        cfgs.insert("browser.browserbase_api_url".into(), "http://169.254.169.254".into());
        let err = create_cloud_browser_session(&cfgs, Some("browserbase")).await.unwrap_err();
        assert!(err.contains("Metadata"), "{err}");

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("/v1/sessions") {
                        r#"{"id":"bb_1","connectUrl":"wss://connect.browserbase.com?signing=1"}"#
                    } else if req.contains("/api/v2/browsers") {
                        r#"{"id":"bu_1","cdpUrl":"wss://cdp.browser-use.com/1"}"#
                    } else {
                        r#"{"success":true,"data":{"id":"fc_1","cdpUrl":"wss://fc.example/cdp"}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        cfgs.insert("browser.allow_private_endpoints".into(), "true".into());
        cfgs.insert("browser.browserbase_api_url".into(), base.clone());
        let s1 = create_cloud_browser_session(&cfgs, Some("browserbase")).await.unwrap();
        assert_eq!(s1.cdp_ws_url, "wss://connect.browserbase.com?signing=1");

        cfgs.insert("BROWSER_USE_API_KEY".into(), "bu-key".into());
        cfgs.insert("browser.browser_use_api_url".into(), base.clone());
        let s2 = create_cloud_browser_session(&cfgs, Some("browser_use")).await.unwrap();
        assert_eq!(s2.cdp_ws_url, "wss://cdp.browser-use.com/1");

        cfgs.insert("FIRECRAWL_API_KEY".into(), "fc-key".into());
        cfgs.insert("browser.firecrawl_api_url".into(), base);
        let s3 = create_cloud_browser_session(&cfgs, Some("firecrawl")).await.unwrap();
        assert_eq!(s3.cdp_ws_url, "wss://fc.example/cdp");
    }

    #[tokio::test]
    async fn cloud_browser_missing_keys_unknown_provider_and_private_ssrf_fail_closed() {
        let empty = HashMap::new();
        for prov in ["browserbase", "browser_use", "firecrawl"] {
            assert!(
                create_cloud_browser_session(&empty, Some(prov)).await.is_err(),
                "{prov} without API key must fail"
            );
        }
        assert!(
            create_cloud_browser_session(&empty, Some("unknown_cloud"))
                .await
                .unwrap_err()
                .contains("Unbekannt")
        );

        let mut priv_cfg = HashMap::new();
        priv_cfg.insert("BROWSERBASE_API_KEY".into(), "k".into());
        priv_cfg.insert("browser.browserbase_api_url".into(), "http://127.0.0.1:9999".into());
        assert!(
            create_cloud_browser_session(&priv_cfg, Some("browserbase"))
                .await
                .unwrap_err()
                .contains("SSRF")
        );
    }

    #[tokio::test]
    async fn close_cloud_browser_session_hits_all_three_providers_and_rejects_bad_ids() {
        let mut cfgs = HashMap::new();
        for bad_id in ["", "../escape", "bad id", "a/b"] {
            assert!(close_cloud_browser_session("browserbase", bad_id, &cfgs).await.is_err());
        }

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l.accept().await else { break; };
                let seen_req = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let hdr_end = loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break raw.len(); }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                    };
                    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                    let cl = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    }).unwrap_or(0);
                    while raw.len() < hdr_end + cl {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 { break; }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    seen_req.lock().await.push(head.lines().next().unwrap_or("").to_string());
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        cfgs.insert("browser.allow_private_endpoints".into(), "true".into());
        cfgs.insert("BROWSERBASE_API_KEY".into(), "bb-k".into());
        cfgs.insert("browser.browserbase_api_url".into(), base.clone());
        cfgs.insert("BROWSER_USE_API_KEY".into(), "bu-k".into());
        cfgs.insert("browser.browser_use_api_url".into(), base.clone());
        cfgs.insert("FIRECRAWL_API_KEY".into(), "fc-k".into());
        cfgs.insert("browser.firecrawl_api_url".into(), base);

        close_cloud_browser_session("browserbase", "bb_sess_1", &cfgs).await.unwrap();
        close_cloud_browser_session("browser_use", "bu_sess_1", &cfgs).await.unwrap();
        close_cloud_browser_session("firecrawl", "fc_sess_1", &cfgs).await.unwrap();

        let lines = seen.lock().await;
        assert!(lines.iter().any(|l| l.starts_with("POST /v1/sessions/bb_sess_1")));
        assert!(lines.iter().any(|l| l.starts_with("DELETE /api/v2/browsers/bu_sess_1")));
        assert!(lines.iter().any(|l| l.contains("DELETE ") && l.contains("fc_sess_1")));
    }

    #[tokio::test]
    async fn cloud_browser_propagates_non_2xx_http_errors() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = l.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"error":"quota exceeded"}"#;
                let resp = format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let mut cfgs = HashMap::new();
        cfgs.insert("browser.allow_private_endpoints".into(), "true".into());
        cfgs.insert("BROWSERBASE_API_KEY".into(), "bb-k".into());
        cfgs.insert("browser.browserbase_api_url".into(), format!("http://127.0.0.1:{port}"));
        let err = create_cloud_browser_session(&cfgs, Some("browserbase")).await.unwrap_err();
        assert!(err.contains("429") || err.contains("Browserbase"), "{err}");
    }
}
