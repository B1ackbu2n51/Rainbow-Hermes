//! Externe Memory-Provider (`Mem0`, `Honcho`, `ByteRover`).
//!
//! Ergänzt lokales `MEMORY.md`/`USER.md` um optionale Cloud-/Server-Memory-Backends
//! über `memory.external_provider` (`mem0` | `honcho` | `byterover`).

use crate::guardrails::GuardrailConfig;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalMemoryItem {
    pub id: String,
    pub content: String,
    pub score: Option<String>,
}

#[async_trait]
pub trait ExternalMemoryProvider: Send + Sync {
    fn name(&self) -> &str;
    async fn store(&self, user_id: &str, content: &str, metadata: Value) -> Result<String, String>;
    async fn search(&self, user_id: &str, query: &str, limit: usize) -> Result<Vec<ExternalMemoryItem>, String>;
    async fn delete(&self, memory_id: &str) -> Result<(), String>;
}

fn cfg_or_env(configs: &HashMap<String, String>, key: &str, env_k: &str) -> Option<String> {
    configs
        .get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(env_k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

async fn validate_mem_url(raw: &str, allow_private: bool, label: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("Ungültige {label}-URL: {e}"))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(format!("Nur http/https für {label} erlaubt"));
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

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

pub struct Mem0Provider {
    pub base_url: String,
    pub api_key: String,
    pub allow_private: bool,
}

#[async_trait]
impl ExternalMemoryProvider for Mem0Provider {
    fn name(&self) -> &str {
        "mem0"
    }

    async fn store(&self, user_id: &str, content: &str, metadata: Value) -> Result<String, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Mem0").await?;
        let url = format!("{}/v1/memories/", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .post(&url)
            .header("Authorization", format!("Token {}", self.api_key))
            .json(&json!({
                "messages": [{ "role": "user", "content": content }],
                "user_id": user_id,
                "metadata": metadata
            }))
            .send()
            .await
            .map_err(|e| format!("Mem0 store fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("Mem0 store HTTP {}: {v}", status.as_u16()));
        }
        let id = v["id"]
            .as_str()
            .or_else(|| v["results"][0]["id"].as_str())
            .or_else(|| v[0]["id"].as_str())
            .unwrap_or("stored")
            .to_string();
        Ok(id)
    }

    async fn search(&self, user_id: &str, query: &str, limit: usize) -> Result<Vec<ExternalMemoryItem>, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Mem0").await?;
        let url = format!("{}/v1/memories/search/", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .post(&url)
            .header("Authorization", format!("Token {}", self.api_key))
            .json(&json!({ "query": query, "user_id": user_id, "limit": limit.clamp(1, 50) }))
            .send()
            .await
            .map_err(|e| format!("Mem0 search fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("Mem0 search HTTP {}: {v}", status.as_u16()));
        }
        let arr = v["results"].as_array().or_else(|| v.as_array()).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                let text = item["memory"].as_str().or_else(|| item["content"].as_str())?.to_string();
                Some(ExternalMemoryItem {
                    id: item["id"].as_str().unwrap_or("").to_string(),
                    content: text,
                    score: item["score"].as_f64().map(|s| format!("{s:.3}")),
                })
            })
            .collect())
    }

    async fn delete(&self, memory_id: &str) -> Result<(), String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Mem0").await?;
        let url = format!("{}/v1/memories/{memory_id}/", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .delete(&url)
            .header("Authorization", format!("Token {}", self.api_key))
            .send()
            .await
            .map_err(|e| format!("Mem0 delete fehlgeschlagen: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Mem0 delete HTTP {}", resp.status().as_u16()));
        }
        Ok(())
    }
}

pub struct HonchoProvider {
    pub base_url: String,
    pub api_key: String,
    pub workspace_id: String,
    pub allow_private: bool,
}

#[async_trait]
impl ExternalMemoryProvider for HonchoProvider {
    fn name(&self) -> &str {
        "honcho"
    }

    async fn store(&self, user_id: &str, content: &str, metadata: Value) -> Result<String, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Honcho").await?;
        let url = format!(
            "{}/v2/workspaces/{}/peers/{}/observations",
            base.as_str().trim_end_matches('/'),
            self.workspace_id,
            user_id
        );
        let resp = http_client()
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&json!({ "content": content, "metadata": metadata }))
            .send()
            .await
            .map_err(|e| format!("Honcho store fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("Honcho store HTTP {}: {v}", status.as_u16()));
        }
        Ok(v["id"].as_str().unwrap_or("stored").to_string())
    }

    async fn search(&self, user_id: &str, query: &str, limit: usize) -> Result<Vec<ExternalMemoryItem>, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Honcho").await?;
        let url = format!(
            "{}/v2/workspaces/{}/peers/{}/search",
            base.as_str().trim_end_matches('/'),
            self.workspace_id,
            user_id
        );
        let resp = http_client()
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&json!({ "query": query, "top_k": limit.clamp(1, 50) }))
            .send()
            .await
            .map_err(|e| format!("Honcho search fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("Honcho search HTTP {}: {v}", status.as_u16()));
        }
        let arr = v["items"].as_array().or_else(|| v.as_array()).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                Some(ExternalMemoryItem {
                    id: item["id"].as_str().unwrap_or("").to_string(),
                    content: item["content"].as_str()?.to_string(),
                    score: item["score"].as_f64().map(|s| format!("{s:.3}")),
                })
            })
            .collect())
    }

    async fn delete(&self, memory_id: &str) -> Result<(), String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "Honcho").await?;
        let url = format!(
            "{}/v2/workspaces/{}/observations/{memory_id}",
            base.as_str().trim_end_matches('/'),
            self.workspace_id
        );
        let resp = http_client()
            .delete(&url)
            .bearer_auth(&self.api_key)
            .send()
            .await
            .map_err(|e| format!("Honcho delete fehlgeschlagen: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Honcho delete HTTP {}", resp.status().as_u16()));
        }
        Ok(())
    }
}

pub struct ByteRoverProvider {
    pub base_url: String,
    pub api_key: String,
    pub allow_private: bool,
}

#[async_trait]
impl ExternalMemoryProvider for ByteRoverProvider {
    fn name(&self) -> &str {
        "byterover"
    }

    async fn store(&self, user_id: &str, content: &str, metadata: Value) -> Result<String, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "ByteRover").await?;
        let url = format!("{}/v1/memories", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&json!({ "namespace": user_id, "content": content, "metadata": metadata }))
            .send()
            .await
            .map_err(|e| format!("ByteRover store fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("ByteRover store HTTP {}: {v}", status.as_u16()));
        }
        Ok(v["id"].as_str().unwrap_or("stored").to_string())
    }

    async fn search(&self, user_id: &str, query: &str, limit: usize) -> Result<Vec<ExternalMemoryItem>, String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "ByteRover").await?;
        let url = format!("{}/v1/memories/query", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&json!({ "namespace": user_id, "query": query, "limit": limit.clamp(1, 50) }))
            .send()
            .await
            .map_err(|e| format!("ByteRover search fehlgeschlagen: {e}"))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("ByteRover search HTTP {}: {v}", status.as_u16()));
        }
        let arr = v["memories"].as_array().or_else(|| v.as_array()).cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                Some(ExternalMemoryItem {
                    id: item["id"].as_str().unwrap_or("").to_string(),
                    content: item["content"].as_str()?.to_string(),
                    score: item["score"].as_f64().map(|s| format!("{s:.3}")),
                })
            })
            .collect())
    }

    async fn delete(&self, memory_id: &str) -> Result<(), String> {
        let base = validate_mem_url(&self.base_url, self.allow_private, "ByteRover").await?;
        let url = format!("{}/v1/memories/{memory_id}", base.as_str().trim_end_matches('/'));
        let resp = http_client()
            .delete(&url)
            .bearer_auth(&self.api_key)
            .send()
            .await
            .map_err(|e| format!("ByteRover delete fehlgeschlagen: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("ByteRover delete HTTP {}", resp.status().as_u16()));
        }
        Ok(())
    }
}

pub fn build_external_memory_provider(configs: &HashMap<String, String>) -> Option<Box<dyn ExternalMemoryProvider>> {
    let provider = cfg_or_env(configs, "memory.external_provider", "HERMES_MEMORY_PROVIDER")?
        .to_ascii_lowercase();
    let allow_private = configs
        .get("memory.allow_private_endpoints")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"));
    match provider.as_str() {
        "mem0" => {
            let api_key = cfg_or_env(configs, "MEM0_API_KEY", "MEM0_API_KEY")?;
            let base_url = cfg_or_env(configs, "memory.mem0_api_url", "MEM0_API_URL")
                .unwrap_or_else(|| "https://api.mem0.ai".to_string());
            Some(Box::new(Mem0Provider { base_url, api_key, allow_private }))
        }
        "honcho" => {
            let api_key = cfg_or_env(configs, "HONCHO_API_KEY", "HONCHO_API_KEY")?;
            let base_url = cfg_or_env(configs, "memory.honcho_api_url", "HONCHO_API_URL")
                .unwrap_or_else(|| "https://api.honcho.dev".to_string());
            let workspace_id = cfg_or_env(configs, "HONCHO_WORKSPACE_ID", "HONCHO_WORKSPACE_ID")
                .unwrap_or_else(|| "default".to_string());
            Some(Box::new(HonchoProvider { base_url, api_key, workspace_id, allow_private }))
        }
        "byterover" => {
            let api_key = cfg_or_env(configs, "BYTEROVER_API_KEY", "BYTEROVER_API_KEY")?;
            let base_url = cfg_or_env(configs, "memory.byterover_api_url", "BYTEROVER_API_URL")
                .unwrap_or_else(|| "https://api.byterover.dev".to_string());
            Some(Box::new(ByteRoverProvider { base_url, api_key, allow_private }))
        }
        _ => None,
    }
}

/// Optionale Best-Effort-Synchronisation nach `memory(action="add"|"replace")`.
pub async fn sync_memory_store_if_configured(
    configs: &HashMap<String, String>,
    session_id: &str,
    target: &str,
    content: &str,
) -> Option<Result<String, String>> {
    let provider = build_external_memory_provider(configs)?;
    Some(
        provider
            .store(
                session_id,
                content,
                json!({ "target": target, "source": "rainbow-hermes" }),
            )
            .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mem0_honcho_byterover_store_search_delete_and_ssrf_block() {
        let m_err = Mem0Provider {
            base_url: "http://169.254.169.254".into(),
            api_key: "k".into(),
            allow_private: true,
        }
        .store("u1", "fact", json!({}))
        .await
        .unwrap_err();
        assert!(m_err.contains("Metadata"), "{m_err}");

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("search") || req.contains("query") {
                        r#"{"results":[{"id":"m1","memory":"Likes Rust","score":0.95}],"items":[{"id":"h1","content":"Likes Rust","score":0.9}],"memories":[{"id":"b1","content":"Likes Rust","score":0.88}]}"#
                    } else {
                        r#"{"id":"mem_123"}"#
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
        let mut cfgs = HashMap::new();
        cfgs.insert("memory.external_provider".into(), "mem0".into());
        cfgs.insert("MEM0_API_KEY".into(), "tok-m".into());
        cfgs.insert("memory.mem0_api_url".into(), base.clone());
        cfgs.insert("memory.allow_private_endpoints".into(), "true".into());
        let p = build_external_memory_provider(&cfgs).unwrap();
        assert_eq!(p.store("u1", "Likes Rust", json!({})).await.unwrap(), "mem_123");
        assert_eq!(p.search("u1", "Rust", 5).await.unwrap()[0].content, "Likes Rust");
        p.delete("mem_123").await.unwrap();

        let h = HonchoProvider { base_url: base.clone(), api_key: "hk".into(), workspace_id: "ws1".into(), allow_private: true };
        assert_eq!(h.store("u1", "x", json!({})).await.unwrap(), "mem_123");
        assert_eq!(h.search("u1", "x", 5).await.unwrap()[0].id, "h1");
        h.delete("h1").await.unwrap();

        let b = ByteRoverProvider { base_url: base, api_key: "bk".into(), allow_private: true };
        assert_eq!(b.store("u1", "x", json!({})).await.unwrap(), "mem_123");
        assert_eq!(b.search("u1", "x", 5).await.unwrap()[0].id, "b1");
        b.delete("b1").await.unwrap();
    }
}
