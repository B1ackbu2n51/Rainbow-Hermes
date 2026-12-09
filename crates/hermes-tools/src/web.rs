//! Phase 1+ Web-Tools (`web_search`, `web_extract`) — vollständige Multi-Backend-Parität:
//! - Konfigurierbare API-Backends: **SearXNG**, **Tavily**, **Exa**, **Brave Search**,
//!   **Firecrawl**, **Perplexity Sonar** und **Parallel** (inkl. Auto-Failover)
//! - Keyless-Scraper-Fallback: DuckDuckGo HTML/Lite, Bing RSS und Wikipedia OpenSearch
//! - SSRF-geschützte Single-/Multi-URL-Extraktion via API oder lokalem HTML-zu-Text-Renderer

use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;

const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/126.0 Safari/537.36 HermesRust/",
    env!("CARGO_PKG_VERSION")
);

/// Ein Suchtreffer.
#[derive(Debug, Clone)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

/// Konfigurierte Web-Search-/Extract-Backends (aus SQLite `configs` + Environment).
#[derive(Debug, Clone)]
pub struct WebSearchConfig {
    pub search_backend: String,
    pub extract_backend: String,
    pub searxng_url: Option<String>,
    pub tavily_api_key: Option<String>,
    pub tavily_base_url: String,
    pub exa_api_key: Option<String>,
    pub exa_base_url: String,
    pub brave_api_key: Option<String>,
    pub brave_base_url: String,
    pub firecrawl_api_key: Option<String>,
    pub firecrawl_base_url: String,
    pub perplexity_api_key: Option<String>,
    pub perplexity_base_url: String,
    pub parallel_api_key: Option<String>,
    pub parallel_base_url: String,
}

impl Default for WebSearchConfig {
    fn default() -> Self {
        Self {
            search_backend: "auto".to_string(),
            extract_backend: "auto".to_string(),
            searxng_url: None,
            tavily_api_key: None,
            tavily_base_url: "https://api.tavily.com".to_string(),
            exa_api_key: None,
            exa_base_url: "https://api.exa.ai".to_string(),
            brave_api_key: None,
            brave_base_url: "https://api.search.brave.com".to_string(),
            firecrawl_api_key: None,
            firecrawl_base_url: "https://api.firecrawl.dev".to_string(),
            perplexity_api_key: None,
            perplexity_base_url: "https://api.perplexity.ai".to_string(),
            parallel_api_key: None,
            parallel_base_url: "https://api.parallel.ai".to_string(),
        }
    }
}

impl WebSearchConfig {
    pub fn from_configs(configs: &HashMap<String, String>) -> Self {
        let cfg_or_env = |cfg_key: &str, env_key: &str| -> Option<String> {
            configs
                .get(cfg_key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(env_key)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };
        let base_override = |cfg_key: &str, default_val: &str| -> String {
            configs
                .get(cfg_key)
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_val.to_string())
        };
        Self {
            search_backend: configs
                .get("web.search_backend")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".to_string()),
            extract_backend: configs
                .get("web.extract_backend")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".to_string()),
            searxng_url: cfg_or_env("web.searxng_url", "SEARXNG_URL")
                .map(|s| s.trim_end_matches('/').to_string()),
            tavily_api_key: cfg_or_env("web.tavily_api_key", "TAVILY_API_KEY"),
            tavily_base_url: base_override("web.tavily_base_url", "https://api.tavily.com"),
            exa_api_key: cfg_or_env("web.exa_api_key", "EXA_API_KEY"),
            exa_base_url: base_override("web.exa_base_url", "https://api.exa.ai"),
            brave_api_key: cfg_or_env("web.brave_api_key", "BRAVE_API_KEY"),
            brave_base_url: base_override("web.brave_base_url", "https://api.search.brave.com"),
            firecrawl_api_key: cfg_or_env("web.firecrawl_api_key", "FIRECRAWL_API_KEY"),
            firecrawl_base_url: base_override("web.firecrawl_base_url", "https://api.firecrawl.dev"),
            perplexity_api_key: cfg_or_env("web.perplexity_api_key", "PERPLEXITY_API_KEY"),
            perplexity_base_url: base_override("web.perplexity_base_url", "https://api.perplexity.ai"),
            parallel_api_key: cfg_or_env("web.parallel_api_key", "PARALLEL_API_KEY"),
            parallel_base_url: base_override("web.parallel_base_url", "https://api.parallel.ai"),
        }
    }
}

// ─────────────────────────────── web_search ───────────────────────────────

static WEB_HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Zu viele HTTP-Redirects (max. 5)");
        }
        if let Err(reason) = crate::guardrails::GuardrailConfig::check_redirect_url(attempt.url()) {
            return attempt.error(reason);
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(policy)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default()
});

/// Sucht im Web über DuckDuckGo HTML und fällt bei Rate-Limit/Blockade automatisch auf
/// DuckDuckGo Lite, Bing RSS und Wikipedia OpenSearch zurück.
pub async fn web_search(query: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let client = &*WEB_HTTP_CLIENT;
    let encoded = urlencode(query);
    let urls = SearchEndpoints {
        ddg_html: format!("https://html.duckduckgo.com/html/?q={}", encoded),
        ddg_lite: format!("https://lite.duckduckgo.com/lite/?q={}", encoded),
        bing_rss: format!("https://www.bing.com/search?format=rss&q={}", encoded),
        wikipedia_opensearch: format!(
            "https://de.wikipedia.org/w/api.php?action=opensearch&format=json&limit={}&search={}",
            limit.clamp(1, 10),
            encoded
        ),
    };
    web_search_with_endpoints(client, query, limit, &urls).await
}

/// Konfigurierte Suche mit API-Backends (SearXNG, Tavily, Exa, Brave, Firecrawl, Perplexity, Parallel)
/// und automatischem Keyless-Fallback. Gibt `(treffer, backend_name)` zurück.
pub async fn web_search_with_config(
    query: &str,
    limit: usize,
    cfg: &WebSearchConfig,
) -> Result<(Vec<SearchResult>, String)> {
    let api_client = &*API_HTTP_CLIENT;
    let mode = cfg.search_backend.trim().to_ascii_lowercase();
    let cap = limit.clamp(1, 20);
    let mut errors = Vec::new();

    if mode != "auto" && mode != "keyless" {
        match dispatch_named_search_backend(api_client, &mode, query, cap, cfg).await {
            Ok(Some(hits)) => return Ok((hits, mode)),
            Ok(None) => {
                return Err(anyhow!(
                    "Web-Search-Backend '{}' ist nicht konfiguriert (API-Key oder URL fehlt)",
                    mode
                ));
            }
            Err(e) => {
                return Err(anyhow!("Web-Search-Backend '{}' fehlgeschlagen: {}", mode, e));
            }
        }
    }

    if mode == "auto" {
        for candidate in [
            "searxng",
            "tavily",
            "exa",
            "brave",
            "firecrawl",
            "perplexity",
            "parallel",
        ] {
            match dispatch_named_search_backend(api_client, candidate, query, cap, cfg).await {
                Ok(Some(hits)) if !hits.is_empty() => {
                    return Ok((hits, candidate.to_string()));
                }
                Ok(Some(_)) => errors.push(format!("{candidate}: 0 Treffer")),
                Ok(None) => {}
                Err(e) => errors.push(format!("{candidate}: {e}")),
            }
        }
    }

    match web_search(query, cap).await {
        Ok(hits) => Ok((hits, "keyless".to_string())),
        Err(e) => {
            if errors.is_empty() {
                Err(e)
            } else {
                Err(anyhow!("{}; {}", errors.join("; "), e))
            }
        }
    }
}

static API_HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_default()
});

fn validate_configured_api_endpoint(raw: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw.trim()).context("ungültige Endpoint-URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("Endpoint muss http:// oder https:// nutzen");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("Endpoint mit eingebetteten Zugangsdaten abgelehnt");
    }
    if let Some(host) = parsed.host_str() {
        let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
        if lower == "metadata.google.internal" || lower == "metadata" {
            anyhow::bail!("Cloud-Metadata-Host blockiert");
        }
        if let Ok(ip) = lower.parse::<std::net::IpAddr>()
            && crate::guardrails::GuardrailConfig::is_cloud_metadata_ip(ip)
        {
            anyhow::bail!("Cloud-Metadata-IP blockiert");
        }
    }
    Ok(parsed)
}

async fn dispatch_named_search_backend(
    client: &reqwest::Client,
    backend: &str,
    query: &str,
    limit: usize,
    cfg: &WebSearchConfig,
) -> Result<Option<Vec<SearchResult>>> {
    match backend {
        "searxng" => {
            let Some(ref base) = cfg.searxng_url else {
                return Ok(None);
            };
            let parsed_base = validate_configured_api_endpoint(base)?;
            let url = format!(
                "{}/search?q={}&format=json",
                parsed_base.as_str().trim_end_matches('/'),
                urlencode(query)
            );
            let resp = client.get(&url).send().await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["content"]
                                .as_str()
                                .or_else(|| item["snippet"].as_str())
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        "tavily" => {
            let Some(ref key) = cfg.tavily_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.tavily_base_url)?;
            let resp = client
                .post(format!("{}/search", base.as_str().trim_end_matches('/')))
                .json(&serde_json::json!({
                    "api_key": key,
                    "query": query,
                    "max_results": limit,
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["content"].as_str().unwrap_or("").trim().to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        "exa" => {
            let Some(ref key) = cfg.exa_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.exa_base_url)?;
            let resp = client
                .post(format!("{}/search", base.as_str().trim_end_matches('/')))
                .header("x-api-key", key)
                .json(&serde_json::json!({
                    "query": query,
                    "numResults": limit,
                    "type": "auto",
                    "contents": { "text": { "maxCharacters": 400 } }
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["text"]
                                .as_str()
                                .or_else(|| {
                                    item["highlights"].as_array().and_then(|h| h.first()).and_then(|v| v.as_str())
                                })
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        "brave" => {
            let Some(ref key) = cfg.brave_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.brave_base_url)?;
            let url = format!(
                "{}/res/v1/web/search?q={}&count={}",
                base.as_str().trim_end_matches('/'),
                urlencode(query),
                limit
            );
            let resp = client
                .get(&url)
                .header("X-Subscription-Token", key)
                .header("Accept", "application/json")
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["web"]["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["description"].as_str().unwrap_or("").trim().to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        "firecrawl" => {
            let Some(ref key) = cfg.firecrawl_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.firecrawl_base_url)?;
            let resp = client
                .post(format!("{}/v1/search", base.as_str().trim_end_matches('/')))
                .bearer_auth(key)
                .json(&serde_json::json!({ "query": query, "limit": limit }))
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["description"]
                                .as_str()
                                .or_else(|| item["markdown"].as_str())
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        "perplexity" => {
            let Some(ref key) = cfg.perplexity_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.perplexity_base_url)?;
            let resp = client
                .post(format!(
                    "{}/chat/completions",
                    base.as_str().trim_end_matches('/')
                ))
                .bearer_auth(key)
                .json(&serde_json::json!({
                    "model": "sonar",
                    "messages": [{ "role": "user", "content": query }]
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let answer = val["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            let mut hits = Vec::new();
            if let Some(cites) = val["citations"].as_array() {
                for (i, c) in cites.iter().take(limit).enumerate() {
                    if let Some(u) = c.as_str() {
                        hits.push(SearchResult {
                            title: format!("Perplexity Source #{}", i + 1),
                            url: u.to_string(),
                            snippet: if i == 0 {
                                truncate_chars(&answer, 600)
                            } else {
                                String::new()
                            },
                        });
                    }
                }
            }
            if hits.is_empty() && !answer.is_empty() {
                hits.push(SearchResult {
                    title: format!("Perplexity: {query}"),
                    url: "https://www.perplexity.ai".to_string(),
                    snippet: truncate_chars(&answer, 1200),
                });
            }
            Ok(Some(hits))
        }
        "parallel" => {
            let Some(ref key) = cfg.parallel_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.parallel_base_url)?;
            let resp = client
                .post(format!(
                    "{}/v1beta/search",
                    base.as_str().trim_end_matches('/')
                ))
                .header("x-api-key", key)
                .json(&serde_json::json!({
                    "objective": query,
                    "max_results": limit
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("HTTP {}", resp.status().as_u16());
            }
            let val: serde_json::Value = resp.json().await?;
            let hits = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let u = item["url"].as_str()?.trim().to_string();
                            let title = item["title"].as_str().unwrap_or(&u).trim().to_string();
                            let snippet = item["excerpts"]
                                .as_array()
                                .and_then(|e| e.first())
                                .and_then(|v| v.as_str())
                                .or_else(|| item["snippet"].as_str())
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            Some(SearchResult { title, url: u, snippet })
                        })
                        .take(limit)
                        .collect()
                })
                .unwrap_or_default();
            Ok(Some(hits))
        }
        _ => anyhow::bail!("Unbekanntes Web-Search-Backend '{}'", backend),
    }
}

struct SearchEndpoints {
    ddg_html: String,
    ddg_lite: String,
    bing_rss: String,
    wikipedia_opensearch: String,
}

async fn web_search_with_endpoints(
    client: &reqwest::Client,
    _query: &str,
    limit: usize,
    endpoints: &SearchEndpoints,
) -> Result<Vec<SearchResult>> {
    let mut errors: Vec<String> = Vec::new();

    if let Some(res) = try_search_backend(client, &endpoints.ddg_html, limit, parse_ddg_html, "ddg-html", &mut errors).await {
        return Ok(res);
    }
    if let Some(res) = try_search_backend(client, &endpoints.ddg_lite, limit, parse_ddg_lite_html, "ddg-lite", &mut errors).await {
        return Ok(res);
    }
    if let Some(res) = try_search_backend(client, &endpoints.bing_rss, limit, parse_bing_rss, "bing-rss", &mut errors).await {
        return Ok(res);
    }
    if let Some(res) = try_search_backend(
        client,
        &endpoints.wikipedia_opensearch,
        limit,
        parse_wikipedia_opensearch,
        "wikipedia",
        &mut errors,
    )
    .await
    {
        return Ok(res);
    }

    Err(anyhow!(
        "Keine Suchergebnisse erhalten (Backends erschöpft: {})",
        errors.join("; ")
    ))
}

async fn try_search_backend<F>(
    client: &reqwest::Client,
    url: &str,
    limit: usize,
    parser: F,
    label: &str,
    errors: &mut Vec<String>,
) -> Option<Vec<SearchResult>>
where
    F: Fn(&str, usize) -> Result<Vec<SearchResult>>,
{
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("{label}: {e}"));
            return None;
        }
    };
    let status = resp.status();
    if !status.is_success() {
        errors.push(format!("{label}: HTTP {}", status.as_u16()));
        return None;
    }
    let body = match resp.text().await {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("{label}: Body-Fehler: {e}"));
            return None;
        }
    };
    match parser(&body, limit) {
        Ok(results) if !results.is_empty() => Some(results),
        Ok(_) => {
            errors.push(format!("{label}: 0 Treffer"));
            None
        }
        Err(e) => {
            errors.push(format!("{label}: {e}"));
            None
        }
    }
}

fn parse_ddg_html(html: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let doc = scraper::Html::parse_document(html);
    // SelectorErrorKind hat eine Lifetime → kein anyhow-context, eigener Fehler-Text
    let result_sel = scraper::Selector::parse("div.result")
        .map_err(|e| anyhow!("CSS-Parser-Fehler: {:?}", e))?;
    let link_sel = scraper::Selector::parse("a.result__a")
        .map_err(|e| anyhow!("CSS-Parser-Fehler: {:?}", e))?;
    let snippet_sel = scraper::Selector::parse(".result__snippet")
        .map_err(|e| anyhow!("CSS-Parser-Fehler: {:?}", e))?;

    let mut results: Vec<SearchResult> = Vec::new();
    for sel in doc.select(&result_sel) {
        if results.len() >= limit {
            break;
        }
        let Some(a) = sel.select(&link_sel).next() else {
            continue;
        };
        let title: String = a.text().collect();
        let href = a.attr("href").unwrap_or("").to_string();
        let url = decode_ddg_redirect(&href);
        if !url.starts_with("http") || title.trim().is_empty() {
            continue;
        }
        let snippet: String = sel
            .select(&snippet_sel)
            .next()
            .map(|s| s.text().collect())
            .unwrap_or_default();
        results.push(SearchResult {
            title: title.trim().to_string(),
            url,
            snippet: snippet.trim().to_string(),
        });
    }
    Ok(results)
}

fn parse_ddg_lite_html(html: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let doc = scraper::Html::parse_document(html);
    let link_sel = scraper::Selector::parse("a.result-link")
        .map_err(|e| anyhow!("CSS-Parser-Fehler: {:?}", e))?;
    let snippet_sel = scraper::Selector::parse("td.result-snippet")
        .map_err(|e| anyhow!("CSS-Parser-Fehler: {:?}", e))?;

    let snippets: Vec<String> = doc
        .select(&snippet_sel)
        .map(|s| s.text().collect::<String>().trim().to_string())
        .collect();
    let mut results: Vec<SearchResult> = Vec::new();
    for (idx, a) in doc.select(&link_sel).enumerate() {
        if results.len() >= limit {
            break;
        }
        let title: String = a.text().collect::<String>().trim().to_string();
        let url = decode_ddg_redirect(a.attr("href").unwrap_or(""));
        if !url.starts_with("http") || title.is_empty() {
            continue;
        }
        let snippet = snippets.get(idx).cloned().unwrap_or_default();
        results.push(SearchResult { title, url, snippet });
    }
    Ok(results)
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    let raw = block[start..end].trim();
    let un_cdata = raw
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw);
    Some(
        un_cdata
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .trim()
            .to_string(),
    )
}

fn parse_bing_rss(xml: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let mut results = Vec::new();
    let mut rest = xml;
    while results.len() < limit {
        let Some(item_start) = rest.find("<item>") else {
            break;
        };
        let after = &rest[item_start + 6..];
        let Some(item_end) = after.find("</item>") else {
            break;
        };
        let block = &after[..item_end];
        rest = &after[item_end + 7..];
        let title = extract_xml_tag(block, "title").unwrap_or_default();
        let url = extract_xml_tag(block, "link").unwrap_or_default();
        let snippet = extract_xml_tag(block, "description").unwrap_or_default();
        if url.starts_with("http") && !title.is_empty() {
            results.push(SearchResult { title, url, snippet });
        }
    }
    Ok(results)
}

fn parse_wikipedia_opensearch(json_body: &str, limit: usize) -> Result<Vec<SearchResult>> {
    let val: serde_json::Value = serde_json::from_str(json_body)?;
    let titles = val.get(1).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let descs = val.get(2).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let urls = val.get(3).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut results = Vec::new();
    for i in 0..titles.len().min(urls.len()).min(limit) {
        let title = titles[i].as_str().unwrap_or("").trim().to_string();
        let url = urls[i].as_str().unwrap_or("").trim().to_string();
        let snippet = descs.get(i).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if url.starts_with("http") && !title.is_empty() {
            results.push(SearchResult { title, url, snippet });
        }
    }
    Ok(results)
}

/// Entpackt DDG-Redirect-Links (`//duckduckgo.com/l/?uddg=<urlencoded>`) in die echte URL.
fn decode_ddg_redirect(href: &str) -> String {
    if let Some(pos) = href.find("uddg=") {
        let encoded = &href[pos + 5..];
        let end = encoded.find('&').unwrap_or(encoded.len());
        return urldecode(&encoded[..end]);
    }
    if let Some(stripped) = href.strip_prefix("//") {
        return format!("https://{}", stripped);
    }
    href.to_string()
}

// ─────────────────────────────── web_extract ──────────────────────────────

const MAX_EXTRACT_REDIRECTS: usize = 5;
const MAX_EXTRACT_BODY_BYTES: usize = 5 * 1024 * 1024;

fn build_pinned_extract_client(
    url: &reqwest::Url,
    addrs: &[std::net::SocketAddr],
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(45));
    if let Some(host_raw) = url.host_str() {
        let host = crate::guardrails::GuardrailConfig::normalize_url_host(host_raw);
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
            builder = if addrs.len() == 1 {
                builder.resolve(&host, addrs[0])
            } else {
                builder.resolve_to_addrs(&host, addrs)
            };
        }
    }
    builder
        .build()
        .context("HTTP-Client für web_extract konnte nicht erstellt werden")
}

async fn read_response_body_bounded(
    resp: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        if chunk.len() <= remaining {
            buf.extend_from_slice(&chunk);
        } else {
            buf.extend_from_slice(&chunk[..remaining]);
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Ruft eine URL SSRF-geschützt ab (inkl. DNS-Pinning auf Initial-URL + jedem Redirect-Hop
/// sowie 5-MiB-Body-Limit) und konvertiert HTML in lesbaren Text (MVP: html2text).
pub async fn web_extract(url: &str, char_limit: usize) -> Result<String> {
    let default_guard = crate::guardrails::GuardrailConfig::default();
    web_extract_direct_with_guardrails(url, char_limit, &default_guard).await
}

async fn web_extract_direct_with_guardrails(
    url: &str,
    char_limit: usize,
    guardrails: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    let mut current_url = url.to_string();

    for hop in 0..=MAX_EXTRACT_REDIRECTS {
        let (parsed_url, addrs) = guardrails
            .resolve_and_validate_outbound_url(&current_url)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let client = build_pinned_extract_client(&parsed_url, &addrs)?;
        let mut resp = client
            .get(parsed_url.clone())
            .send()
            .await
            .with_context(|| format!("Request fehlgeschlagen: {}", parsed_url))?;

        if resp.status().is_redirection() {
            if hop >= MAX_EXTRACT_REDIRECTS {
                return Err(anyhow!(
                    "Zu viele HTTP-Redirects (max. {MAX_EXTRACT_REDIRECTS}) für {}",
                    url
                ));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    anyhow!(
                        "HTTP {} Redirect ohne Location-Header für {}",
                        resp.status().as_u16(),
                        parsed_url
                    )
                })?;
            let next_url = parsed_url
                .join(loc.trim())
                .with_context(|| format!("Ungültige Redirect-Location '{loc}' von {parsed_url}"))?;
            if !guardrails.allow_private_urls {
                crate::guardrails::GuardrailConfig::check_redirect_url(&next_url)
                    .map_err(|e| anyhow!("{e}"))?;
            }
            current_url = next_url.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(anyhow!("HTTP {} für {}", resp.status().as_u16(), parsed_url));
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let body = read_response_body_bounded(&mut resp, MAX_EXTRACT_BODY_BYTES).await?;

        // Nicht-HTML (JSON, Plain Text): unverändert zurückgeben
        if !content_type.contains("html") && !body.trim_start().starts_with('<') {
            return Ok(truncate_chars(&body, char_limit));
        }

        // Nicht-renderte Blöcke vor der Konvertierung entfernen (scraper 0.20 hat keine DOM-Mutation)
        let cleaned = strip_blocks(&body, &["script", "style"]);
        let text = html2text::from_read(std::io::Cursor::new(cleaned.as_bytes()), 100)
            .map_err(|e| anyhow!("HTML-Konvertierung fehlgeschlagen: {}", e))?;
        return Ok(truncate_chars(&collapse_blank_lines(&text), char_limit));
    }

    Err(anyhow!(
        "Zu viele HTTP-Redirects (max. {MAX_EXTRACT_REDIRECTS}) für {}",
        url
    ))
}

/// Multi-URL SSRF-geschützte Extraktion via API-Backend (Tavily/Exa/Firecrawl/Parallel)
/// oder direktem HTML-to-Text-Fetcher.
pub async fn web_extract_with_config(
    urls: &[String],
    char_limit: usize,
    cfg: &WebSearchConfig,
    guardrails: &crate::guardrails::GuardrailConfig,
) -> Result<String> {
    if urls.is_empty() {
        anyhow::bail!("Mindestens eine URL erforderlich");
    }
    for u in urls {
        if let Err(reason) = guardrails.check_url(u) {
            anyhow::bail!("{reason}");
        }
    }

    let mode = cfg.extract_backend.trim().to_ascii_lowercase();
    let api_client = &*API_HTTP_CLIENT;
    let candidates: Vec<&str> = if mode == "auto" {
        vec!["tavily", "exa", "firecrawl", "parallel"]
    } else if mode == "direct" {
        Vec::new()
    } else {
        vec![mode.as_str()]
    };

    for cand in candidates {
        if let Ok(Some(rendered)) = try_api_extract(api_client, cand, urls, char_limit, cfg).await
        {
            return Ok(rendered);
        }
    }

    let mut sections = Vec::new();
    let per_url_limit = (char_limit / urls.len().max(1)).max(500);
    for u in urls {
        match web_extract_direct_with_guardrails(u, per_url_limit, guardrails).await {
            Ok(txt) => {
                if urls.len() == 1 {
                    return Ok(truncate_chars(&txt, char_limit));
                }
                sections.push(format!("### {u}\n{txt}"));
            }
            Err(e) => {
                if urls.len() == 1 {
                    return Err(e);
                }
                sections.push(format!("### {u}\nFehler: {e}"));
            }
        }
    }
    Ok(truncate_chars(&sections.join("\n\n"), char_limit))
}

async fn try_api_extract(
    client: &reqwest::Client,
    backend: &str,
    urls: &[String],
    char_limit: usize,
    cfg: &WebSearchConfig,
) -> Result<Option<String>> {
    let fmt_items = |pairs: Vec<(String, String)>| -> Option<String> {
        if pairs.is_empty() {
            return None;
        }
        let body = if pairs.len() == 1 {
            pairs.into_iter().next().map(|(_, t)| t).unwrap_or_default()
        } else {
            pairs
                .into_iter()
                .map(|(u, t)| format!("### {u}\n{t}"))
                .collect::<Vec<_>>()
                .join("\n\n")
        };
        Some(truncate_chars(&body, char_limit))
    };

    match backend {
        "tavily" => {
            let Some(ref key) = cfg.tavily_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.tavily_base_url)?;
            let resp = client
                .post(format!("{}/extract", base.as_str().trim_end_matches('/')))
                .json(&serde_json::json!({ "api_key": key, "urls": urls }))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Ok(None);
            }
            let val: serde_json::Value = resp.json().await?;
            let pairs = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let u = r["url"].as_str()?.to_string();
                            let t = r["raw_content"]
                                .as_str()
                                .or_else(|| r["content"].as_str())
                                .unwrap_or("")
                                .to_string();
                            Some((u, t))
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(fmt_items(pairs))
        }
        "exa" => {
            let Some(ref key) = cfg.exa_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.exa_base_url)?;
            let resp = client
                .post(format!("{}/contents", base.as_str().trim_end_matches('/')))
                .header("x-api-key", key)
                .json(&serde_json::json!({ "urls": urls, "text": true }))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Ok(None);
            }
            let val: serde_json::Value = resp.json().await?;
            let pairs = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let u = r["url"].as_str()?.to_string();
                            let t = r["text"].as_str().unwrap_or("").to_string();
                            Some((u, t))
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(fmt_items(pairs))
        }
        "firecrawl" => {
            let Some(ref key) = cfg.firecrawl_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.firecrawl_base_url)?;
            let mut pairs = Vec::new();
            for u in urls {
                let resp = client
                    .post(format!("{}/v1/scrape", base.as_str().trim_end_matches('/')))
                    .bearer_auth(key)
                    .json(&serde_json::json!({ "url": u, "formats": ["markdown"] }))
                    .send()
                    .await;
                if let Ok(r) = resp
                    && r.status().is_success()
                    && let Ok(val) = r.json::<serde_json::Value>().await
                    && let Some(md) = val["data"]["markdown"].as_str()
                {
                    pairs.push((u.clone(), md.to_string()));
                }
            }
            Ok(fmt_items(pairs))
        }
        "parallel" => {
            let Some(ref key) = cfg.parallel_api_key else {
                return Ok(None);
            };
            let base = validate_configured_api_endpoint(&cfg.parallel_base_url)?;
            let resp = client
                .post(format!(
                    "{}/v1beta/extract",
                    base.as_str().trim_end_matches('/')
                ))
                .header("x-api-key", key)
                .json(&serde_json::json!({ "urls": urls, "full_content": true }))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Ok(None);
            }
            let val: serde_json::Value = resp.json().await?;
            let pairs = val["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let u = r["url"].as_str()?.to_string();
                            let t = r["full_content"]
                                .as_str()
                                .or_else(|| {
                                    r["excerpts"].as_array().and_then(|e| e.first()).and_then(|v| v.as_str())
                                })
                                .unwrap_or("")
                                .to_string();
                            Some((u, t))
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(fmt_items(pairs))
        }
        _ => Ok(None),
    }
}

/// Entfernt komplette `<tag>...</tag>`-Blöcke (case-insensitive, dotall via (?is)).
fn strip_blocks(html: &str, tags: &[&str]) -> String {
    let mut out = html.to_string();
    for tag in tags {
        let pattern = format!("(?is)<{}[^>]*>.*?</{}>", tag, tag);
        if let Ok(re) = regex::Regex::new(&pattern) {
            out = re.replace_all(&out, "").to_string();
        }
    }
    out
}

// ─────────────────────────────── Helpers ──────────────────────────────────

/// Schneidet einen String auf `limit` Zeichen zu (char-sicher) mit Marker.
fn truncate_chars(s: &str, limit: usize) -> String {
    if s.chars().count() <= limit {
        return s.to_string();
    }
    let mut out: String = s.chars().take(limit).collect();
    out.push_str("\n…[abgeschnitten]");
    out
}

/// Reduziert 3+ aufeinanderfolgende Leerzeilen auf zwei.
fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blanks = 0usize;
    for line in s.lines() {
        if line.trim().is_empty() {
            blanks += 1;
            if blanks <= 2 {
                out.push('\n');
            }
        } else {
            blanks = 0;
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Percent-Encoding ohne externe Dependency.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-Decoding ohne externe Dependency (panic-frei bei ungültigen UTF-8-Bytegrenzen nach `%`).
fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_urlencode_decode_roundtrip() {
        let s = "Hermes Rust Port & Test 100%";
        let enc = urlencode(s);
        assert_eq!(urldecode(&enc), s);
        assert!(!enc.contains(' '));
        assert!(!enc.contains('&'));
    }

    #[test]
    fn test_decode_ddg_redirect() {
        let link = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa+b&rut=1";
        assert_eq!(decode_ddg_redirect(link), "https://example.com/a b");
        assert_eq!(
            decode_ddg_redirect("//example.org/x"),
            "https://example.org/x"
        );
        assert_eq!(
            decode_ddg_redirect("https://plain.example/"),
            "https://plain.example/"
        );
    }

    /// LIVE-Test (nur mit --ignored): echte Netzwerkauslieferung von web_search/web_extract.
    #[tokio::test]
    #[ignore]
    async fn live_web_tools() {
        let results = super::web_search("Rust programming language", 3)
            .await
            .unwrap();
        assert!(!results.is_empty());
        println!("SEARCH: {}", results[0].title);

        let text = super::web_extract(&results[0].url, 2000).await.unwrap();
        assert!(text.chars().count() > 100);
        println!(
            "EXTRACT (erste 200 Zeichen): {:.200}",
            text.replace('\n', " ")
        );
    }

    #[test]
    fn test_strip_blocks() {
        let html = "<html><head><style>.a{color:red}</style></head>\n<body>\n<script>var x=1;</script>\n<p>Inhalt bleibt</p>\n</body></html>";
        let cleaned = strip_blocks(html, &["script", "style"]);
        assert!(!cleaned.contains("var x"));
        assert!(!cleaned.contains("color:red"));
        assert!(cleaned.contains("Inhalt bleibt"));

        // Multi-line-Blöcke (dotall)
        let multi = "<div>a</div><script>\nlet a=1;\nlet b=2;\n</script><p>Ende</p>";
        let cleaned = strip_blocks(multi, &["script"]);
        assert!(!cleaned.contains("let a"));
        assert!(cleaned.contains("<div>a</div>"));
        assert!(cleaned.contains("Ende"));
    }

    #[test]
    fn test_truncate_and_collapse() {
        let long = "x".repeat(10_000);
        let t = truncate_chars(&long, 100);
        assert!(t.chars().count() <= 120);
        assert!(t.ends_with("…[abgeschnitten]"));

        let collapsed = collapse_blank_lines("a\n\n\n\nb");
        // 3 Leerzeilen im Input → max. 2 erhalten (= "a" + 3x \n + "b")
        assert_eq!(collapsed.trim_end(), "a\n\n\nb");
    }

    #[test]
    fn test_web_search_fallback_parsers() {
        let lite_html = r#"
            <table>
              <tr><td><a class="result-link" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fweather.example%2Froermond">Roermond Wetter</a></td></tr>
              <tr><td class="result-snippet">Aktuelle Vorhersage für Roermond.</td></tr>
            </table>
        "#;
        let lite = parse_ddg_lite_html(lite_html, 5).unwrap();
        assert_eq!(lite.len(), 1);
        assert_eq!(lite[0].title, "Roermond Wetter");
        assert_eq!(lite[0].url, "https://weather.example/roermond");
        assert!(lite[0].snippet.contains("Vorhersage"));

        let rss = r#"
            <rss><channel>
              <item>
                <title>Bing Treffer &amp; Details</title>
                <link>https://example.org/bing</link>
                <description><![CDATA[Kurze Beschreibung]]></description>
              </item>
            </channel></rss>
        "#;
        let bing = parse_bing_rss(rss, 5).unwrap();
        assert_eq!(bing.len(), 1);
        assert_eq!(bing[0].title, "Bing Treffer & Details");
        assert_eq!(bing[0].url, "https://example.org/bing");
        assert_eq!(bing[0].snippet, "Kurze Beschreibung");

        let wiki_json = r#"["Rust",["Rust (Programmiersprache)"],["Systemprogrammiersprache"],["https://de.wikipedia.org/wiki/Rust_(Programmiersprache)"]]"#;
        let wiki = parse_wikipedia_opensearch(wiki_json, 5).unwrap();
        assert_eq!(wiki.len(), 1);
        assert_eq!(wiki[0].title, "Rust (Programmiersprache)");
        assert_eq!(
            wiki[0].url,
            "https://de.wikipedia.org/wiki/Rust_(Programmiersprache)"
        );
    }

    #[tokio::test]
    async fn test_web_search_with_endpoints_falls_back_from_blocked_ddg() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.contains("/ddg-html") {
                    "HTTP/1.1 202 Accepted\r\ncontent-type: text/html\r\nconnection: close\r\n\r\n<html><body>anomaly challenge</body></html>".to_string()
                } else if first_line.contains("/ddg-lite") {
                    "HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nblocked".to_string()
                } else {
                    "HTTP/1.1 200 OK\r\ncontent-type: application/rss+xml\r\nconnection: close\r\n\r\n<rss><channel><item><title>Fallback OK</title><link>https://ok.example/test</link><description>Live Fallback</description></item></channel></rss>".to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = reqwest::Client::new();
        let endpoints = SearchEndpoints {
            ddg_html: format!("http://127.0.0.1:{port}/ddg-html"),
            ddg_lite: format!("http://127.0.0.1:{port}/ddg-lite"),
            bing_rss: format!("http://127.0.0.1:{port}/bing-rss"),
            wikipedia_opensearch: format!("http://127.0.0.1:{port}/wiki"),
        };
        let hits = web_search_with_endpoints(&client, "test", 5, &endpoints)
            .await
            .expect("fallback search must succeed");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Fallback OK");
        assert_eq!(hits[0].url, "https://ok.example/test");
    }

    #[tokio::test]
    async fn test_all_seven_api_web_search_and_extract_backends_and_failover() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = if path.starts_with("/searx/search") {
                        ("200 OK", r#"{"results":[{"title":"SearXNG Hit","url":"https://searx.example/1","content":"Selfhosted"}]}"#)
                    } else if path == "/tavily/search" {
                        ("200 OK", r#"{"results":[{"title":"Tavily Hit","url":"https://tavily.example/1","content":"AI Search"}]}"#)
                    } else if path == "/tavily/extract" {
                        ("200 OK", r#"{"results":[{"url":"https://example.org/a","raw_content":"Tavily extracted A"}]}"#)
                    } else if path == "/exa/search" {
                        ("200 OK", r#"{"results":[{"title":"Exa Hit","url":"https://exa.example/1","text":"Neural"}]}"#)
                    } else if path == "/exa/contents" {
                        ("200 OK", r#"{"results":[{"url":"https://example.org/b","text":"Exa content B"}]}"#)
                    } else if path.starts_with("/brave/res/v1/web/search") {
                        ("200 OK", r#"{"web":{"results":[{"title":"Brave Hit","url":"https://brave.example/1","description":"Independent"}]}}"#)
                    } else if path == "/firecrawl/v1/search" {
                        ("200 OK", r#"{"data":[{"title":"Firecrawl Hit","url":"https://fc.example/1","markdown":"Markdown"}]}"#)
                    } else if path == "/firecrawl/v1/scrape" {
                        ("200 OK", r#"{"data":{"markdown":"Firecrawl scraped"}}"#)
                    } else if path == "/perplexity/chat/completions" {
                        ("200 OK", r#"{"citations":["https://pplx.example/1"],"choices":[{"message":{"content":"Perplexity answer"}}]}"#)
                    } else if path == "/parallel/v1beta/search" {
                        ("200 OK", r#"{"results":[{"title":"Parallel Hit","url":"https://parallel.example/1","excerpts":["Excerpt"]}]}"#)
                    } else if path == "/parallel/v1beta/extract" {
                        ("200 OK", r#"{"results":[{"url":"https://example.org/p","full_content":"Parallel full"}]}"#)
                    } else if path == "/fail/search" {
                        ("500 Internal Server Error", r#"{"error":"boom"}"#)
                    } else {
                        ("404 Not Found", r#"{"error":"unknown"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base = format!("http://127.0.0.1:{port}");
        let mut cfg = WebSearchConfig {
            searxng_url: Some(format!("{base}/searx")),
            tavily_api_key: Some("tvly-test".to_string()),
            tavily_base_url: format!("{base}/tavily"),
            exa_api_key: Some("exa-test".to_string()),
            exa_base_url: format!("{base}/exa"),
            brave_api_key: Some("brave-test".to_string()),
            brave_base_url: format!("{base}/brave"),
            firecrawl_api_key: Some("fc-test".to_string()),
            firecrawl_base_url: format!("{base}/firecrawl"),
            perplexity_api_key: Some("pplx-test".to_string()),
            perplexity_base_url: format!("{base}/perplexity"),
            parallel_api_key: Some("par-test".to_string()),
            parallel_base_url: format!("{base}/parallel"),
            ..Default::default()
        };

        for (backend, expected_title) in [
            ("searxng", "SearXNG Hit"),
            ("tavily", "Tavily Hit"),
            ("exa", "Exa Hit"),
            ("brave", "Brave Hit"),
            ("firecrawl", "Firecrawl Hit"),
            ("perplexity", "Perplexity Source #1"),
            ("parallel", "Parallel Hit"),
        ] {
            cfg.search_backend = backend.to_string();
            let (hits, used) = web_search_with_config("rust", 3, &cfg).await.unwrap();
            assert_eq!(used, backend);
            assert_eq!(hits[0].title, expected_title);
        }

        // Auto failover: broken SearXNG -> automatically falls through to Tavily!
        cfg.search_backend = "auto".to_string();
        cfg.searxng_url = Some(format!("{base}/fail"));
        let (hits, used) = web_search_with_config("rust", 3, &cfg).await.unwrap();
        assert_eq!(used, "tavily");
        assert_eq!(hits[0].title, "Tavily Hit");

        // SSRF check must reject loopback/private target URLs inside web_extract_with_config
        let strict_guard = crate::guardrails::GuardrailConfig::default();
        let ssrf_err = web_extract_with_config(
            &[format!("{base}/tavily/extract")],
            1000,
            &cfg,
            &strict_guard,
        )
        .await
        .unwrap_err();
        let err_low = ssrf_err.to_string().to_ascii_lowercase();
        assert!(err_low.contains("blockiert") || err_low.contains("loopback"), "{ssrf_err}");

        // Public target URLs extract cleanly via Tavily & Parallel
        let out = web_extract_with_config(
            &["https://example.org/a".to_string()],
            2000,
            &cfg,
            &strict_guard,
        )
        .await
        .unwrap();
        assert!(out.contains("Tavily extracted A"), "{out}");

        cfg.extract_backend = "parallel".to_string();
        let pout = web_extract_with_config(
            &["https://example.org/p".to_string()],
            2000,
            &cfg,
            &strict_guard,
        )
        .await
        .unwrap();
        assert!(pout.contains("Parallel full"), "{pout}");
    }

    #[tokio::test]
    async fn v059_web_extract_enforces_initial_ssrf_redirects_and_body_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1) Direct web_extract blocks loopback and cloud metadata on the initial URL
        assert!(web_extract("http://127.0.0.1:80/", 1000).await.is_err());
        assert!(
            web_extract("http://169.254.169.254/latest/meta-data/", 1000)
                .await
                .is_err()
        );

        // 2) Mock local HTTP server testing redirects, metadata redirect block, max hops & 5 MiB cap
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    match path {
                        "/hop1" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/final" => {
                            let body = "Redirected OK body";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/redir-meta" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/loop" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/huge" => {
                            let mut payload = vec![b'A'; MAX_EXTRACT_BODY_BYTES + 4096];
                            let tail = b"PAST_CAP_MARKER";
                            let start = payload.len() - tail.len();
                            payload[start..].copy_from_slice(tail);
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&payload).await;
                        }
                        _ => {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let local_guard = crate::guardrails::GuardrailConfig {
            allow_private_urls: true,
            allow_localhost: true,
            ..crate::guardrails::GuardrailConfig::default()
        };

        // Valid localhost redirect succeeds when local guard permits localhost
        let ok = web_extract_direct_with_guardrails(
            &format!("http://127.0.0.1:{port}/hop1"),
            1000,
            &local_guard,
        )
        .await
        .unwrap();
        assert_eq!(ok, "Redirected OK body");

        // Redirect to cloud metadata is ALWAYS blocked even when allow_private_urls=true
        let meta_err = web_extract_direct_with_guardrails(
            &format!("http://127.0.0.1:{port}/redir-meta"),
            1000,
            &local_guard,
        )
        .await
        .unwrap_err();
        assert!(
            meta_err.to_string().to_ascii_lowercase().contains("metadata"),
            "expected metadata block, got: {meta_err}"
        );

        // Redirect loop exceeds max hops cleanly
        let loop_err = web_extract_direct_with_guardrails(
            &format!("http://127.0.0.1:{port}/loop"),
            1000,
            &local_guard,
        )
        .await
        .unwrap_err();
        assert!(loop_err.to_string().contains("Redirects"), "{loop_err}");

        // > 5 MiB body stops cleanly at cap without reading trailing sentinel
        let huge = web_extract_direct_with_guardrails(
            &format!("http://127.0.0.1:{port}/huge"),
            MAX_EXTRACT_BODY_BYTES + 10_000,
            &local_guard,
        )
        .await
        .unwrap();
        assert_eq!(huge.len(), MAX_EXTRACT_BODY_BYTES);
        assert!(!huge.contains("PAST_CAP_MARKER"));
    }
}
