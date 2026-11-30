//! Phase 1: Web-Tools (web_search, web_extract) — Parität zum Original-Hermes.
//!
//! - [`web_search`]: Suche über den DuckDuckGo-HTML-Endpoint (ohne API-Key).
//! - [`web_extract`]: URL abrufen und HTML in lesbaren Text konvertieren (html2text).

use anyhow::{Context, Result, anyhow};

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/126.0 Safari/537.36 HermesRust/0.1";

/// Ein Suchtreffer.
#[derive(Debug, Clone)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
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

/// Ruft eine URL ab und konvertiert HTML in lesbaren Text (MVP: html2text).
pub async fn web_extract(url: &str, char_limit: usize) -> Result<String> {
    let resp = WEB_HTTP_CLIENT
        .get(url)
        .timeout(std::time::Duration::from_secs(45))
        .send()
        .await
        .with_context(|| format!("Request fehlgeschlagen: {}", url))?;
    if !resp.status().is_success() {
        return Err(anyhow!("HTTP {} für {}", resp.status().as_u16(), url));
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let body = resp.text().await?;

    // Nicht-HTML (JSON, Plain Text): unverändert zurückgeben
    if !content_type.contains("html") && !body.trim_start().starts_with('<') {
        return Ok(truncate_chars(&body, char_limit));
    }

    // Nicht-renderte Blöcke vor der Konvertierung entfernen (scraper 0.20 hat keine DOM-Mutation)
    let cleaned = strip_blocks(&body, &["script", "style"]);
    let text = html2text::from_read(std::io::Cursor::new(cleaned.as_bytes()), 100)
        .map_err(|e| anyhow!("HTML-Konvertierung fehlgeschlagen: {}", e))?;
    Ok(truncate_chars(&collapse_blank_lines(&text), char_limit))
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
}
