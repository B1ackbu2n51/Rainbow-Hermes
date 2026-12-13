//! Native Langflow Workflow-Bridge (`langflow_list_flows`, `langflow_run`).
//!
//! Ermöglicht Rainbow Hermes, freigegebene Workflows auf einer konfigurierten
//! lokalen oder LAN-/Cloud-Langflow-Instanz (`POST /api/v1/run/{flow_id}`)
//! sicher auszuführen — mit DNS-Pinning, Redirect-Sperre, harter Cloud-Metadata-Sperre,
//! 4-MiB-Response-Cap und Fail-Closed-Flow-Allowlist.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub const MAX_LANGFLOW_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_LANGFLOW_TIMEOUT_SECS: u64 = 120;

/// Prüft, ob eine aufgelöste IP für eine konfigurierte Langflow-Instanz zulässig ist.
/// Erlaubt Loopback (lokales Langflow), RFC1918/ULA-LAN und öffentliche IPs,
/// sperrt aber Cloud-Metadata, Link-Local (`169.254.0.0/16`, `fe80::/10`),
/// Unspecified (`0.0.0.0`, `::`) und Multicast bedingungslos (inkl. IPv4-mapped IPv6).
pub fn is_allowed_langflow_ip(ip: IpAddr) -> bool {
    if crate::guardrails::GuardrailConfig::is_cloud_metadata_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_allowed_langflow_v4(v4),
        IpAddr::V6(v6) => {
            // Audit NEW-HIGH-01: IPv6-Loopback (`::1`) VOR `to_ipv4()` explizit erlauben, da
            // `Ipv6Addr::LOCALHOST.to_ipv4()` in Rust `Some(0.0.0.1)` liefert (was `o[0] == 0`
            // fälschlich sperren würde und damit `http://localhost:7860` auf Dual-Stack bricht).
            if v6.is_loopback() {
                return true;
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_allowed_langflow_v4(mapped);
            }
            let s = v6.segments();
            // NAT64 Well-Known (64:ff9b::/96) & Local-Use (64:ff9b:1::/48)
            if s[0] == 0x0064 && s[1] == 0xff9b {
                if s[2..6] == [0, 0, 0, 0] || (s[2] == 0x0001 && s[3..6] == [0, 0, 0]) {
                    let embedded = Ipv4Addr::new(
                        (s[6] >> 8) as u8,
                        (s[6] & 0xff) as u8,
                        (s[7] >> 8) as u8,
                        (s[7] & 0xff) as u8,
                    );
                    return is_allowed_langflow_v4(embedded);
                }
                // Audit R2-LOW-02: Nicht-/96-NAT64-Local-Use-Einbettungen (RFC 6052 /48, /56, /64)
                // fail-closed blockieren, damit eingebettete Metadata-IPs in s[3..6] nicht durchschlüpfen.
                return false;
            }
            // SIIT IPv4-translated (::ffff:0:0/96)
            if s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0 {
                let embedded = Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                );
                return is_allowed_langflow_v4(embedded);
            }
            // fe80::/10 link-local
            if (s[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            // AWS EC2 IPv6 IMDS fd00:ec2::254
            let aws_imds_v6 = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6 == aws_imds_v6 {
                return false;
            }
            true
        }
    }
}

fn is_allowed_langflow_v4(v4: Ipv4Addr) -> bool {
    if v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
        return false;
    }
    let o = v4.octets();
    // 169.254.0.0/16 (AWS/GCP/Azure metadata), 100.100.100.200 (Alibaba metadata), 0.0.0.0/8
    if o[0] == 0 || (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200] {
        return false;
    }
    true
}

/// Validiert die konfigurierte Langflow-Basis-URL syntaktisch (Schema, keine Credentials,
/// keine Query/Fragment, keine Cloud-Metadata-Hostnamen).
pub fn validate_langflow_base_url(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("Keine Langflow-URL konfiguriert (`langflow.base_url`).".to_string());
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Ungültige Langflow-URL '{trimmed}': {e}"))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Langflow-URL muss mit http:// oder https:// beginnen.".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Eingebettete Zugangsdaten in der Langflow-URL sind nicht erlaubt (nutze langflow.api_key).".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("Langflow-Basis-URL darf keine Query-Parameter oder Fragmente enthalten.".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "Langflow-URL enthält keinen Hostnamen.".to_string())?;
    let host_low = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        host_low.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "169.254.169.254"
            | "169.254.170.2"
            | "100.100.100.200"
    ) || host_low.ends_with(".metadata.google.internal")
    {
        return Err("Cloud-Metadata-Endpunkte sind als Langflow-Ziel gesperrt.".to_string());
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !is_allowed_langflow_ip(ip)
    {
        return Err(format!(
            "Ziel-IP '{}' ist aus Sicherheitsgründen (Link-Local/Metadata/Multicast) gesperrt.",
            ip
        ));
    }
    Ok(url)
}

/// Validiert eine Langflow-Flow-ID / Endpoint-Name (verhindert Path-Traversal & Query-Injection).
pub fn validate_langflow_flow_id(flow_id: &str) -> Result<String, String> {
    let trimmed = flow_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Ungültige Langflow-Flow-ID (1–128 Zeichen erforderlich).".to_string());
    }
    if trimmed == "."
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "Ungültige Langflow-Flow-ID '{trimmed}' (nur A–Z, 0–9, '-', '_', '.' erlaubt)."
        ));
    }
    Ok(trimmed.to_string())
}

/// Parst die konfigurierte Flow-Allowlist (JSON-Array oder komma-/zeilengetrennte Liste).
pub fn parse_allowed_flows(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    if s.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<String>>(s)
    {
        return arr
            .into_iter()
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect();
    }
    s.split([',', '\n', ';'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Fail-Closed Allowlist-Prüfung für `langflow_run`.
pub fn is_flow_allowed(flow_id: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return false;
    }
    let target = flow_id.trim();
    allowed
        .iter()
        .any(|entry| entry == "*" || entry.eq_ignore_ascii_case(target))
}

async fn build_pinned_langflow_client(
    url: &reqwest::Url,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "Langflow-URL ohne Host".to_string())?;
    let port = url.port_or_known_default().unwrap_or(7860);
    let mut pinned: Vec<SocketAddr> = Vec::new();
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !is_allowed_langflow_ip(ip) {
            return Err(format!("Langflow-IP '{ip}' ist gesperrt."));
        }
        pinned.push(SocketAddr::new(ip, port));
    } else {
        let lookup = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("DNS-Auflösung für Langflow-Host '{host}' fehlgeschlagen: {e}"))?;
        for addr in lookup {
            if !is_allowed_langflow_ip(addr.ip()) {
                return Err(format!(
                    "Langflow-Host '{host}' löst auf gesperrte IP '{}' auf (SSRF-Schutz).",
                    addr.ip()
                ));
            }
            pinned.push(addr);
        }
    }
    if pinned.is_empty() {
        return Err(format!(
            "Keine gültige IP-Adresse für Langflow-Host '{host}' gefunden."
        ));
    }
    // System-Proxy immer deaktivieren, damit `resolve_to_addrs` (DNS-Pinning & SSRF-Schutz)
    // weder für Loopback/LAN noch für öffentliche Langflow-Ziele durch einen Proxy umgangen wird.
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(5, 600)))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(host, &pinned)
        .build()
        .map_err(|e| format!("HTTP-Client für Langflow konnte nicht erstellt werden: {e}"))
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Fehler beim Lesen der Langflow-Antwort: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Langflow-Antwort überschreitet das Limit von {} MiB.",
                max_bytes / (1024 * 1024)
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Extrahiert den lesbaren Antworttext aus einer Standard-Langflow-`/api/v1/run/{id}`-JSON-Antwort.
pub fn extract_langflow_output_text(body: &Value) -> Option<String> {
    let mut texts: Vec<String> = Vec::new();
    if let Some(outer) = body.get("outputs").and_then(|v| v.as_array()) {
        for run_out in outer {
            if let Some(inner) = run_out.get("outputs").and_then(|v| v.as_array()) {
                for comp in inner {
                    let candidates = [
                        comp.pointer("/results/message/text"),
                        comp.pointer("/results/message/data/text"),
                        comp.pointer("/results/text/data/text"),
                        comp.pointer("/artifacts/message"),
                        comp.pointer("/outputs/message/message"),
                        comp.pointer("/messages/0/message"),
                    ];
                    for cand in candidates.into_iter().flatten() {
                        if let Some(s) = cand.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            if !texts.iter().any(|x| x == s) {
                                texts.push(s.to_string());
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
    if texts.is_empty()
        && let Some(direct) = body
            .get("result")
            .or_else(|| body.get("message"))
            .or_else(|| body.get("text"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        texts.push(direct.to_string());
    }
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("\n\n"))
    }
}

fn resolve_langflow_timeout(configs: &HashMap<String, String>) -> u64 {
    configs
        .get("langflow.timeout_secs")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(5, 600))
        .unwrap_or(DEFAULT_LANGFLOW_TIMEOUT_SECS)
}

/// Fragt verfügbare Flows von der konfigurierten Langflow-Instanz ab (`GET /api/v1/flows/`).
/// Wenn `include_unlisted == false` (Agent-Tool), werden nur freigegebene Flows geliefert.
pub async fn list_langflow_flows(
    configs: &HashMap<String, String>,
    include_unlisted: bool,
) -> Result<Value, String> {
    let raw_url = configs
        .get("langflow.base_url")
        .map(String::as_str)
        .unwrap_or("");
    let base_url = validate_langflow_base_url(raw_url)?;
    let api_key = configs
        .get("langflow.api_key")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allowed = parse_allowed_flows(configs.get("langflow.allowed_flows").map(String::as_str));
    let timeout = resolve_langflow_timeout(configs);
    let client = build_pinned_langflow_client(&base_url, timeout).await?;

    let target = format!("{}/api/v1/flows/?remove_example_flows=true", base_url.as_str().trim_end_matches('/'));
    let mut req = client.get(&target).header("Accept", "application/json");
    if let Some(ref k) = api_key {
        req = req.header("x-api-key", k);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Langflow nicht erreichbar ({}): {e}", base_url))?;
    let status = resp.status();
    let body_text = read_capped_body(resp, MAX_LANGFLOW_RESPONSE_BYTES).await?;
    if !status.is_success() {
        return Err(format!(
            "Langflow antwortete mit HTTP {} beim Laden der Flows: {}",
            status.as_u16(),
            body_text.chars().take(300).collect::<String>()
        ));
    }
    let parsed: Value = serde_json::from_str(&body_text)
        .map_err(|e| format!("Ungültiges JSON von Langflow /api/v1/flows/: {e}"))?;
    let raw_list = parsed
        .as_array()
        .cloned()
        .or_else(|| parsed.get("flows").and_then(|v| v.as_array()).cloned())
        .or_else(|| parsed.get("data").and_then(|v| v.as_array()).cloned())
        .unwrap_or_default();

    let total_discovered = raw_list.len();
    let mut flows: Vec<Value> = Vec::new();
    for item in raw_list {
        let id = item["id"].as_str().unwrap_or("").trim().to_string();
        if id.is_empty() {
            continue;
        }
        let endpoint_name = item["endpoint_name"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let is_allowed = is_flow_allowed(&id, &allowed)
            || endpoint_name
                .as_deref()
                .is_some_and(|ep| is_flow_allowed(ep, &allowed));
        if !include_unlisted && !is_allowed {
            continue;
        }
        flows.push(json!({
            "id": id,
            "name": item["name"].as_str().unwrap_or(&id),
            "description": item["description"].as_str().unwrap_or(""),
            "endpoint_name": endpoint_name,
            "allowed": is_allowed,
        }));
    }

    Ok(json!({
        "ok": true,
        "base_url": base_url.as_str().trim_end_matches('/'),
        "total_discovered": total_discovered,
        "allowed_count": flows.iter().filter(|f| f["allowed"] == true).count(),
        "flows": flows,
    }))
}

/// Startet einen explizit freigegebenen Langflow-Workflow (`POST /api/v1/run/{flow_id}?stream=false`).
pub async fn run_langflow_flow(
    configs: &HashMap<String, String>,
    args: &Value,
) -> Result<Value, String> {
    let raw_url = configs
        .get("langflow.base_url")
        .map(String::as_str)
        .unwrap_or("");
    let base_url = validate_langflow_base_url(raw_url)?;
    let raw_flow_id = args["flow_id"]
        .as_str()
        .or_else(|| args["flow"].as_str())
        .unwrap_or("");
    let flow_id = validate_langflow_flow_id(raw_flow_id)?;

    let allowed = parse_allowed_flows(configs.get("langflow.allowed_flows").map(String::as_str));
    if !is_flow_allowed(&flow_id, &allowed) {
        return Err(format!(
            "Langflow-Flow '{flow_id}' ist nicht in der Allowlist (`langflow.allowed_flows`) freigegeben. Gib ihn zuerst unter Command Center → Connectors → Langflow frei."
        ));
    }

    let input_value = args["input_value"]
        .as_str()
        .or_else(|| args["prompt"].as_str())
        .or_else(|| args["input"].as_str())
        .unwrap_or("")
        .to_string();
    let input_type = args["input_type"].as_str().unwrap_or("chat");
    let output_type = args["output_type"].as_str().unwrap_or("chat");

    let mut payload = json!({
        "input_value": input_value,
        "input_type": input_type,
        "output_type": output_type,
    });
    if let Some(sid) = args["session_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        payload["session_id"] = json!(sid);
    }
    if let Some(tweaks) = args.get("tweaks").filter(|v| v.is_object()) {
        payload["tweaks"] = tweaks.clone();
    }

    let api_key = configs
        .get("langflow.api_key")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let timeout = resolve_langflow_timeout(configs);
    let client = build_pinned_langflow_client(&base_url, timeout).await?;

    let target = format!(
        "{}/api/v1/run/{}?stream=false",
        base_url.as_str().trim_end_matches('/'),
        flow_id
    );
    let mut req = client
        .post(&target)
        .header("Accept", "application/json")
        .json(&payload);
    if let Some(ref k) = api_key {
        req = req.header("x-api-key", k);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Langflow-Workflow '{flow_id}' konnte nicht gestartet werden: {e}"))?;
    let status = resp.status();
    let body_text = read_capped_body(resp, MAX_LANGFLOW_RESPONSE_BYTES).await?;
    if !status.is_success() {
        return Err(format!(
            "Langflow-Flow '{flow_id}' fehlgeschlagen (HTTP {}): {}",
            status.as_u16(),
            body_text.chars().take(400).collect::<String>()
        ));
    }

    let parsed: Value = serde_json::from_str(&body_text).unwrap_or_else(|_| json!({ "raw": body_text }));
    let output_text = extract_langflow_output_text(&parsed);
    Ok(json!({
        "ok": true,
        "flow_id": flow_id,
        "session_id": parsed.get("session_id").cloned().unwrap_or(Value::Null),
        "output_text": output_text,
        "outputs": parsed.get("outputs").cloned().unwrap_or(parsed),
    }))
}

/// Prüft die Erreichbarkeit der konfigurierten Langflow-Instanz (Health + optional Flow-Anzahl).
pub async fn test_langflow_connection(configs: &HashMap<String, String>) -> Result<Value, String> {
    match list_langflow_flows(configs, true).await {
        Ok(data) => Ok(json!({
            "ok": true,
            "base_url": data["base_url"],
            "flow_count": data["total_discovered"],
            "allowed_count": data["allowed_count"],
            "message": format!(
                "Verbunden mit Langflow ({} Flows gefunden, {} freigegeben).",
                data["total_discovered"].as_u64().unwrap_or(0),
                data["allowed_count"].as_u64().unwrap_or(0)
            )
        })),
        Err(flows_err) => {
            // Fallback: `/health` prüfen, falls Auth/Flows-Endpoint gesperrt ist.
            let raw_url = configs
                .get("langflow.base_url")
                .map(String::as_str)
                .unwrap_or("");
            let base_url = validate_langflow_base_url(raw_url)?;
            let client = build_pinned_langflow_client(&base_url, 10).await?;
            let health_url = format!("{}/health", base_url.as_str().trim_end_matches('/'));
            if let Ok(resp) = client.get(&health_url).send().await
                && resp.status().is_success()
            {
                return Err(format!(
                    "Langflow /health erreichbar, aber /api/v1/flows/ fehlgeschlagen (API-Key prüfen): {flows_err}"
                ));
            }
            Err(flows_err)
        }
    }
}

pub fn langflow_list_flows_schema() -> Value {
    json!({
        "name": "langflow_list_flows",
        "description": "Listet alle für Rainbow Hermes freigegebenen Workflows (Allowlist) auf der konfigurierten Langflow-Instanz auf.",
        "parameters": {
            "type": "object",
            "properties": {}
        }
    })
}

pub fn langflow_run_schema() -> Value {
    json!({
        "name": "langflow_run",
        "description": "Startet einen freigegebenen Langflow-Workflow (`POST /api/v1/run/{flow_id}`) mit Eingabetext und optionalen Tweaks und liefert dessen Antwort zurück.",
        "parameters": {
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID oder Endpoint-Name des freigegebenen Langflow-Flows (aus langflow_list_flows)"
                },
                "input_value": {
                    "type": "string",
                    "description": "Eingabetext / Prompt für den Langflow-Workflow"
                },
                "input_type": {
                    "type": "string",
                    "description": "Langflow input_type (Default: 'chat')"
                },
                "output_type": {
                    "type": "string",
                    "description": "Langflow output_type (Default: 'chat')"
                },
                "session_id": {
                    "type": "string",
                    "description": "Optionale Session-ID zur Kontext-Fortführung im Langflow-Flow"
                },
                "tweaks": {
                    "type": "object",
                    "description": "Optionale Langflow Component-Tweaks (JSON-Objekt)"
                }
            },
            "required": ["flow_id", "input_value"]
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_url_allows_loopback_and_lan_but_blocks_metadata_and_credentials() {
        assert!(is_allowed_langflow_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_allowed_langflow_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(validate_langflow_base_url("http://127.0.0.1:7860").is_ok());
        assert!(validate_langflow_base_url("http://[::1]:7860").is_ok());
        assert!(validate_langflow_base_url("http://localhost:7860").is_ok());
        assert!(validate_langflow_base_url("http://192.168.1.42:7860/").is_ok());
        assert!(validate_langflow_base_url("https://langflow.example.com").is_ok());

        assert!(validate_langflow_base_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_langflow_base_url("http://metadata.google.internal").is_err());
        assert!(validate_langflow_base_url("http://metadata").is_err());
        assert!(validate_langflow_base_url("http://instance-data.ec2.internal").is_err());
        assert!(validate_langflow_base_url("http://[::ffff:169.254.169.254]:80").is_err());
        assert!(validate_langflow_base_url("http://[::169.254.169.254]:80").is_err());
        assert!(validate_langflow_base_url("http://[64:ff9b::169.254.169.254]:80").is_err());
        assert!(validate_langflow_base_url("http://[64:ff9b:1::169.254.169.254]:80").is_err());
        assert!(validate_langflow_base_url("http://[64:ff9b:1:a9fe:a9:fe00:0101:0101]:80").is_err());
        assert!(validate_langflow_base_url("http://[::ffff:0:169.254.169.254]:80").is_err());
        assert!(validate_langflow_base_url("http://[fe80::1]:7860").is_err());
        assert!(validate_langflow_base_url("http://[fd00:ec2::254]").is_err());
        assert!(validate_langflow_base_url("http://user:pass@127.0.0.1:7860").is_err());
        assert!(validate_langflow_base_url("file:///etc/passwd").is_err());
        assert!(validate_langflow_base_url("http://127.0.0.1:7860?foo=bar").is_err());
    }

    #[test]
    fn flow_id_and_allowlist_fail_closed() {
        assert!(validate_langflow_flow_id("my-rag-flow_v1").is_ok());
        assert!(validate_langflow_flow_id(".").is_err());
        assert!(validate_langflow_flow_id("../admin").is_err());
        assert!(validate_langflow_flow_id("flow?stream=true").is_err());
        assert!(validate_langflow_flow_id("flow/sub").is_err());
        assert!(validate_langflow_flow_id("").is_err());

        assert!(!is_flow_allowed("my-flow", &[]));
        assert!(is_flow_allowed("my-flow", &parse_allowed_flows(Some("a, my-flow, b"))));
        assert!(is_flow_allowed("MY-FLOW", &parse_allowed_flows(Some(r#"["my-flow"]"#))));
        assert!(!is_flow_allowed("other", &parse_allowed_flows(Some("my-flow"))));
        assert!(is_flow_allowed("anything", &parse_allowed_flows(Some("*"))));
    }

    #[test]
    fn extract_langflow_output_text_parses_standard_nested_response() {
        let sample = json!({
            "session_id": "s1",
            "outputs": [{
                "outputs": [{
                    "results": {
                        "message": { "text": "Hallo aus Langflow!" }
                    }
                }]
            }]
        });
        assert_eq!(
            extract_langflow_output_text(&sample).as_deref(),
            Some("Hallo aus Langflow!")
        );
    }

    #[tokio::test]
    async fn langflow_list_and_run_enforce_allowlist_and_send_api_key_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let req_low = req.to_ascii_lowercase();
                assert!(
                    req_low.contains("x-api-key: lf-secret-test"),
                    "must forward x-api-key header, got: {req}"
                );
                let body = if req.starts_with("GET /api/v1/flows/") {
                    json!([
                        { "id": "flow-1", "name": "RAG Flow", "endpoint_name": "rag-flow", "description": "Docs RAG" },
                        { "id": "flow-2", "name": "Secret Admin", "endpoint_name": "admin-flow", "description": "Blocked" }
                    ])
                    .to_string()
                } else if req.starts_with("POST /api/v1/run/rag-flow?stream=false") {
                    assert!(req.contains("Bitte zusammenfassen"), "payload missing input: {req}");
                    json!({
                        "session_id": "lf-s1",
                        "outputs": [{
                            "outputs": [{
                                "results": { "message": { "text": "Antwort von Langflow RAG" } }
                            }]
                        }]
                    })
                    .to_string()
                } else {
                    panic!("unexpected mock langflow request: {req}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut configs = HashMap::new();
        configs.insert("langflow.base_url".to_string(), format!("http://{addr}"));
        configs.insert("langflow.api_key".to_string(), "lf-secret-test".to_string());
        configs.insert("langflow.allowed_flows".to_string(), r#"["rag-flow"]"#.to_string());

        // 1. Agent-facing list (include_unlisted=false) returns ONLY allowlisted flow
        let agent_list = list_langflow_flows(&configs, false).await.unwrap();
        assert_eq!(agent_list["total_discovered"], 2);
        assert_eq!(agent_list["flows"].as_array().unwrap().len(), 1);
        assert_eq!(agent_list["flows"][0]["endpoint_name"], "rag-flow");

        // 2. UI discovery (include_unlisted=true) returns both flows with allowed flags
        let ui_list = list_langflow_flows(&configs, true).await.unwrap();
        assert_eq!(ui_list["flows"].as_array().unwrap().len(), 2);

        // 3. Non-allowlisted flow fails closed without hitting server
        let blocked = run_langflow_flow(
            &configs,
            &json!({ "flow_id": "admin-flow", "input_value": "hack" }),
        )
        .await;
        assert!(blocked.is_err(), "unlisted flow must be rejected fail-closed");

        // 4. Allowlisted flow executes and parses output_text
        let res = run_langflow_flow(
            &configs,
            &json!({ "flow_id": "rag-flow", "input_value": "Bitte zusammenfassen" }),
        )
        .await
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["output_text"], "Antwort von Langflow RAG");

        let _ = server.await;
    }
}
