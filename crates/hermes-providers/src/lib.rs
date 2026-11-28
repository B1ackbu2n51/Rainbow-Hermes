//! Local inference discovery and provider clients for Hermes.
//!
//! `InferenceProvider` probes a host for running local servers (LM Studio on :1234,
//! Ollama on :11434, vLLM/llama.cpp on :8000/:8080) and lists their models; it also
//! speaks OpenAI-compatible /v1/chat/completions plus the native Anthropic
//! /v1/messages protocol. `ProviderErrorKind` classifies call failures so the agent
//! loop can decide whether to retry, wait or fall back to another model.

use anyhow::Result;
use hermes_types::DiscoveredEndpoint;
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;

// WP-K1: Vendored schema sanitizer (hermes-agent-ultra / Lumio-Research). Applied to
// local-provider tool schemas after `relax_json_schema` — see module docs.
pub mod schema_sanitizer;

// ── Phase 2.2: Error-Classification für die Provider-Fallback-Kette ────────────
/// Classification of a failed provider call; decides whether the fallback chain retries, waits or gives up.
/// Klassifizierung von Provider-Fehlern (entscheidet, ob/wohin gefailt wird).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderErrorKind {
    /// Auth-Fehler (401/403) — mit demselben Key erneut versuchen bringt nichts.
    Auth,
    /// Rate-Limit (429) — kurz warten oder Fallback-Modell probieren.
    RateLimit,
    /// Request lief in einen Timeout — Fallback-Modell probieren.
    Timeout,
    /// Server nicht erreichbar / 5xx — Fallback-Modell probieren.
    Unavailable,
    /// Request selbst ungültig (sonstiges 4xx) — kein Fallback sinnvoll.
    BadRequest,
    /// Sonstiges/Unbekanntes.
    Other,
}

impl ProviderErrorKind {
    /// Stable snake_case name of this error kind (used in logs/UI).
    pub fn label(self) -> &'static str {
        match self {
            ProviderErrorKind::Auth => "auth",
            ProviderErrorKind::RateLimit => "rate_limit",
            ProviderErrorKind::Timeout => "timeout",
            ProviderErrorKind::Unavailable => "unavailable",
            ProviderErrorKind::BadRequest => "bad_request",
            ProviderErrorKind::Other => "other",
        }
    }

    /// Map an HTTP status code to a kind (401/403→Auth, 429→RateLimit, 5xx→Unavailable, other 4xx→BadRequest).
    /// Klassifiziert einen HTTP-Status-Code.
    pub fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => ProviderErrorKind::Auth,
            429 => ProviderErrorKind::RateLimit,
            500..=599 => ProviderErrorKind::Unavailable,
            400..=499 => ProviderErrorKind::BadRequest,
            _ => ProviderErrorKind::Other,
        }
    }
}

/// Structured error for one provider call; `status` is None when no HTTP response arrived at all (network/timeout).
/// Strukturierter Provider-Call-Fehler mit Klassifikation (Phase 2.2).
#[derive(Debug)]
pub struct ProviderCallError {
    pub kind: ProviderErrorKind,
    pub status: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for ProviderCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ProviderCallError {}

/// Client for one inference endpoint (OpenAI-compatible or Anthropic); `base_url` may already include a /v1 suffix — both forms are handled.
pub struct InferenceProvider {
    client: Client,
    pub base_url: String,
    pub api_key: Option<String>,
}

impl InferenceProvider {
    /// Create with the default 600s idle-read timeout (matches streaming LLM workloads).
    pub fn new(base_url: String, api_key: Option<String>) -> Self {
        Self::new_with_timeout(base_url, api_key, 600)
    }

    /// Create with an explicit idle-read timeout in seconds (and bounded connect timeout) so
    /// slow-but-active SSE streams are never killed mid-generation by a whole-request deadline.
    pub fn new_with_timeout(base_url: String, api_key: Option<String>, timeout_secs: u64) -> Self {
        let idle_secs = timeout_secs.max(1);
        let connect_secs = idle_secs.min(15);
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(connect_secs))
            .read_timeout(Duration::from_secs(idle_secs))
            .build()
            .unwrap_or_default();

        Self {
            client,
            base_url,
            api_key,
        }
    }

    fn classify_reqwest_error(
        err: &reqwest::Error,
        default_kind: ProviderErrorKind,
    ) -> (ProviderErrorKind, String) {
        use std::error::Error as _;
        let mut msg = err.to_string();
        let mut is_timeout = err.is_timeout();
        let mut cur = err.source();
        let mut causes = Vec::new();
        while let Some(src) = cur {
            let s = src.to_string();
            let lower = s.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                is_timeout = true;
            }
            if !msg.contains(&s) && causes.last().map(|p: &String| p != &s).unwrap_or(true) {
                causes.push(s);
            }
            cur = src.source();
        }
        if !causes.is_empty() {
            msg = format!("{}: {}", msg, causes.join(": "));
        }
        let kind = if is_timeout {
            ProviderErrorKind::Timeout
        } else {
            default_kind
        };
        (kind, msg)
    }

    /// Probe `host` (default 127.0.0.1) on the well-known local-inference ports and return every endpoint that answers
    /// with a model list; probes run in parallel with a ~2.0s timeout.
    /// Scannt einen Host auf lokale Inferenz-Server (LM Studio :1234, Ollama :11434, vLLM/llama.cpp :8000, :8080)
    pub async fn discover_local(host: Option<&str>) -> Vec<DiscoveredEndpoint> {
        let (target_host, explicit_port) = match host.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Self::parse_host_and_port(raw),
            None => ("127.0.0.1".to_string(), None),
        };
        if target_host.is_empty() {
            return Vec::new();
        }
        let ports: Vec<u16> = match explicit_port {
            Some(p) => vec![p],
            None => vec![1234, 11434, 8000, 8080],
        };
        let client = Client::builder()
            .timeout(Duration::from_millis(2000))
            .build()
            .unwrap_or_default();

        let mut tasks = Vec::with_capacity(ports.len());
        for port in ports {
            let c = client.clone();
            let h = target_host.clone();
            tasks.push(tokio::spawn(async move {
                Self::probe_endpoint(&c, &h, port).await
            }));
        }
        let mut results = Vec::new();
        for t in tasks {
            if let Ok(Some(ep)) = t.await {
                results.push(ep);
            }
        }
        results.sort_by_key(|ep| ep.port);
        results
    }

    /// Normalizes a user-supplied host/URL (e.g. `http://192.168.1.5:1234/v1`) into `(host, optional_port)`.
    pub fn parse_host_and_port(raw: &str) -> (String, Option<u16>) {
        let mut s = raw.trim();
        for prefix in ["http://", "https://", "HTTP://", "HTTPS://"] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest;
                break;
            }
        }
        let authority = s.split('/').next().unwrap_or("").trim();
        if let Some(inner) = authority.strip_prefix('[')
            && let Some((v6_host, after)) = inner.split_once(']')
        {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0);
            return (v6_host.trim().to_string(), port);
        }
        if let Some((h, p_str)) = authority.rsplit_once(':')
            && !h.contains(':')
            && let Ok(p) = p_str.trim().parse::<u16>()
            && p > 0
        {
            return (h.trim().to_string(), Some(p));
        }
        (authority.to_string(), None)
    }

    /// Returns true if `ip` is a private RFC1918 LAN address (excluding loopback and link-local).
    pub fn is_private_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();
        a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
    }

    /// Returns true if `ip` belongs to the Tailscale CGNAT range (`100.64.0.0/10`).
    pub fn is_tailscale_ipv4(ip: std::net::Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();
        a == 100 && (64..=127).contains(&b)
    }

    /// Extracts all valid IPv4 addresses from `ipconfig` / `ip addr` output text.
    pub fn parse_ipv4s_from_text(text: &str) -> Vec<std::net::Ipv4Addr> {
        let mut out = Vec::new();
        for tok in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if tok.matches('.').count() == 3
                && let Ok(ip) = tok.parse::<std::net::Ipv4Addr>()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        out
    }

    /// Parses Windows `ipconfig` adapter sections, prioritizing physical adapters with gateway
    /// and excluding virtual switches (`vEthernet`, WSL, Hyper-V, Docker, Tailscale) and gateway IPs.
    pub fn parse_windows_ipconfig_lan_ips(text: &str) -> Vec<std::net::Ipv4Addr> {
        let mut physical_with_gw: Vec<std::net::Ipv4Addr> = Vec::new();
        let mut physical_other: Vec<std::net::Ipv4Addr> = Vec::new();
        let mut virtual_ips: Vec<std::net::Ipv4Addr> = Vec::new();

        let mut cur_virtual = false;
        let mut cur_has_gw = false;
        let mut cur_ips: Vec<std::net::Ipv4Addr> = Vec::new();

        let flush = |is_virt: bool,
                     has_gw: bool,
                     ips: Vec<std::net::Ipv4Addr>,
                     pgw: &mut Vec<std::net::Ipv4Addr>,
                     pother: &mut Vec<std::net::Ipv4Addr>,
                     vips: &mut Vec<std::net::Ipv4Addr>| {
            let target = if is_virt {
                vips
            } else if has_gw {
                pgw
            } else {
                pother
            };
            for ip in ips {
                if !target.contains(&ip) {
                    target.push(ip);
                }
            }
        };

        for line in text.lines() {
            let trimmed_end = line.trim_end();
            if trimmed_end.is_empty() {
                continue;
            }
            if !line.starts_with(char::is_whitespace) && trimmed_end.ends_with(':') {
                flush(
                    cur_virtual,
                    cur_has_gw,
                    std::mem::take(&mut cur_ips),
                    &mut physical_with_gw,
                    &mut physical_other,
                    &mut virtual_ips,
                );
                let h = trimmed_end.to_ascii_lowercase();
                cur_virtual = [
                    "vethernet",
                    "hyper-v",
                    "wsl",
                    "docker",
                    "vmware",
                    "virtualbox",
                    "bluetooth",
                    "loopback",
                    "default switch",
                    "tailscale",
                ]
                .iter()
                .any(|kw| h.contains(kw));
                cur_has_gw = false;
                continue;
            }

            let lower = line.to_ascii_lowercase();
            if lower.contains("standardgateway") || lower.contains("default gateway") {
                if let Some((_, rhs)) = line.split_once(':')
                    && !rhs.trim().is_empty()
                {
                    cur_has_gw = true;
                }
                continue;
            }
            if lower.contains("ipv4") {
                for ip in Self::parse_ipv4s_from_text(line) {
                    let last = ip.octets()[3];
                    if Self::is_private_lan_ipv4(ip) && last != 0 && last != 255 && !cur_ips.contains(&ip) {
                        cur_ips.push(ip);
                    }
                }
            }
        }
        flush(
            cur_virtual,
            cur_has_gw,
            cur_ips,
            &mut physical_with_gw,
            &mut physical_other,
            &mut virtual_ips,
        );

        let mut out = physical_with_gw;
        for ip in physical_other {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if out.is_empty() {
            out = virtual_ips;
        }
        out
    }

    /// Extracts dynamic RFC1918 and Tailscale peer IPs from `arp -a` output.
    pub fn parse_arp_lan_peers(text: &str) -> Vec<std::net::Ipv4Addr> {
        let mut out = Vec::new();
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            if lower.starts_with("schnittstelle:")
                || lower.starts_with("interface:")
                || lower.contains("statisch")
                || lower.contains("static")
            {
                continue;
            }
            if let Some(ip) = Self::parse_ipv4s_from_text(t).into_iter().next() {
                let last = ip.octets()[3];
                if (Self::is_private_lan_ipv4(ip) || Self::is_tailscale_ipv4(ip))
                    && last != 0
                    && last != 255
                    && !out.contains(&ip)
                {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Extracts online IPv4 Tailscale peers from `tailscale status --json` output.
    pub fn parse_tailscale_status_peers(json_text: &str) -> Vec<std::net::Ipv4Addr> {
        let Ok(v) = serde_json::from_str::<Value>(json_text) else {
            return Vec::new();
        };
        let Some(peers) = v["Peer"].as_object() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for peer in peers.values() {
            if peer["Online"].as_bool() == Some(false) {
                continue;
            }
            if let Some(ips) = peer["TailscaleIPs"].as_array() {
                for val in ips {
                    if let Some(s) = val.as_str()
                        && let Ok(ip) = s.trim().parse::<std::net::Ipv4Addr>()
                        && Self::is_tailscale_ipv4(ip)
                        && !out.contains(&ip)
                    {
                        out.push(ip);
                    }
                }
            }
        }
        out
    }

    /// Deduplicates private LAN IPs into `/24` prefixes (at most 3, keeping default-route first).
    pub fn local_lan_prefixes(ips: &[std::net::Ipv4Addr]) -> Vec<(u8, u8, u8)> {
        let mut prefixes: Vec<(u8, u8, u8)> = Vec::new();
        for &ip in ips {
            if !Self::is_private_lan_ipv4(ip) {
                continue;
            }
            let [a, b, c, _] = ip.octets();
            let p = (a, b, c);
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
            if prefixes.len() >= 3 {
                break;
            }
        }
        prefixes
    }

    fn detect_local_lan_ips() -> Vec<std::net::Ipv4Addr> {
        let mut ips: Vec<std::net::Ipv4Addr> = Vec::new();
        // 1. Default-route IPv4 via non-sending UDP connect trick (instant, cross-platform).
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect("1.1.1.1:80").is_ok()
            && let Ok(std::net::SocketAddr::V4(addr)) = sock.local_addr()
        {
            let ip = *addr.ip();
            if Self::is_private_lan_ipv4(ip) {
                ips.push(ip);
            }
        }
        // 2. Also collect physical adapter IPv4s via OS tooling (skipping virtual switches & gateways).
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if let Ok(out) = std::process::Command::new("ipconfig")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for ip in Self::parse_windows_ipconfig_lan_ips(&text) {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(out) = std::process::Command::new("ip")
                .args(["-4", "-o", "addr", "show"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for ip in Self::parse_ipv4s_from_text(&text) {
                    if Self::is_private_lan_ipv4(ip) && !ips.contains(&ip) {
                        let last = ip.octets()[3];
                        if last != 0 && last != 255 {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
        ips
    }

    fn detect_arp_peers() -> Vec<std::net::Ipv4Addr> {
        let mut cmd = std::process::Command::new("arp");
        cmd.arg("-a");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.output() {
            Ok(out) => Self::parse_arp_lan_peers(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => Vec::new(),
        }
    }

    fn detect_tailscale_peers() -> Vec<std::net::Ipv4Addr> {
        let mut cmd = std::process::Command::new("tailscale");
        cmd.args(["status", "--json"]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.output() {
            Ok(out) if out.status.success() => {
                Self::parse_tailscale_status_peers(&String::from_utf8_lossy(&out.stdout))
            }
            _ => Vec::new(),
        }
    }

    /// 3-tier LAN inference discovery:
    /// 1. Localhost in parallel (`1234`, `11434`, `8000`, `8080`)
    /// 2. Known active ARP & online Tailscale peers (`650ms` TCP connect timeout)
    /// 3. Remaining hosts in physical `/24` LAN subnets (`450ms` TCP timeout, bounded concurrency 64)
    ///
    /// HTTP model probing runs only on open TCP ports (`2500ms` timeout).
    pub async fn discover_lan() -> (Vec<DiscoveredEndpoint>, Vec<String>) {
        let ports: [u16; 4] = [1234, 11434, 8000, 8080];
        let http_client = Client::builder()
            .timeout(Duration::from_millis(2500))
            .build()
            .unwrap_or_default();

        // Phase 1: Localhost in parallel
        let mut local_tasks = Vec::with_capacity(ports.len());
        for &port in &ports {
            let c = http_client.clone();
            local_tasks.push(tokio::spawn(async move {
                Self::probe_endpoint(&c, "127.0.0.1", port).await
            }));
        }
        let mut results: Vec<DiscoveredEndpoint> = Vec::new();
        let mut local_found_ports = std::collections::HashSet::new();
        for t in local_tasks {
            if let Ok(Some(ep)) = t.await {
                local_found_ports.insert(ep.port);
                results.push(ep);
            }
        }

        // Phase 2: Adapter IPs + known ARP & Tailscale peers
        let (local_ips, arp_peers, tailscale_peers) = tokio::task::spawn_blocking(|| {
            (
                Self::detect_local_lan_ips(),
                Self::detect_arp_peers(),
                Self::detect_tailscale_peers(),
            )
        })
        .await
        .unwrap_or_default();

        let local_ip_set: std::collections::HashSet<std::net::Ipv4Addr> =
            local_ips.iter().copied().collect();
        let prefixes = Self::local_lan_prefixes(&local_ips);
        let mut scanned_subnets: Vec<String> = prefixes
            .iter()
            .map(|(a, b, c)| format!("{}.{}.{}.0/24", a, b, c))
            .collect();
        if !tailscale_peers.is_empty() {
            scanned_subnets.push(format!("Tailscale ({} Peers)", tailscale_peers.len()));
        }

        let mut priority_ips: Vec<std::net::Ipv4Addr> = Vec::new();
        for ip in arp_peers.into_iter().chain(tailscale_peers) {
            if !priority_ips.contains(&ip) {
                priority_ips.push(ip);
            }
        }
        let priority_ip_set: std::collections::HashSet<std::net::Ipv4Addr> =
            priority_ips.iter().copied().collect();

        let mut tcp_handles = Vec::new();
        if !priority_ips.is_empty() {
            let p_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(48));
            for ip in priority_ips {
                let is_self_ip = local_ip_set.contains(&ip);
                for &port in &ports {
                    if is_self_ip && local_found_ports.contains(&port) {
                        continue;
                    }
                    let permit_sem = p_sem.clone();
                    let addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, port));
                    tcp_handles.push(tokio::spawn(async move {
                        let Ok(_permit) = permit_sem.acquire_owned().await else {
                            return None;
                        };
                        match tokio::time::timeout(
                            Duration::from_millis(650),
                            tokio::net::TcpStream::connect(addr),
                        )
                        .await
                        {
                            Ok(Ok(_stream)) => Some((ip.to_string(), port)),
                            _ => None,
                        }
                    }));
                }
            }
        }

        if !prefixes.is_empty() {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
            for (a, b, c) in prefixes {
                for host_octet in 1u8..=254u8 {
                    let ip = std::net::Ipv4Addr::new(a, b, c, host_octet);
                    if priority_ip_set.contains(&ip) {
                        continue;
                    }
                    let is_self_ip = local_ip_set.contains(&ip);
                    for &port in &ports {
                        if is_self_ip && local_found_ports.contains(&port) {
                            continue;
                        }
                        let permit_sem = sem.clone();
                        let addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, port));
                        tcp_handles.push(tokio::spawn(async move {
                            let Ok(_permit) = permit_sem.acquire_owned().await else {
                                return None;
                            };
                            match tokio::time::timeout(
                                Duration::from_millis(450),
                                tokio::net::TcpStream::connect(addr),
                            )
                            .await
                            {
                                Ok(Ok(_stream)) => Some((ip.to_string(), port)),
                                _ => None,
                            }
                        }));
                    }
                }
            }
        }

        let mut open_candidates: Vec<(String, u16)> = Vec::new();
        for h in tcp_handles {
            if let Ok(Some(hit)) = h.await {
                open_candidates.push(hit);
            }
        }

        // Phase 3: HTTP model-list probe only for open TCP ports
        let mut http_handles = Vec::with_capacity(open_candidates.len());
        for (ip, port) in open_candidates {
            let c = http_client.clone();
            http_handles.push(tokio::spawn(async move {
                Self::probe_endpoint(&c, &ip, port).await
            }));
        }
        for h in http_handles {
            if let Ok(Some(ep)) = h.await
                && !results
                    .iter()
                    .any(|r| r.host == ep.host && r.port == ep.port)
            {
                results.push(ep);
            }
        }

        results.sort_by(|a, b| {
            let a_local = a.host == "127.0.0.1" || a.host == "localhost";
            let b_local = b.host == "127.0.0.1" || b.host == "localhost";
            b_local
                .cmp(&a_local)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.port.cmp(&b.port))
        });

        (results, scanned_subnets)
    }

    async fn probe_endpoint(client: &Client, host: &str, port: u16) -> Option<DiscoveredEndpoint> {
        let base = format!("http://{}:{}", host, port);

        // 1. OpenAI-compatible & LM Studio Probes (/v1/models, fallback /api/v0/models)
        if port != 11434 {
            for (path, force_lm_studio) in [("/v1/models", false), ("/api/v0/models", true)] {
                if let Ok(resp) = client.get(format!("{}{}", base, path)).send().await
                    && resp.status().is_success()
                    && let Ok(data) = resp.json::<Value>().await
                    && (data["data"].is_array() || data["object"].as_str() == Some("list"))
                {
                    let models = data["data"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| m["id"].as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();

                    return Some(DiscoveredEndpoint {
                        host: host.to_string(),
                        port,
                        provider_type: if port == 1234 || force_lm_studio {
                            "lm_studio".to_string()
                        } else {
                            "openai_compatible".to_string()
                        },
                        is_available: true,
                        models,
                    });
                }
            }
        }

        // 2. Ollama Probe (/api/tags — on 11434 or as fallback on custom ports)
        if let Ok(resp) = client.get(format!("{}/api/tags", base)).send().await
            && resp.status().is_success()
            && let Ok(data) = resp.json::<Value>().await
            && data["models"].is_array()
        {
            let models = data["models"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| m["name"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            return Some(DiscoveredEndpoint {
                host: host.to_string(),
                port,
                provider_type: "ollama".to_string(),
                is_available: true,
                models,
            });
        }

        None
    }

    /// Schema-Relaxation für lokale Qwen / llama.cpp Modelle (Entfernen von $ref, Bounds-Checks)
    pub fn relax_json_schema(mut schema: Value) -> Value {
        Self::clean_schema_node(&mut schema);
        schema
    }

    fn clean_schema_node(val: &mut Value) {
        match val {
            Value::Object(map) => {
                // $ref auflösen bzw. entfernen falls nicht aufgelöst
                map.remove("$schema");
                map.remove("$ref");

                // Bounds-Check für Qwen
                // Local Qwen models reject maximum > 1999, so clamp larger bounds down.
                if let Some(max_val) = map.get_mut("maximum")
                    && let Some(num) = max_val.as_i64()
                    && num > 1999
                {
                    *max_val = json!(1999);
                }

                for (_k, v) in map.iter_mut() {
                    Self::clean_schema_node(v);
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    Self::clean_schema_node(item);
                }
            }
            _ => {}
        }
    }

    /// VRAM-Auto-Load vor Prompt-Start (Preload)
    pub async fn preload_model_vram(&self, model: &str) -> Result<()> {
        let url = format!(
            "{}/v1/chat/completions",
            self.base_url.trim_end_matches('/')
        );
        // A 1-token completion forces the server to load the model weights into VRAM.
        let body = json!({
            "model": model,
            "messages": [{"role": "system", "content": "ping"}],
            "max_tokens": 1
        });

        let mut req = self.client.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }

        // L-07: Fehler und HTTP-Status werden jetzt gemeldet statt stillschweigend verworfen.
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            anyhow::bail!(
                "VRAM-Preload fehlgeschlagen (HTTP {}): {}",
                status,
                err_text
            );
        }
        Ok(())
    }

    /// Führt eine Chat-Completion Anfrage aus (OpenAI-kompatibel für LM Studio, Ollama, vLLM).
    /// H-07: Anthropic-Endpoints werden jetzt mit dem nativen /v1/messages-Protokoll angesprochen.
    pub async fn chat_completion(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> Result<Value> {
        self.chat_completion_typed(model, messages, tools, temperature, max_tokens)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))
    }

    fn is_anthropic_endpoint(&self) -> bool {
        self.base_url.contains("api.anthropic.com")
    }

    fn openai_chat_completions_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/v1") {
            format!("{}/chat/completions", base)
        } else if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{}/v1/chat/completions", base)
        }
    }

    fn is_local_openai_endpoint(&self) -> bool {
        let b = self.base_url.to_ascii_lowercase();
        b.contains("127.0.0.1") || b.contains("localhost") || b.contains("[::1]")
            || b.contains(":1234") || b.contains(":11434") || b.contains(":8080") || b.contains(":8000")
    }

    fn apply_reasoning_options(&self, body: &mut Value, effort: Option<ReasoningEffort>) {
        let Some(eff) = effort else { return; };
        match eff {
            ReasoningEffort::None => {
                if self.is_local_openai_endpoint() {
                    body["reasoning_effort"] = json!("none");
                    body["chat_template_kwargs"] = json!({ "enable_thinking": false });
                } else {
                    body["reasoning_effort"] = json!("minimal");
                }
            }
            other => {
                body["reasoning_effort"] = json!(other.as_openai_str());
            }
        }
    }

    fn anthropic_messages_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/v1") || base.contains("api.anthropic.com/v1") {
            format!("{}/messages", base)
        } else {
            format!("{}/v1/messages", base)
        }
    }

    /// Phase 2.2: Typisierte Variante mit Error-Classification für die Fallback-Kette.
    pub async fn chat_completion_typed(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> std::result::Result<Value, ProviderCallError> {
        if self.is_anthropic_endpoint() {
            return self
                .chat_completion_anthropic(model, messages, tools, temperature, max_tokens)
                .await;
        }

        let normalized = normalize_openai_messages(messages);
        let url = self.openai_chat_completions_url();
        let mut body = json!({
            "model": model,
            "messages": normalized,
            "temperature": temperature.unwrap_or(0.7),
            "max_tokens": max_tokens.unwrap_or(2048),
        });

        if let Some(t) = tools
            && !t.is_empty()
        {
            body["tools"] = json!(t);
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            req = req.bearer_auth(key);
        }

        self.send_and_check(req, "Inferenz").await
    }

    /// WP-5.1: SSE-Streaming-Variante von `chat_completion_typed` (Content-Callback-Kurzform).
    pub async fn chat_completion_stream(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
        on_chunk: Option<StreamTextCallback>,
    ) -> std::result::Result<Value, ProviderCallError> {
        self.chat_completion_stream_with_events(
            model,
            messages,
            tools,
            temperature,
            max_tokens,
            StreamCallbacks {
                on_content: on_chunk,
                on_reasoning: None,
                on_tool_start: None,
            },
        )
        .await
    }

    /// Streaming chat completion emitting live content and reasoning/thinking deltas for OpenAI and Anthropic SSE.
    pub async fn chat_completion_stream_with_events(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
        callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        self.chat_completion_stream_with_options(
            model,
            messages,
            tools,
            InferenceOptions {
                temperature,
                top_p: None,
                max_tokens,
                reasoning_effort: None,
                service_tier: None,
                ..Default::default()
            },
            callbacks,
        )
        .await
    }

    /// Streaming chat completion supporting full inference options (`temperature`, `top_p`, `max_tokens`)
    /// and capturing token `usage` across OpenAI & Anthropic SSE endpoints.
    pub async fn chat_completion_stream_with_options(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: InferenceOptions,
        mut callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        if self.is_anthropic_endpoint() {
            return self
                .chat_completion_anthropic_stream_with_events(
                    model,
                    messages,
                    tools,
                    opts,
                    callbacks,
                )
                .await;
        }

        let normalized = normalize_openai_messages(messages);
        let url = self.openai_chat_completions_url();
        let mut body = json!({
            "model": model,
            "messages": normalized,
            "temperature": opts.temperature.unwrap_or(0.7),
            "max_tokens": opts.max_tokens.unwrap_or(2048),
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        if let Some(tp) = opts.top_p {
            body["top_p"] = json!(tp);
        }
        if let Some(tier) = opts.service_tier
            && let Some(api_tier) = tier.as_api_str()
            && !self.base_url.contains("127.0.0.1")
            && !self.base_url.contains("localhost")
        {
            body["service_tier"] = json!(api_tier);
        }
        self.apply_reasoning_options(&mut body, opts.reasoning_effort);
        if self.is_local_openai_endpoint() {
            if opts.cache_prompt.unwrap_or(true) {
                body["cache_prompt"] = json!(true);
            }
            if let Some(slot) = opts.kv_cache_slot {
                body["id_slot"] = json!(slot);
            }
        } else if let Some(ref cache_key) = opts.prompt_cache_key {
            let trimmed: String = cache_key.trim().chars().take(64).collect();
            if !trimmed.is_empty() && !self.base_url.contains("anthropic.com") {
                body["prompt_cache_key"] = json!(trimmed);
            }
        }
        if let Some(t) = tools
            && !t.is_empty()
        {
            body["tools"] = json!(t);
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref cache_key) = opts.prompt_cache_key {
            let trimmed: String = cache_key.trim().chars().take(64).collect();
            if !trimmed.is_empty() {
                req = req.header("x-client-request-id", trimmed);
            }
        }
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            req = req.bearer_auth(key);
        }

        let req_started = std::time::Instant::now();
        let (status_u16, is_sse, resp) = self.post_for_stream(req, "Inferenz").await?;
        if !is_sse {
            return Self::read_json_fallback(resp, status_u16, "Inferenz").await;
        }

        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: std::collections::BTreeMap<usize, Value> =
            std::collections::BTreeMap::new();
        let mut emitted_tool_starts: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let mut finish_reason: Option<String> = None;
        let mut usage: Option<Value> = None;
        let mut first_token_at: Option<std::time::Instant> = None;
        let mut last_token_at: Option<std::time::Instant> = None;
        let mut provider_tps: Option<f64> = None;
        let mut provider_ttft_secs: Option<f64> = None;
        let mut provider_prefill_tps: Option<f64> = None;
        let mut splitter = ThinkStreamSplitter::default();
        let mut stream_err: Option<ProviderCallError> = None;
        let mut done = false;

        Self::consume_sse_lines(resp, status_u16, "Inferenz", |line| {
            if done || stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            if payload == "[DONE]" {
                done = true;
                return;
            }
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            if let Some(err) = evt.get("error") {
                let (kind, message) = format_stream_error_message(err);
                stream_err = Some(ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message,
                });
                return;
            }
            if let Some(st) = evt.get("stats").and_then(|v| v.as_object()) {
                if let Some(tps) = st.get("tokens_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_tps = Some(tps);
                }
                if let Some(ttft) = st.get("time_to_first_token").and_then(|v| v.as_f64()).filter(|v| *v >= 0.0) {
                    provider_ttft_secs = Some(ttft);
                }
            }
            if let Some(tm) = evt.get("timings").and_then(|v| v.as_object()) {
                if let Some(tps) = tm.get("predicted_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_tps = Some(tps);
                }
                if let Some(ptps) = tm.get("prompt_per_second").and_then(|v| v.as_f64()).filter(|v| *v > 0.0) {
                    provider_prefill_tps = Some(ptps);
                }
                if let Some(pms) = tm.get("prompt_ms").and_then(|v| v.as_f64()).filter(|v| *v >= 0.0) {
                    provider_ttft_secs = Some(pms / 1000.0);
                }
            }
            if let Some(delta) = evt["choices"].get(0).and_then(|c| c.get("delta")) {
                let has_r = delta["reasoning_content"]
                    .as_str()
                    .or_else(|| delta["reasoning"].as_str())
                    .is_some_and(|s| !s.is_empty());
                let has_c = delta["content"].as_str().is_some_and(|s| !s.is_empty());
                let has_tc = delta["tool_calls"].as_array().is_some_and(|a| !a.is_empty());
                if has_r || has_c || has_tc {
                    let now_tok = std::time::Instant::now();
                    if first_token_at.is_none() {
                        first_token_at = Some(now_tok);
                    }
                    last_token_at = Some(now_tok);
                }
                if let Some(r) = delta["reasoning_content"]
                    .as_str()
                    .or_else(|| delta["reasoning"].as_str())
                {
                    reasoning.push_str(r);
                    callbacks.emit_reasoning(r);
                }
                if let Some(c) = delta["content"].as_str() {
                    splitter.feed(c, &mut |is_r, text| {
                        if is_r {
                            reasoning.push_str(text);
                            callbacks.emit_reasoning(text);
                        } else {
                            content.push_str(text);
                            callbacks.emit_content(text);
                        }
                    });
                }
                for tc in delta["tool_calls"].as_array().into_iter().flatten() {
                    let idx = tc["index"].as_u64().unwrap_or(0) as usize;
                    let slot = tool_calls.entry(idx).or_insert_with(|| {
                        json!({"type": "function", "id": "", "function": {"name": "", "arguments": ""}})
                    });
                    if let Some(id) = tc["id"].as_str() {
                        slot["id"] = json!(id);
                    }
                    if let Some(name) = tc["function"]["name"].as_str() {
                        slot["function"]["name"] = json!(name);
                        if !name.trim().is_empty() && emitted_tool_starts.insert(idx) {
                            let call_id_now = slot["id"].as_str().unwrap_or("");
                            callbacks.emit_tool_start(idx, call_id_now, name);
                        }
                    }
                    if let Some(args) = tc["function"]["arguments"].as_str() {
                        slot["function"]["arguments"] = Value::String(
                            slot["function"]["arguments"]
                                .as_str()
                                .unwrap_or("")
                                .to_string()
                                + args,
                        );
                    }
                }
            }
            if let Some(u) = evt.get("usage").filter(|v| v.is_object()) {
                usage = Some(u.clone());
            }
            if let Some(fr) = evt["choices"]
                .get(0)
                .and_then(|c| c.get("finish_reason"))
                .and_then(|v| v.as_str())
            {
                finish_reason = Some(fr.to_string());
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }

        splitter.finish(&mut |is_r, text| {
            if is_r {
                reasoning.push_str(text);
                callbacks.emit_reasoning(text);
            } else {
                content.push_str(text);
                callbacks.emit_content(text);
            }
        });

        let ttft_secs = provider_ttft_secs.or_else(|| {
            first_token_at.map(|ft| ft.saturating_duration_since(req_started).as_secs_f64())
        });
        let decode_secs = match (first_token_at, last_token_at) {
            (Some(ft), Some(lt)) => Some(lt.saturating_duration_since(ft).as_secs_f64().max(0.01)),
            _ => None,
        };

        let mut out = Self::assemble_stream_response(
            model,
            content,
            reasoning,
            tool_calls,
            finish_reason,
            usage,
        );
        out["_stream_metrics"] = json!({
            "ttft_secs": ttft_secs,
            "decode_secs": decode_secs,
            "provider_tps": provider_tps,
            "prefill_tps": provider_prefill_tps,
        });
        Ok(out)
    }

    fn assemble_stream_response(
        model: &str,
        content: String,
        reasoning: String,
        tool_calls: std::collections::BTreeMap<usize, Value>,
        finish_reason: Option<String>,
        usage: Option<Value>,
    ) -> Value {
        let has_tools = !tool_calls.is_empty();
        let mut message = json!({ "role": "assistant", "content": content });
        if !reasoning.is_empty() {
            message["reasoning_content"] = json!(reasoning);
        }
        if has_tools {
            let tcs: Vec<Value> = tool_calls.into_values().collect();
            message["tool_calls"] = Value::Array(tcs);
        }
        let mut out = json!({
            "id": "stream",
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "message": message,
                "finish_reason": finish_reason.unwrap_or_else(|| {
                    if has_tools { "tool_calls".to_string() } else { "stop".to_string() }
                }),
            }],
        });
        if let Some(u) = usage {
            out["usage"] = u;
        }
        out
    }

    async fn post_for_stream(
        &self,
        req: reqwest::RequestBuilder,
        label: &str,
    ) -> std::result::Result<(u16, bool, reqwest::Response), ProviderCallError> {
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                return Err(ProviderCallError {
                    kind,
                    status: None,
                    message: format!("{}-Verbindung fehlgeschlagen: {}", label, detail),
                });
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(ProviderCallError {
                kind: ProviderErrorKind::from_status(status.as_u16()),
                status: Some(status.as_u16()),
                message: format!("{}fehler HTTP {}: {}", label, status, err_text),
            });
        }

        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/event-stream");
        Ok((status.as_u16(), is_sse, resp))
    }

    async fn read_json_fallback(
        resp: reqwest::Response,
        status_u16: u16,
        label: &str,
    ) -> std::result::Result<Value, ProviderCallError> {
        match resp.json::<Value>().await {
            Ok(val) => Ok(val),
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Other);
                Err(ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message: format!("{}-Antwort ist kein gültiges JSON: {}", label, detail),
                })
            }
        }
    }

    async fn consume_sse_lines(
        resp: reqwest::Response,
        status_u16: u16,
        label: &str,
        mut on_line: impl FnMut(&str),
    ) -> std::result::Result<(), ProviderCallError> {
        use futures_util::StreamExt;
        let mut stream = resp.bytes_stream();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                let (kind, detail) =
                    Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                ProviderCallError {
                    kind,
                    status: Some(status_u16),
                    message: format!("{}-Stream-Fehler: {}", label, detail),
                }
            })?;
            buf.extend_from_slice(&chunk);
            while let Some(pos) = Self::memchr_line_end(&buf) {
                let line_bytes = buf[..=pos].to_vec();
                buf.drain(..=pos);
                let line = String::from_utf8_lossy(&line_bytes).trim().to_string();
                on_line(&line);
            }
        }
        if !buf.is_empty() {
            let tail = String::from_utf8_lossy(&buf).trim().to_string();
            if !tail.is_empty() {
                on_line(&tail);
            }
        }
        Ok(())
    }

    /// Erste Zeilenumbruch-Position (LF oder CRLF) in `buf` als Index des letzten Bytes der Zeile.
    fn memchr_line_end(buf: &[u8]) -> Option<usize> {
        for (i, b) in buf.iter().enumerate() {
            if *b == b'\n' {
                return Some(i);
            }
        }
        None
    }

    /// Phase 2.2: Sendet einen Request und klassifiziert Fehler (Auth/RateLimit/Timeout/Unavailable/BadRequest).
    async fn send_and_check(
        &self,
        req: reqwest::RequestBuilder,
        label: &str,
    ) -> std::result::Result<Value, ProviderCallError> {
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let (kind, detail) = Self::classify_reqwest_error(&e, ProviderErrorKind::Unavailable);
                return Err(ProviderCallError {
                    kind,
                    status: None,
                    message: format!("{}-Verbindung fehlgeschlagen: {}", label, detail),
                });
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(ProviderCallError {
                kind: ProviderErrorKind::from_status(status.as_u16()),
                status: Some(status.as_u16()),
                message: format!("{}-Inferenzfehler HTTP {}: {}", label, status, err_text),
            });
        }

        Self::read_json_fallback(resp, status.as_u16(), label).await
    }

    fn openai_content_to_anthropic(content: Option<&Value>) -> Value {
        let Some(val) = content else {
            return Value::String(String::new());
        };
        let Some(parts) = val.as_array() else {
            return val.clone();
        };
        let converted: Vec<Value> = parts
            .iter()
            .filter_map(|p| match p.get("type").and_then(|t| t.as_str()) {
                Some("image_url") => {
                    let url = p
                        .get("image_url")
                        .and_then(|u| u.get("url"))
                        .and_then(|v| v.as_str())
                        .or_else(|| p.get("image_url").and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .trim();
                    if let Some((meta, b64)) = url.strip_prefix("data:").and_then(|s| s.split_once(";base64,")) {
                        let media_type = if meta.is_empty() { "image/png" } else { meta };
                        Some(json!({
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": media_type,
                                "data": b64
                            }
                        }))
                    } else if url.starts_with("http://") || url.starts_with("https://") {
                        Some(json!({
                            "type": "image",
                            "source": { "type": "url", "url": url }
                        }))
                    } else {
                        None
                    }
                }
                Some("text") => Some(json!({
                    "type": "text",
                    "text": p.get("text").and_then(|v| v.as_str()).unwrap_or("")
                })),
                _ => Some(p.clone()),
            })
            .collect();
        Value::Array(converted)
    }

    fn build_anthropic_request(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: &InferenceOptions,
        stream: bool,
    ) -> reqwest::RequestBuilder {
        let url = self.anthropic_messages_url();
        let mut system_parts: Vec<String> = Vec::new();
        let mut msgs: Vec<Value> = Vec::new();
        for m in messages {
            match m["role"].as_str() {
                Some("system") => {
                    if let Some(c) = m["content"].as_str() {
                        system_parts.push(c.to_string());
                    }
                }
                _ => msgs.push(json!({
                    "role": m.get("role").cloned().unwrap_or(Value::String("user".into())),
                    "content": Self::openai_content_to_anthropic(m.get("content"))
                })),
            }
        }

        if let Some(last_msg) = msgs.last_mut()
            && let Some(arr) = last_msg.get_mut("content").and_then(|c| c.as_array_mut())
            && let Some(last_block) = arr.last_mut().and_then(|b| b.as_object_mut())
        {
            last_block.insert("cache_control".to_string(), json!({ "type": "ephemeral" }));
        }

        let mut body = json!({
            "model": model,
            "max_tokens": opts.max_tokens.unwrap_or(2048),
            "messages": msgs,
        });
        if stream {
            body["stream"] = json!(true);
        }
        if !system_parts.is_empty() {
            body["system"] = json!([{
                "type": "text",
                "text": system_parts.join("\n"),
                "cache_control": { "type": "ephemeral" }
            }]);
        }
        if let Some(temp) = opts.temperature {
            body["temperature"] = json!(temp);
        }
        if let Some(tp) = opts.top_p {
            body["top_p"] = json!(tp);
        }

        if let Some(t) = tools
            && !t.is_empty()
        {
            let atools: Vec<Value> = t
                .iter()
                .map(|tool| {
                    let f = &tool["function"];
                    json!({
                        "name": f.get("name").cloned().unwrap_or(Value::Null),
                        "description": f.get("description").cloned().unwrap_or(Value::String(String::new())),
                        "input_schema": f.get("parameters").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}}))
                    })
                })
                .collect();
            if !atools.is_empty() {
                body["tools"] = Value::Array(atools);
            }
        }

        let mut req = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            req = req.header("x-api-key", key.as_str());
        }
        req.header("anthropic-version", "2023-06-01")
    }

    fn anthropic_response_to_openai(val: &Value) -> Value {
        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: Vec<Value> = Vec::new();
        let content_blocks: Vec<&Value> = val["content"]
            .as_array()
            .map(|arr| arr.iter().collect())
            .unwrap_or_default();
        for (i, block) in content_blocks.iter().enumerate() {
            match block["type"].as_str() {
                Some("thinking") => {
                    if let Some(t) = block["thinking"].as_str() {
                        reasoning.push_str(t);
                    }
                }
                Some("text") => content.push_str(block["text"].as_str().unwrap_or("")),
                Some("tool_use") => tool_calls.push(json!({
                    "id": block.get("id").cloned().unwrap_or_else(|| Value::String(format!("call_anthropic_{}", i))),
                    "type": "function",
                    "function": {
                        "name": block.get("name").cloned().unwrap_or(Value::Null),
                        "arguments": block.get("input").map(|v| v.to_string()).unwrap_or_else(|| "{}".into())
                    }
                })),
                _ => {}
            }
        }

        let mut message = json!({
            "role": "assistant",
            "content": content,
            "tool_calls": if tool_calls.is_empty() { Value::Null } else { Value::Array(tool_calls) }
        });
        if !reasoning.is_empty() {
            message["reasoning_content"] = json!(reasoning);
        }

        let mut out = json!({
            "choices": [{
                "message": message,
                "finish_reason": val.get("stop_reason").cloned().unwrap_or(Value::String("stop".into()))
            }]
        });
        if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
            let pt = u["input_tokens"].as_u64().unwrap_or(0);
            let ct = u["output_tokens"].as_u64().unwrap_or(0);
            let cache_read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
            let cache_write = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
            out["usage"] = json!({
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
                "cache_read_tokens": cache_read,
                "cache_write_tokens": cache_write
            });
        }
        out
    }

    /// H-07: Natives Anthropic /v1/messages Protokoll (x-api-key, system-Feld, content blocks).
    async fn chat_completion_anthropic(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> std::result::Result<Value, ProviderCallError> {
        let opts = InferenceOptions {
            temperature,
            top_p: None,
            max_tokens,
            reasoning_effort: None,
            service_tier: None,
            ..Default::default()
        };
        let req = self.build_anthropic_request(model, messages, tools, &opts, false);
        let val: Value = self.send_and_check(req, "Anthropic-Inferenz").await?;
        Ok(Self::anthropic_response_to_openai(&val))
    }

    /// Streaming Anthropic `/v1/messages` SSE consumer emitting live thinking, text, and tool_use deltas.
    async fn chat_completion_anthropic_stream_with_events(
        &self,
        model: &str,
        messages: &[Value],
        tools: Option<&[Value]>,
        opts: InferenceOptions,
        mut callbacks: StreamCallbacks,
    ) -> std::result::Result<Value, ProviderCallError> {
        let req = self.build_anthropic_request(model, messages, tools, &opts, true);
        let (status_u16, is_sse, resp) = self.post_for_stream(req, "Anthropic-Inferenz").await?;
        if !is_sse {
            let val = Self::read_json_fallback(resp, status_u16, "Anthropic-Inferenz").await?;
            return Ok(Self::anthropic_response_to_openai(&val));
        }

        let mut content = String::new();
        let mut reasoning = String::new();
        let mut tool_calls: std::collections::BTreeMap<usize, Value> =
            std::collections::BTreeMap::new();
        let mut finish_reason: Option<String> = None;
        let mut prompt_tokens: Option<u64> = None;
        let mut completion_tokens: Option<u64> = None;
        let mut cache_read_tokens: Option<u64> = None;
        let mut cache_write_tokens: Option<u64> = None;
        let mut splitter = ThinkStreamSplitter::default();
        let mut stream_err: Option<ProviderCallError> = None;
        let mut stopped = false;

        Self::consume_sse_lines(resp, status_u16, "Anthropic-Inferenz", |line| {
            if stopped || stream_err.is_some() {
                return;
            }
            let Some(payload) = line.strip_prefix("data:").map(str::trim) else {
                return;
            };
            let Ok(evt) = serde_json::from_str::<Value>(payload) else {
                return;
            };
            let evt_type = evt["type"].as_str().unwrap_or("");
            if evt_type == "error" || evt.get("error").is_some() {
                stream_err = Some(ProviderCallError {
                    kind: ProviderErrorKind::Other,
                    status: Some(status_u16),
                    message: format!("Anthropic-Stream-Fehler: {}", evt),
                });
                return;
            }
            match evt_type {
                "content_block_start" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    let cb = &evt["content_block"];
                    match cb["type"].as_str() {
                        Some("tool_use") => {
                            let cid = cb
                                .get("id")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("call_anthropic_{}", idx));
                            let cname = cb.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            if !cname.trim().is_empty() {
                                callbacks.emit_tool_start(idx, &cid, cname);
                            }
                            tool_calls.insert(
                                idx,
                                json!({
                                    "type": "function",
                                    "id": cid,
                                    "function": {
                                        "name": cb.get("name").cloned().unwrap_or(Value::Null),
                                        "arguments": ""
                                    }
                                }),
                            );
                        }
                        Some("text") => {
                            if let Some(t) = cb["text"].as_str()
                                && !t.is_empty()
                            {
                                splitter.feed(t, &mut |is_r, s| {
                                    if is_r {
                                        reasoning.push_str(s);
                                        callbacks.emit_reasoning(s);
                                    } else {
                                        content.push_str(s);
                                        callbacks.emit_content(s);
                                    }
                                });
                            }
                        }
                        Some("thinking") => {
                            if let Some(t) = cb["thinking"].as_str()
                                && !t.is_empty()
                            {
                                reasoning.push_str(t);
                                callbacks.emit_reasoning(t);
                            }
                        }
                        _ => {}
                    }
                }
                "content_block_delta" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    let d = &evt["delta"];
                    match d["type"].as_str() {
                        Some("text_delta") => {
                            if let Some(t) = d["text"].as_str() {
                                splitter.feed(t, &mut |is_r, s| {
                                    if is_r {
                                        reasoning.push_str(s);
                                        callbacks.emit_reasoning(s);
                                    } else {
                                        content.push_str(s);
                                        callbacks.emit_content(s);
                                    }
                                });
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = d["thinking"].as_str() {
                                reasoning.push_str(t);
                                callbacks.emit_reasoning(t);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(part) = d["partial_json"].as_str()
                                && let Some(slot) = tool_calls.get_mut(&idx)
                            {
                                let prev = slot["function"]["arguments"].as_str().unwrap_or("");
                                slot["function"]["arguments"] =
                                    Value::String(format!("{}{}", prev, part));
                            }
                        }
                        _ => {}
                    }
                }
                "content_block_stop" => {
                    let idx = evt["index"].as_u64().unwrap_or(0) as usize;
                    if let Some(slot) = tool_calls.get_mut(&idx)
                        && slot["function"]["arguments"].as_str().unwrap_or("").is_empty()
                    {
                        slot["function"]["arguments"] = Value::String("{}".to_string());
                    }
                }
                "message_start" => {
                    if let Some(pt) = evt["message"]["usage"]["input_tokens"].as_u64() {
                        prompt_tokens = Some(pt);
                    }
                    if let Some(cr) = evt["message"]["usage"]["cache_read_input_tokens"].as_u64() {
                        cache_read_tokens = Some(cr);
                    }
                    if let Some(cw) = evt["message"]["usage"]["cache_creation_input_tokens"].as_u64() {
                        cache_write_tokens = Some(cw);
                    }
                }
                "message_delta" => {
                    if let Some(ct) = evt["usage"]["output_tokens"].as_u64() {
                        completion_tokens = Some(ct);
                    }
                    if let Some(cr) = evt["usage"]["cache_read_input_tokens"].as_u64() {
                        cache_read_tokens = Some(cr);
                    }
                    if let Some(cw) = evt["usage"]["cache_creation_input_tokens"].as_u64() {
                        cache_write_tokens = Some(cw);
                    }
                    if let Some(sr) = evt["delta"]["stop_reason"].as_str() {
                        finish_reason = Some(sr.to_string());
                    }
                }
                "message_stop" => {
                    stopped = true;
                }
                _ => {}
            }
        })
        .await?;

        if let Some(err) = stream_err {
            return Err(err);
        }

        splitter.finish(&mut |is_r, s| {
            if is_r {
                reasoning.push_str(s);
                callbacks.emit_reasoning(s);
            } else {
                content.push_str(s);
                callbacks.emit_content(s);
            }
        });

        let usage = match (prompt_tokens, completion_tokens) {
            (Some(pt), Some(ct)) => Some(json!({
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (Some(pt), None) => Some(json!({
                "prompt_tokens": pt,
                "completion_tokens": 0,
                "total_tokens": pt,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (None, Some(ct)) => Some(json!({
                "prompt_tokens": 0,
                "completion_tokens": ct,
                "total_tokens": ct,
                "cache_read_tokens": cache_read_tokens.unwrap_or(0),
                "cache_write_tokens": cache_write_tokens.unwrap_or(0)
            })),
            (None, None) => None,
        };

        Ok(Self::assemble_stream_response(
            model,
            content,
            reasoning,
            tool_calls,
            finish_reason,
            usage,
        ))
    }
}

/// Inference generation parameters forwarded from UI/config into provider requests.
/// Konfigurierbare Denktiefe (wird an OpenAI-kompatible & lokale Server weitergereicht).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub fn from_config_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "false" | "disabled" | "off" => Some(Self::None),
            "minimal" => Some(Self::Minimal),
            "low" | "niedrig" => Some(Self::Low),
            "medium" | "mittel" => Some(Self::Medium),
            "high" | "xhigh" | "max" | "ultra" | "hoch" => Some(Self::High),
            _ => None,
        }
    }

    pub fn as_openai_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceTier {
    Auto,
    Default,
    Flex,
}

impl ServiceTier {
    pub fn from_config_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "default" => Some(Self::Default),
            "flex" | "priority" => Some(Self::Flex),
            _ => None,
        }
    }

    pub fn as_api_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => Some("auto"),
            Self::Default => Some("default"),
            Self::Flex => Some("flex"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct InferenceOptions {
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub service_tier: Option<ServiceTier>,
    /// KV-Cache / Prompt-Cache Affinitätsschlüssel (max. 64 Zeichen).
    pub prompt_cache_key: Option<String>,
    /// Deterministischer Server-Slot (`id_slot`) für Multi-Slot llama.cpp / lokale Backends.
    pub kv_cache_slot: Option<u32>,
    /// Aktiviert `cache_prompt: true` auf lokalen OpenAI-kompatiblen Endpoints (Default: true).
    pub cache_prompt: Option<bool>,
}

pub type StreamTextCallback = Box<dyn FnMut(&str) + Send>;
pub type StreamToolStartCallback = Box<dyn FnMut(usize, &str, &str) + Send>;

pub fn format_stream_error_message(err: &Value) -> (ProviderErrorKind, String) {
    let raw_msg = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if raw_msg.contains("terminated") {
        (
            ProviderErrorKind::Unavailable,
            format!(
                "Inferenz-Stream-Fehler: {} — Der Inferenz-Server hat den Stream vorzeitig beendet (häufig bei VRAM-/Kontextfenster-Überlauf, zu großem max_tokens oder Modell-Entladung in LM Studio/Ollama).",
                err
            ),
        )
    } else {
        (
            ProviderErrorKind::Other,
            format!("Inferenz-Stream-Fehler: {}", err),
        )
    }
}

/// Callbacks invoked incrementally while streaming tokens/thinking from a provider.
#[derive(Default)]
pub struct StreamCallbacks {
    pub on_content: Option<StreamTextCallback>,
    pub on_reasoning: Option<StreamTextCallback>,
    pub on_tool_start: Option<StreamToolStartCallback>,
}

impl StreamCallbacks {
    fn emit_content(&mut self, text: &str) {
        if !text.is_empty()
            && let Some(cb) = self.on_content.as_mut()
        {
            cb(text);
        }
    }

    fn emit_reasoning(&mut self, text: &str) {
        if !text.is_empty()
            && let Some(cb) = self.on_reasoning.as_mut()
        {
            cb(text);
        }
    }

    fn emit_tool_start(&mut self, index: usize, call_id: &str, name: &str) {
        if !name.trim().is_empty()
            && let Some(cb) = self.on_tool_start.as_mut()
        {
            cb(index, call_id, name);
        }
    }
}

/// Stateful UTF-8-safe splitter routing `<think>...</think>` spans to reasoning across chunk boundaries.
#[derive(Default)]
pub struct ThinkStreamSplitter {
    pending: String,
    in_think: bool,
}

impl ThinkStreamSplitter {
    const OPEN_TAG: &'static str = "<think>";
    const CLOSE_TAG: &'static str = "</think>";

    fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
        let n = needle.as_bytes();
        if n.is_empty() || haystack.len() < n.len() {
            return None;
        }
        haystack
            .as_bytes()
            .windows(n.len())
            .position(|w| w.eq_ignore_ascii_case(n))
    }

    /// Feed a streamed content chunk and invoke `emit(is_reasoning, slice)` for each safe span.
    pub fn feed(&mut self, chunk: &str, emit: &mut impl FnMut(bool, &str)) {
        if chunk.is_empty() {
            return;
        }
        self.pending.push_str(chunk);
        loop {
            let tag = if self.in_think {
                Self::CLOSE_TAG
            } else {
                Self::OPEN_TAG
            };
            if let Some(idx) = Self::find_ascii_ci(&self.pending, tag) {
                if idx > 0 {
                    emit(self.in_think, &self.pending[..idx]);
                }
                self.pending.drain(..idx + tag.len());
                self.in_think = !self.in_think;
                continue;
            }
            // Hold a trailing partial ASCII prefix of the active tag so split tags never leak raw.
            let len = self.pending.len();
            let max_prefix = (tag.len() - 1).min(len);
            let hold = (1..=max_prefix)
                .rev()
                .find(|&k| {
                    self.pending.is_char_boundary(len - k)
                        && self.pending[len - k..].eq_ignore_ascii_case(&tag[..k])
                })
                .unwrap_or(0);
            let emit_len = len - hold;
            if emit_len > 0 {
                emit(self.in_think, &self.pending[..emit_len]);
                self.pending.drain(..emit_len);
            }
            break;
        }
    }

    /// Flush any held trailing fragment once the stream ends.
    pub fn finish(&mut self, emit: &mut impl FnMut(bool, &str)) {
        if !self.pending.is_empty() {
            emit(self.in_think, &self.pending);
            self.pending.clear();
        }
    }
}

#[cfg(test)]
mod think_splitter_tests {
    use super::ThinkStreamSplitter;

    #[test]
    fn think_splitter_handles_case_insensitive_split_tags_and_utf8() {
        let mut s = ThinkStreamSplitter::default();
        let mut r = String::new();
        let mut c = String::new();
        for chunk in ["Vor ", "<TH", "INK>äöü🌡️", "</TH", "INK>Nach"] {
            s.feed(chunk, &mut |is_r, slice| {
                if is_r { r.push_str(slice); } else { c.push_str(slice); }
            });
        }
        s.finish(&mut |is_r, slice| {
            if is_r { r.push_str(slice); } else { c.push_str(slice); }
        });
        assert_eq!(r, "äöü🌡️");
        assert_eq!(c, "Vor Nach");
    }
}


/// Normalisiert OpenAI-Nachrichten für strikte Jinja-Templates (z. B. Qwen3.5/3.6 in LM Studio):
/// höchstens eine `system`-Nachricht und ausschließlich an Index 0 (`System message must be at the beginning`).
pub fn normalize_openai_messages(messages: &[Value]) -> Vec<Value> {
    let mut system_parts: Vec<String> = Vec::new();
    let mut rest: Vec<Value> = Vec::with_capacity(messages.len());
    let mut saw_non_system = false;
    for m in messages {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
        if role == "system" {
            let content = m
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim();
            if !saw_non_system {
                if !content.is_empty() {
                    system_parts.push(content.to_string());
                }
            } else if !content.is_empty() {
                // Mitten in der Historie (z. B. Compaction/System-Notiz) in `user` umwandeln,
                // damit `system` niemals auf Index > 0 erscheint.
                let mut converted = m.clone();
                converted["role"] = json!("user");
                converted["content"] = json!(format!("[System-Kontext]\n{content}"));
                rest.push(converted);
            }
        } else {
            saw_non_system = true;
            rest.push(m.clone());
        }
    }
    let mut out = Vec::with_capacity(rest.len() + 1);
    if !system_parts.is_empty() {
        out.push(json!({
            "role": "system",
            "content": system_parts.join("\n\n")
        }));
    }
    out.extend(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schema_relaxation_bounds() {
        let raw_schema = json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "maximum": 50000
                }
            }
        });

        let relaxed = InferenceProvider::relax_json_schema(raw_schema);
        assert!(!relaxed.as_object().unwrap().contains_key("$schema"));
        assert_eq!(
            relaxed["properties"]["limit"]["maximum"], 1999,
            "Maximum-Wert muss für Qwen-Modelle auf <= 1999 beschränkt sein"
        );

        // WP-K1: Local-provider schemas additionally pass through the vendored schema
        // sanitizer (order: relax first, then sanitize — see schema_sanitizer docs).
        let mut tools = vec![json!({
            "type": "function",
            "function": { "name": "t", "parameters": relaxed }
        })];
        crate::schema_sanitizer::sanitize_tool_schemas_in_place(&mut tools);
        let params = &tools[0]["function"]["parameters"];
        assert!(!params.as_object().unwrap().contains_key("$schema"));
        assert_eq!(
            params["properties"]["limit"]["maximum"], 1999,
            "Sanitizer darf die Relaxation (Maximum-Clamp) nicht rückgängig machen"
        );
    }

    // Phase 2.2: Error-Classification
    #[test]
    fn test_error_classification_from_status() {
        use ProviderErrorKind::*;
        assert_eq!(ProviderErrorKind::from_status(401), Auth);
        assert_eq!(ProviderErrorKind::from_status(403), Auth);
        assert_eq!(ProviderErrorKind::from_status(429), RateLimit);
        assert_eq!(ProviderErrorKind::from_status(500), Unavailable);
        assert_eq!(ProviderErrorKind::from_status(503), Unavailable);
        assert_eq!(ProviderErrorKind::from_status(529), Unavailable); // Anthropic overloaded
        assert_eq!(ProviderErrorKind::from_status(400), BadRequest);
        assert_eq!(ProviderErrorKind::from_status(404), BadRequest);
        assert_eq!(ProviderErrorKind::from_status(200), Other);
    }

    #[test]
    fn test_error_kind_labels() {
        use ProviderErrorKind::*;
        assert_eq!(Auth.label(), "auth");
        assert_eq!(RateLimit.label(), "rate_limit");
        assert_eq!(Timeout.label(), "timeout");
        assert_eq!(Unavailable.label(), "unavailable");
        assert_eq!(BadRequest.label(), "bad_request");
        assert_eq!(Other.label(), "other");
    }

    #[test]
    fn test_call_error_display() {
        let err = ProviderCallError {
            kind: ProviderErrorKind::Auth,
            status: Some(401),
            message: "Inferenzfehler HTTP 401: unauthorized".to_string(),
        };
        assert_eq!(err.to_string(), "Inferenzfehler HTTP 401: unauthorized");
    }

    // ── WP-5.1: SSE-Streaming-Tests (Raw-TCP-Mock, keine zusätzlichen Deps) ─────

    /// Startet einen Einmal-HTTP-Server; liefert den Body in `parts` mit Pausen dazwischen.
    async fn start_http_mock(content_type: &str, parts: Vec<String>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ct = content_type.to_string();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // Request lesen (bis zum leeren Header-Zeile).
            let mut buf = Vec::new();
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {}\r\nconnection: close\r\n\r\n",
                ct
            );
            sock.write_all(head.as_bytes()).await.ok();
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                sock.write_all(part.as_bytes()).await.ok();
            }
            let _ = sock.shutdown().await;
        });
        port
    }

    #[tokio::test]
    async fn streaming_content_deltas_are_assembled_and_forwarded() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Hallo \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"Welt\"}}]}\n\n".to_string(),
            ": ping\n\ndata: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = chunks.clone();
        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
            )
            .await
            .expect("Streaming-Call muss succeeden");

        assert_eq!(resp["choices"][0]["message"]["content"], "Hallo Welt");
        assert_eq!(*chunks.lock().unwrap(), vec!["Hallo ".to_string(), "Welt".to_string()]);
    }

    #[tokio::test]
    async fn streaming_tool_call_fragments_are_merged() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "read a.txt"})],
                Some(&[json!({"type":"function","function":{"name":"read_file"}})]),
                Some(0.2),
                Some(100),
                None,
            )
            .await
            .expect("Streaming-Call mit Tool-Calls muss succeeden");

        let tc = &resp["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(tc["id"], "call_1");
        assert_eq!(tc["function"]["name"], "read_file");
        assert_eq!(tc["function"]["arguments"], "{\"path\":\"a.txt\"}");
        assert_eq!(resp["choices"][0]["finish_reason"], "tool_calls");
    }

    #[tokio::test]
    async fn streaming_falls_back_to_json_when_not_sse() {
        let body = vec![json!({
            "id": "batch",
            "object": "chat.completion",
            "model": "test-model",
            "choices": [{ "message": {"role": "assistant", "content": "Batch-Antwort"}, "finish_reason": "stop" }],
        })
        .to_string()];
        let port = start_http_mock("application/json", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                None,
            )
            .await
            .expect("JSON-Fallback muss succeeden");

        assert_eq!(resp["choices"][0]["message"]["content"], "Batch-Antwort");
    }

    #[test]
    fn think_stream_splitter_handles_split_tags_and_plain_angle_brackets() {
        let mut splitter = ThinkStreamSplitter::default();
        let mut got_reason = String::new();
        let mut got_content = String::new();
        for chunk in ["Intro <thi", "nk>step 1 < 2", "</thi", "nk> Answer < ok"] {
            splitter.feed(chunk, &mut |is_r, s| {
                if is_r {
                    got_reason.push_str(s);
                } else {
                    got_content.push_str(s);
                }
            });
        }
        splitter.finish(&mut |is_r, s| {
            if is_r {
                got_reason.push_str(s);
            } else {
                got_content.push_str(s);
            }
        });
        assert_eq!(got_reason, "step 1 < 2");
        assert_eq!(got_content, "Intro  Answer < ok");
    }

    #[tokio::test]
    async fn openai_stream_with_events_emits_live_reasoning_and_splits_think_tags() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Plan \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"reasoning\":\"B \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"<thi\"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"nk>Inner</th\"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"ink>Visible\"}}]}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let contents = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = contents.clone();
        let rc = reasons.clone();
        let resp = provider
            .chat_completion_stream_with_events(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                StreamCallbacks {
                    on_content: Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
                    on_reasoning: Some(Box::new(move |r: &str| rc.lock().unwrap().push(r.to_string()))),
                    on_tool_start: None,
                },
            )
            .await
            .expect("OpenAI reasoning stream must succeed");

        assert_eq!(resp["choices"][0]["message"]["content"], "Visible");
        assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "Plan B Inner");
        assert_eq!(contents.lock().unwrap().concat(), "Visible");
        assert_eq!(reasons.lock().unwrap().concat(), "Plan B Inner");
    }

    #[tokio::test]
    async fn anthropic_native_sse_streams_thinking_text_and_tool_use_deltas() {
        let body = vec![
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Step 1\"}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking \"}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_file\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"a.txt\\\"}\"}}\n\n".to_string(),
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n".to_string(),
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(
            format!("http://127.0.0.1:{port}/api.anthropic.com"),
            Some("sk-ant-test".into()),
        );

        let contents = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = contents.clone();
        let rc = reasons.clone();
        let resp = provider
            .chat_completion_stream_with_events(
                "claude-sonnet-4-20250514",
                &[json!({"role": "system", "content": "be brief"}), json!({"role": "user", "content": "go"})],
                None,
                Some(0.2),
                Some(200),
                StreamCallbacks {
                    on_content: Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
                    on_reasoning: Some(Box::new(move |r: &str| rc.lock().unwrap().push(r.to_string()))),
                    on_tool_start: None,
                },
            )
            .await
            .expect("Anthropic SSE stream must succeed");

        assert_eq!(resp["choices"][0]["message"]["content"], "Checking ");
        assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "Step 1");
        assert_eq!(resp["choices"][0]["finish_reason"], "tool_use");
        let tc = &resp["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(tc["id"], "toolu_1");
        assert_eq!(tc["function"]["name"], "read_file");
        assert_eq!(tc["function"]["arguments"], "{\"path\":\"a.txt\"}");
        assert_eq!(contents.lock().unwrap().concat(), "Checking ");
        assert_eq!(reasons.lock().unwrap().concat(), "Step 1");
    }

    #[tokio::test]
    async fn stream_with_options_captures_usage_and_forwards_top_p() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
        let cap_clone = captured.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = Vec::new();
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 || buf.len() > 65536 {
                    return;
                }
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                    break;
                }
            }
            let body_slice = &buf[header_end..buf.len().min(header_end + content_len)];
            if let Ok(val) = serde_json::from_slice::<Value>(body_slice) {
                *cap_clone.lock().unwrap() = Some(val);
            }
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}

",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":6,\"total_tokens\":20}}

",
                "data: [DONE]

"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
                sse
            );
            sock.write_all(resp.as_bytes()).await.ok();
            let _ = sock.shutdown().await;
        });

        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "hi"})],
                None,
                InferenceOptions {
                    temperature: Some(0.45),
                    top_p: Some(0.85),
                    max_tokens: Some(512),
                    reasoning_effort: None,
                    service_tier: None,
                    ..Default::default()
                },
                StreamCallbacks::default(),
            )
            .await
            .expect("stream with options must succeed");

        let sent = captured.lock().unwrap().clone().expect("request body captured");
        assert!((sent["temperature"].as_f64().unwrap() - 0.45).abs() < 1e-4);
        assert!((sent["top_p"].as_f64().unwrap() - 0.85).abs() < 1e-4);
        assert_eq!(sent["max_tokens"], 512);
        assert_eq!(resp["usage"]["prompt_tokens"], 14);
        assert_eq!(resp["usage"]["completion_tokens"], 6);
        assert_eq!(resp["usage"]["total_tokens"], 20);
    }

    #[tokio::test]
    async fn streaming_allows_slow_continuous_chunks_beyond_idle_timeout() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 2048];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            sock.write_all(head.as_bytes()).await.ok();
            // 4 chunks spaced 450ms apart = ~1.8s total > 1s per-chunk read_timeout; must succeed!
            for part in ["H", "e", "y", "!"] {
                tokio::time::sleep(Duration::from_millis(450)).await;
                let frame = format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{part}\"}}}}]}}\n\n");
                sock.write_all(frame.as_bytes()).await.ok();
            }
            sock.write_all(b"data: [DONE]\n\n").await.ok();
            let _ = sock.shutdown().await;
        });

        let provider = InferenceProvider::new_with_timeout(format!("http://127.0.0.1:{port}/v1"), None, 1);
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "slow stream"})],
                None,
                InferenceOptions::default(),
                StreamCallbacks::default(),
            )
            .await
            .expect("active slow stream must not time out at total deadline");
        assert_eq!(resp["choices"][0]["message"]["content"], "Hey!");
    }

    #[tokio::test]
    async fn openai_sse_emits_on_tool_start_once_per_tool_index() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_abc\",\"function\":{\"name\":\"web_search\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"web_search\",\"arguments\":\"{\\\"query\\\":\\\"test\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let started = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(usize, String, String)>::new()));
        let st = started.clone();
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "search"})],
                None,
                InferenceOptions::default(),
                StreamCallbacks {
                    on_tool_start: Some(Box::new(move |idx, id, name| {
                        st.lock().unwrap().push((idx, id.to_string(), name.to_string()));
                    })),
                    ..Default::default()
                },
            )
            .await
            .expect("tool stream must succeed");
        let calls = started.lock().unwrap().clone();
        assert_eq!(calls, vec![(0, "call_abc".to_string(), "web_search".to_string())]);
        assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "web_search");
    }

    #[tokio::test]
    async fn stream_with_options_forwards_reasoning_effort_and_local_disable_thinking() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
        let cap = captured.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = Vec::new();
            let hdr_end = loop {
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
            };
            let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
            let clen: usize = hdrs.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") { v.trim().parse().ok() } else { None }
            }).unwrap_or(0);
            while buf.len() < hdr_end + clen { if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 { break; } }
            if let Ok(v) = serde_json::from_slice::<Value>(&buf[hdr_end..buf.len().min(hdr_end + clen)]) {
                *cap.lock().unwrap() = Some(v);
            }
            let sse = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"Ok\"}}]}\n\ndata: [DONE]\n\n";
            let _ = sock.write_all(sse.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let _ = provider.chat_completion_stream_with_options(
            "m1", &[json!({"role":"user","content":"hi"})], None,
            InferenceOptions { reasoning_effort: Some(ReasoningEffort::None), ..Default::default() },
            StreamCallbacks::default(),
        ).await.unwrap();
        let sent = captured.lock().unwrap().clone().unwrap();
        assert_eq!(sent["reasoning_effort"], "none");
        assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], false);
    }

    #[test]
    fn normalize_openai_messages_enforces_single_leading_system() {
        let msgs = vec![
            json!({ "role": "system", "content": "Base" }),
            json!({ "role": "system", "content": "Compaction" }),
            json!({ "role": "user", "content": "Hallo" }),
            json!({ "role": "system", "content": "Mid-turn note" }),
            json!({ "role": "assistant", "content": "Antwort" }),
        ];
        let norm = super::normalize_openai_messages(&msgs);
        assert_eq!(norm.len(), 4);
        assert_eq!(norm[0]["role"], "system");
        assert_eq!(norm[0]["content"], "Base\n\nCompaction");
        assert_eq!(norm[1]["role"], "user");
        assert_eq!(norm[2]["role"], "user");
        assert!(norm[2]["content"].as_str().unwrap().contains("Mid-turn note"));
        assert!(!norm.iter().skip(1).any(|m| m["role"] == "system"));
    }

    #[test]
    fn multimodal_user_parts_preserved_in_openai_and_converted_for_anthropic() {
        let content = json!([
            { "type": "text", "text": "Was ist auf diesem Bild?" },
            { "type": "image_url", "image_url": { "url": "data:image/jpeg;base64,/9j/4AAQ" } }
        ]);
        let openai = super::normalize_openai_messages(&[
            json!({ "role": "system", "content": "System" }),
            json!({ "role": "user", "content": content }),
        ]);
        assert!(openai[1]["content"].is_array());
        assert_eq!(openai[1]["content"][1]["type"], "image_url");

        let anthropic = super::InferenceProvider::openai_content_to_anthropic(Some(&openai[1]["content"]));
        assert_eq!(anthropic[0]["type"], "text");
        assert_eq!(anthropic[1]["type"], "image");
        assert_eq!(anthropic[1]["source"]["type"], "base64");
        assert_eq!(anthropic[1]["source"]["media_type"], "image/jpeg");
        assert_eq!(anthropic[1]["source"]["data"], "/9j/4AAQ");
    }

    #[test]
    fn stream_terminated_error_adds_diagnostic_and_marks_unavailable() {
        let (kind, msg) = super::format_stream_error_message(&json!({ "message": "terminated" }));
        assert_eq!(kind, super::ProviderErrorKind::Unavailable);
        assert!(msg.contains("VRAM-/Kontextfenster-Überlauf"), "{msg}");

        let (other_kind, other_msg) =
            super::format_stream_error_message(&json!({ "message": "invalid parameter" }));
        assert_eq!(other_kind, super::ProviderErrorKind::Other);
        assert_eq!(other_msg, r#"Inferenz-Stream-Fehler: {"message":"invalid parameter"}"#);
    }

    #[test]
    fn lan_ip_parsing_and_prefix_filtering() {
        use std::net::Ipv4Addr;
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(192, 168, 178, 42)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(10, 0, 1, 5)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(172, 20, 0, 8)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        let sample = "   IPv4-Adresse  . . . . . . . . . . : 192.168.178.25\n   Subnetzmaske . . : 255.255.255.0\n   IPv4-Adresse : 10.0.0.12\n";
        let parsed = InferenceProvider::parse_ipv4s_from_text(sample);
        assert!(parsed.contains(&Ipv4Addr::new(192, 168, 178, 25)));
        assert!(parsed.contains(&Ipv4Addr::new(10, 0, 0, 12)));
        let prefixes = InferenceProvider::local_lan_prefixes(&parsed);
        assert_eq!(prefixes, vec![(192, 168, 178), (10, 0, 0)]);
    }

    #[test]
    fn windows_ipconfig_skips_virtual_switches_and_gateways() {
        use std::net::Ipv4Addr;
        let sample = "\
Windows-IP-Konfiguration

Unbekannter Adapter Tailscale:

   IPv4-Adresse  . . . . . . . . . . : 100.82.81.123
   Subnetzmaske  . . . . . . . . . . : 255.255.255.255

Ethernet-Adapter vEthernet (Default Switch):

   IPv4-Adresse  . . . . . . . . . . : 172.31.160.1
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Ethernet-Adapter vEthernet (WSL (Hyper-V firewall)):

   IPv4-Adresse  . . . . . . . . . . : 172.24.224.1
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Ethernet-Adapter Ethernet:

   IPv4-Adresse  . . . . . . . . . . : 192.168.178.130
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : fe80::9a9b:cbff:fe50:743a%23
                                       192.168.178.1
";
        let ips = InferenceProvider::parse_windows_ipconfig_lan_ips(sample);
        assert_eq!(ips, vec![Ipv4Addr::new(192, 168, 178, 130)]);
        assert!(!ips.contains(&Ipv4Addr::new(192, 168, 178, 1)));
        assert!(!ips.contains(&Ipv4Addr::new(172, 31, 160, 1)));
        assert!(!ips.contains(&Ipv4Addr::new(172, 24, 224, 1)));
    }

    #[test]
    fn arp_and_tailscale_peer_parsers_extract_live_peers() {
        use std::net::Ipv4Addr;
        let arp_text = "\
Schnittstelle: 192.168.178.130 --- 0x17
  Internetadresse       Physische Adresse     Typ
  192.168.178.42        3c-52-a1-ff-f4-a6     dynamisch
  192.168.178.255       ff-ff-ff-ff-ff-ff     statisch
  224.0.0.22            01-00-5e-00-00-16     statisch
Schnittstelle: 100.82.81.123 --- 0x37
  100.91.92.39                                dynamisch
";
        let arp_ips = InferenceProvider::parse_arp_lan_peers(arp_text);
        assert_eq!(
            arp_ips,
            vec![Ipv4Addr::new(192, 168, 178, 42), Ipv4Addr::new(100, 91, 92, 39)]
        );

        let ts_json = r#"{
            "Peer": {
                "nodekey:online": { "Online": true, "TailscaleIPs": ["100.91.92.39", "fd7a::1"] },
                "nodekey:offline": { "Online": false, "TailscaleIPs": ["100.114.14.74"] }
            }
        }"#;
        let ts_ips = InferenceProvider::parse_tailscale_status_peers(ts_json);
        assert_eq!(ts_ips, vec![Ipv4Addr::new(100, 91, 92, 39)]);
    }

    #[test]
    fn parse_host_and_port_normalizes_urls_and_custom_ports() {
        assert_eq!(
            InferenceProvider::parse_host_and_port("http://192.168.178.42:1234/v1"),
            ("192.168.178.42".to_string(), Some(1234))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("https://100.82.81.123:11434"),
            ("100.82.81.123".to_string(), Some(11434))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("192.168.178.130"),
            ("192.168.178.130".to_string(), None)
        );
    }
}
