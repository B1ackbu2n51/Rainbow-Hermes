use crate::InferenceProvider;
use hermes_types::DiscoveredEndpoint;
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;

impl InferenceProvider {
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
        let authority = s.split(['/', '?', '#']).next().unwrap_or("").trim();
        if authority.contains('@') {
            return (String::new(), None);
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parse_host_and_port_handles_schemes_ipv6_ports_and_userinfo() {
        assert_eq!(
            InferenceProvider::parse_host_and_port("http://127.0.0.1:11434/v1"),
            ("127.0.0.1".to_string(), Some(11434))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("https://[::1]:8443/api"),
            ("::1".to_string(), Some(8443))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("http://user:pass@192.168.1.20:1234/"),
            (String::new(), None)
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("[2001:db8::1]"),
            ("2001:db8::1".to_string(), None)
        );
    }

    #[test]
    fn ip_classifiers_and_ipconfig_parser_prioritize_physical_gateway_lan() {
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        assert!(InferenceProvider::is_tailscale_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(InferenceProvider::is_tailscale_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!InferenceProvider::is_tailscale_ipv4(Ipv4Addr::new(100, 63, 255, 254)));

        let ipconfig_sample = "\
Ethernet-Adapter vEthernet (WSL):

   IPv4-Adresse  . . . . . . . . . . : 172.25.16.1
   Standardgateway . . . . . . . . . :

Drahtlos-LAN-Adapter WLAN:

   IPv4-Adresse  . . . . . . . . . . : 192.168.178.42
   Standardgateway . . . . . . . . . : 192.168.178.1
";
        let ips = InferenceProvider::parse_windows_ipconfig_lan_ips(ipconfig_sample);
        assert!(!ips.is_empty());
        assert_eq!(ips[0], Ipv4Addr::new(192, 168, 178, 42));
    }
}
