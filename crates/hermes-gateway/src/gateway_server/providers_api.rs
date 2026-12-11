use super::{AppState, GatewayServer};
use crate::*;
use axum::{
    extract::{Query, State},
    response::Json,
};
use serde_json::json;
use super::types::DiscoverQuery;
use hermes_providers::InferenceProvider;

impl GatewayServer {
    async fn read_json_bounded(mut resp: reqwest::Response) -> Option<serde_json::Value> {
        const MAX_PROBE_JSON_BYTES: usize = 4 * 1024 * 1024;
        if let Some(len) = resp.content_length()
            && len > MAX_PROBE_JSON_BYTES as u64
        {
            return None;
        }
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if buf.len().saturating_add(chunk.len()) > MAX_PROBE_JSON_BYTES {
                        return None;
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return None,
            }
        }
        serde_json::from_slice::<serde_json::Value>(&buf).ok()
    }

    pub(super) async fn fetch_json_short(client: &reqwest::Client, url: &str) -> Option<serde_json::Value> {
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        Self::read_json_bounded(resp).await
    }

    pub(super) async fn post_json_short(
        client: &reqwest::Client,
        url: &str,
        body: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        let resp = client.post(url).json(body).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        Self::read_json_bounded(resp).await
    }

    pub(super) async fn discover_local_inference_handler(
        Query(query): Query<DiscoverQuery>,
    ) -> Json<serde_json::Value> {
        let trimmed_host = query
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let lan_scanned = query.lan.unwrap_or(false) && trimmed_host.is_none();
        let (endpoints, scanned_subnets) = if lan_scanned {
            InferenceProvider::discover_lan().await
        } else {
            let eps = InferenceProvider::discover_local(trimmed_host).await;
            let scopes = match trimmed_host {
                Some(h) => vec![format!("Host: {}", h)],
                None => Vec::new(),
            };
            (eps, scopes)
        };
        static DISCOVER_CLIENT: std::sync::LazyLock<reqwest::Client> =
            std::sync::LazyLock::new(|| {
                crate::custom_endpoints::probe_http_client(std::time::Duration::from_millis(1800))
            });
        let client = &*DISCOVER_CLIENT;
        let mut servers: Vec<serde_json::Value> = Vec::with_capacity(endpoints.len());
        for ep in &endpoints {
            let root = format!("http://{}:{}", ep.host, ep.port);
            // Audit HIGH-4: SSRF-/Link-Local-/Metadata-Prüfung (inkl. DNS) vor jedem Folge-Probe!
            if crate::custom_endpoints::validate_probe_url_dns(&root, true)
                .await
                .is_err()
            {
                continue;
            }
            let is_lan = ep.host != "127.0.0.1" && ep.host != "localhost";
            let parsed = if ep.provider_type == "ollama" {
                let ps = Self::fetch_json_short(client, &format!("{}/api/ps", root)).await;
                let tags_json = json!({
                    "models": ep.models.iter().map(|m| json!({ "name": m })).collect::<Vec<_>>()
                });
                let mut p_opt =
                    crate::lm_monitor::parse_ollama_models_snapshot(ps.as_ref(), Some(&tags_json));
                if let Some(ref mut p) = p_opt {
                    let mut shows = std::collections::HashMap::new();
                    for name in p.available.iter().take(6) {
                        if let Some(sv) = Self::post_json_short(
                            client,
                            &format!("{}/api/show", root),
                            &json!({ "name": name }),
                        )
                        .await
                        {
                            shows.insert(name.clone(), sv);
                        }
                    }
                    crate::lm_monitor::merge_ollama_show_contexts(p, &shows);
                }
                p_opt
            } else {
                let v0 = Self::fetch_json_short(client, &format!("{}/api/v0/models", root)).await;
                let v1 = Self::fetch_json_short(client, &format!("{}/api/v1/models", root)).await;
                let live_openai_v1 =
                    Self::fetch_json_short(client, &format!("{}/v1/models", root)).await;
                let fallback_openai_v1 = json!({
                    "data": ep.models.iter().map(|m| json!({ "id": m })).collect::<Vec<_>>()
                });
                let openai_ref = live_openai_v1.as_ref().unwrap_or(&fallback_openai_v1);
                let props = if v0.is_none() && v1.is_none() {
                    Self::fetch_json_short(client, &format!("{}/props", root)).await
                } else {
                    None
                };
                crate::lm_monitor::parse_lm_models_snapshot_with_props(
                    v0.as_ref(),
                    v1.as_ref(),
                    Some(openai_ref),
                    props.as_ref(),
                )
            };
            let (running_models, ordered_models, model_context_lengths) = match parsed {
                Some(p) => (p.running, p.available, p.context_lengths),
                None => (Vec::new(), ep.models.clone(), std::collections::BTreeMap::new()),
            };
            let label_addr = if is_lan {
                format!("{}:{}", ep.host, ep.port)
            } else {
                format!("Port {}", ep.port)
            };
            let name = if ep.provider_type == "lm_studio" {
                format!("LM Studio ({})", label_addr)
            } else if ep.provider_type == "ollama" {
                format!("Ollama ({})", label_addr)
            } else {
                format!("Local AI ({})", label_addr)
            };
            let server_id = if is_lan {
                format!("{}-{}-{}", ep.provider_type, ep.host.replace('.', "-"), ep.port)
            } else {
                format!("{}-{}", ep.provider_type, ep.port)
            };
            let default_model = running_models
                .first()
                .or_else(|| ordered_models.first())
                .cloned()
                .unwrap_or_else(|| "qwen3.5-9b-evil".to_string());
            servers.push(json!({
                "id": server_id,
                "name": name,
                "server": ep.provider_type,
                "available": ep.is_available,
                "is_lan": is_lan,
                "host": ep.host,
                "base_url": format!("http://{}:{}/v1", ep.host, ep.port),
                "port": ep.port,
                "default_model": default_model,
                "models": ordered_models,
                "running_models": running_models,
                "vram_loaded": running_models,
                "model_context_lengths": model_context_lengths,
                // L-08: is_active nur wenn tatsächlich Modelle gemeldet werden (früher immer true)
                "is_active": !ep.models.is_empty(),
                "is_configured": true
            }));
        }

        Json(json!({
            "ok": true,
            "lan_scanned": lan_scanned,
            "scanned_subnets": scanned_subnets,
            "servers": servers,
            "endpoints": endpoints
        }))
    }

    pub(super) fn provider_catalog_specs() -> Vec<(&'static str, &'static str, &'static str, &'static str, &'static str)> {
        // (config_key, provider_id, label, default_base_url, kind) aus hermes_providers::PROVIDER_CATALOG (40 Provider).
        hermes_providers::PROVIDER_CATALOG
            .iter()
            .filter(|s| s.requires_api_key && !s.env_keys.is_empty() && !s.default_base_url.is_empty())
            .map(|s| {
                let kind = match s.protocol {
                    hermes_providers::ProviderProtocol::AnthropicMessages => "anthropic",
                    hermes_providers::ProviderProtocol::BedrockConverse => "bedrock",
                    hermes_providers::ProviderProtocol::VertexAi => "vertex",
                    _ => "openai",
                };
                (s.env_keys[0], s.id, s.display_name, s.default_base_url, kind)
            })
            .collect()
    }

    pub(super) fn extract_live_model_ids(body: &serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_id = |id: &str| {
            let trimmed = id.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        };
        if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    push_id(id);
                }
            }
        } else if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(name) = item
                    .get("name")
                    .or_else(|| item.get("model"))
                    .or_else(|| item.get("id"))
                    .and_then(|v| v.as_str())
                {
                    push_id(name);
                }
            }
        } else if let Some(arr) = body.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_id(s);
                } else if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                    push_id(id);
                }
            }
        }
        out
    }

    pub(crate) async fn fetch_provider_models_live(
        client: &reqwest::Client,
        base_url: &str,
        api_key: Option<&str>,
        kind: &str,
    ) -> Result<(u16, Vec<String>), (Option<u16>, String)> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err((None, format!("Ungültige Basis-URL: {trimmed}")));
        }
        let key_clean = api_key.map(str::trim).filter(|k| !k.is_empty());

        if kind == "anthropic" {
            let Some(key) = key_clean else {
                return Err((None, "Kein Anthropic API-Schlüssel konfiguriert.".to_string()));
            };
            let url = if trimmed.ends_with("/v1") {
                format!("{trimmed}/models")
            } else {
                format!("{trimmed}/v1/models")
            };
            let resp = client
                .get(&url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .header("accept", "application/json")
                .send()
                .await
                .map_err(|e| (None, format!("Verbindung zu Anthropic fehlgeschlagen: {e}")))?;
            let status = resp.status().as_u16();
            let val: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
            if status == 401 || status == 403 {
                return Err((Some(status), format!("Anthropic API-Key abgelehnt (HTTP {status}).")));
            }
            if !(200..300).contains(&status) {
                return Err((Some(status), format!("Anthropic API meldete HTTP {status}.")));
            }
            return Ok((status, Self::extract_live_model_ids(&val)));
        }

        let mut candidates: Vec<String> = vec![format!("{trimmed}/models")];
        if !trimmed.ends_with("/v1") {
            candidates.push(format!("{trimmed}/v1/models"));
        }
        if kind == "ollama" {
            let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
            candidates.push(format!("{root}/api/tags"));
        }

        let mut last_status: Option<u16> = None;
        let mut last_val = serde_json::Value::Null;
        for (idx, url) in candidates.iter().enumerate() {
            let mut req = client.get(url).header("accept", "application/json");
            if let Some(key) = key_clean {
                req = req.bearer_auth(key);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let val: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
                    last_status = Some(status);
                    last_val = val;
                    if (status == 404 || status == 405) && idx + 1 < candidates.len() {
                        continue;
                    }
                    break;
                }
                Err(_) if idx + 1 < candidates.len() => continue,
                Err(e) => {
                    return Err((None, format!("Endpunkt {trimmed} nicht erreichbar: {e}")));
                }
            }
        }

        let Some(status) = last_status else {
            return Err((None, format!("Konnte {trimmed}/models nicht erreichen.")));
        };
        if status == 401 || status == 403 {
            return Err((Some(status), format!("API-Key abgelehnt (HTTP {status}).")));
        }
        if !(200..300).contains(&status) {
            return Err((Some(status), format!("Endpunkt meldete HTTP {status}.")));
        }
        Ok((status, Self::extract_live_model_ids(&last_val)))
    }

    pub(super) fn is_masked_secret(s: &str) -> bool {
        let t = s.trim();
        t.contains("••") || t.contains("****")
    }

    pub(super) fn resolve_config_secret(configs: &std::collections::HashMap<String, String>, key: &str) -> Option<String> {
        let trimmed_key = key.trim();
        if matches!(
            trimmed_key.to_ascii_uppercase().as_str(),
            "HERMES_GATEWAY_TOKEN"
                | "HERMES_MASTER_KEY"
                | "HERMES_SIGNING_KEY"
                | "HERMES_KEYSTORE_PATH"
                | "HERMES_RELEASE_SIGNING_PUBKEY"
                | "HERMES_UPDATE_SIGNING_PUBKEY"
        ) {
            return None;
        }
        configs
            .get(trimmed_key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && !Self::is_masked_secret(v) && !crate::env_api::is_redacted_preview(v))
            .or_else(|| {
                std::env::var(trimmed_key)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            })
    }

    /// POST /api/providers/test-key — prüft API-Key/URL direkt über `/models` und liefert Live-Modelle.
    pub(super) async fn provider_test_key_handler(
        State(state): State<AppState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        let key_name = body["key_name"].as_str().unwrap_or("").trim();
        let req_provider = body["provider"].as_str().unwrap_or("").trim().to_lowercase();

        let spec = Self::provider_catalog_specs()
            .into_iter()
            .find(|(k, pid, _, _, _)| (!key_name.is_empty() && *k == key_name) || (!req_provider.is_empty() && *pid == req_provider));

        let (provider_id, default_url, kind, key_required) = match spec {
            Some((_, pid, _, url, kind)) => (pid.to_string(), url.to_string(), kind, true),
            None if key_name == "OLLAMA_BASE_URL" || req_provider == "ollama" => (
                "ollama".to_string(),
                configs
                    .get("OLLAMA_BASE_URL")
                    .cloned()
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string()),
                "ollama",
                false,
            ),
            None if key_name == "LMSTUDIO_BASE_URL" || req_provider == "lmstudio" => (
                "lmstudio".to_string(),
                configs
                    .get("LMSTUDIO_BASE_URL")
                    .cloned()
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or_else(|| "http://127.0.0.1:1234/v1".to_string()),
                "openai",
                false,
            ),
            None => (
                if !req_provider.is_empty() { req_provider } else { "custom".to_string() },
                configs.get("custom.endpoint.url").cloned().unwrap_or_default(),
                "openai",
                false,
            ),
        };

        let caller_base_url = body["base_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let base_url = caller_base_url.clone().unwrap_or_else(|| default_url.clone());
        if base_url.trim().is_empty() {
            return Json(json!({
                "ok": false,
                "reachable": false,
                "provider": provider_id,
                "model_count": 0,
                "models": [],
                "message": "Keine Basis-URL für diesen Anbieter konfiguriert."
            }));
        }

        let raw_key = body["api_key"]
            .as_str()
            .map(str::trim)
            .filter(|k| !k.is_empty() && !Self::is_masked_secret(k) && !crate::env_api::is_redacted_preview(k))
            .map(str::to_string);
        let using_stored_key = raw_key.is_none();
        let api_key = raw_key.or_else(|| {
            if !key_name.is_empty() && !key_name.ends_with("_BASE_URL") {
                Self::resolve_config_secret(&configs, key_name)
            } else if let Some((k, _, _, _, _)) = spec {
                Self::resolve_config_secret(&configs, k)
            } else {
                Self::resolve_config_secret(&configs, "CUSTOM_API_KEY")
            }
        });

        // SSRF- & Downgrade-Exfiltrationsschutz: Ein bereits gespeicherter API-Key darf nur über
        // HTTPS (oder exakt identisches Loopback-Scheme+Host+Port der Default-URL) und bei
        // expliziter `caller_base_url` nur bei exakter Übereinstimmung von Scheme + Host + Port
        // gegen die Katalog-/Default-Basis-URL gesendet werden.
        if using_stored_key && api_key.is_some() {
            let norm_origin = |raw: &str| -> Option<(String, String, u16)> {
                let u = reqwest::Url::parse(raw.trim()).ok()?;
                let scheme = u.scheme().to_ascii_lowercase();
                let host = u
                    .host_str()?
                    .trim_matches(['[', ']'])
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let port = u.port_or_known_default()?;
                Some((scheme, host, port))
            };
            let req_origin = norm_origin(&base_url);
            let def_origin = norm_origin(&default_url);
            let is_req_loopback = req_origin
                .as_ref()
                .is_some_and(|(_, h, _)| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"));
            let exact_catalog_match = req_origin.is_some() && req_origin == def_origin;
            let https_ok = req_origin
                .as_ref()
                .is_some_and(|(scheme, _, _)| scheme == "https");

            if caller_base_url.is_some() && !exact_catalog_match {
                return Json(json!({
                    "ok": false,
                    "reachable": false,
                    "provider": provider_id,
                    "model_count": 0,
                    "models": [],
                    "message": "Gespeicherte API-Schlüssel dürfen nicht an abweichende Scheme/Host/Port-Ziele gesendet werden. Bitte api_key explizit übergeben."
                }));
            }
            if !https_ok && !(is_req_loopback && exact_catalog_match) {
                return Json(json!({
                    "ok": false,
                    "reachable": false,
                    "provider": provider_id,
                    "model_count": 0,
                    "models": [],
                    "message": "Gespeicherte API-Schlüssel werden zum Schutz vor Klartext-Leaks nur über https:// übertragen."
                }));
            }
        }
        let allow_private = configs
            .get("security.allow_private_urls")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
            .unwrap_or(!using_stored_key || spec.is_none());
        if let Err(msg) = crate::custom_endpoints::validate_probe_url_dns(&base_url, allow_private).await {
            return Json(json!({
                "ok": false,
                "reachable": false,
                "provider": provider_id,
                "model_count": 0,
                "models": [],
                "message": msg
            }));
        }

        if key_required && api_key.as_deref().unwrap_or("").is_empty() {
            return Json(json!({
                "ok": false,
                "reachable": true,
                "provider": provider_id,
                "model_count": 0,
                "models": [],
                "message": "Bitte zuerst einen API-Schlüssel eingeben oder speichern."
            }));
        }

        static PROBE_CLIENT: std::sync::LazyLock<reqwest::Client> =
            std::sync::LazyLock::new(|| {
                crate::custom_endpoints::probe_http_client(std::time::Duration::from_secs(7))
            });

        match Self::fetch_provider_models_live(&PROBE_CLIENT, &base_url, api_key.as_deref(), kind).await {
            Ok((status, models)) => Json(json!({
                "ok": true,
                "reachable": true,
                "provider": provider_id,
                "status_code": status,
                "model_count": models.len(),
                "models": models,
                "message": format!("Verbunden ({} Live-Modelle gefunden)", models.len())
            })),
            Err((status, msg)) => Json(json!({
                "ok": false,
                "reachable": status.is_some(),
                "provider": provider_id,
                "status_code": status,
                "model_count": 0,
                "models": [],
                "message": msg
            })),
        }
    }

    /// GET /api/providers/models/live — fragt alle konfigurierten Cloud- & Custom-Provider parallel nach Live-Modellen ab.
    pub(super) async fn provider_live_models_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
        let configs = state.db.get_all_configs().unwrap_or_default();
        struct ProbeJob {
            id: String,
            label: String,
            base_url: String,
            api_key: Option<String>,
            kind: &'static str,
        }
        let mut jobs: Vec<ProbeJob> = Vec::new();

        for (cfg_key, pid, label, base_url, kind) in Self::provider_catalog_specs() {
            if let Some(api_key) = Self::resolve_config_secret(&configs, cfg_key) {
                jobs.push(ProbeJob {
                    id: pid.to_string(),
                    label: label.to_string(),
                    base_url: base_url.to_string(),
                    api_key: Some(api_key),
                    kind,
                });
            }
        }

        if let Some(custom_url) = configs
            .get("custom.endpoint.url")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            jobs.push(ProbeJob {
                id: "custom".to_string(),
                label: "Eigener Endpunkt".to_string(),
                base_url: custom_url,
                api_key: Self::resolve_config_secret(&configs, "CUSTOM_API_KEY"),
                kind: "openai",
            });
        }

        for (url_key, pid, label, kind) in [
            ("OLLAMA_BASE_URL", "ollama", "Ollama", "ollama"),
            ("LMSTUDIO_BASE_URL", "lmstudio", "LM Studio", "openai"),
        ] {
            if let Some(url) = configs
                .get(url_key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                jobs.push(ProbeJob {
                    id: pid.to_string(),
                    label: label.to_string(),
                    base_url: url,
                    api_key: None,
                    kind,
                });
            }
        }

        for (ep_id, fields) in crate::custom_endpoints::collect_endpoints(&configs) {
            let Some(base_url) = fields.get("base_url").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let label = fields
                .get("name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ep_id.clone());
            let key_env = fields.get("key_env").map(|s| s.trim()).unwrap_or("");
            let api_key = if !key_env.is_empty() {
                Self::resolve_config_secret(&configs, key_env)
            } else {
                None
            };
            let pid = ep_id.clone();
            if !jobs.iter().any(|j| j.base_url == base_url && j.id == pid) {
                jobs.push(ProbeJob {
                    id: pid,
                    label,
                    base_url,
                    api_key,
                    kind: "openai",
                });
            }
        }

        static BATCH_PROBE_CLIENT: std::sync::LazyLock<reqwest::Client> =
            std::sync::LazyLock::new(|| {
                crate::custom_endpoints::probe_http_client(std::time::Duration::from_secs(6))
            });
        let client = BATCH_PROBE_CLIENT.clone();

        struct ProbeOutcome {
            idx: usize,
            job: ProbeJob,
            res: Result<(u16, Vec<String>), (Option<u16>, String)>,
        }
        let allow_private_cfg = configs
            .get("security.allow_private_urls")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
            .unwrap_or(true);
        let mut set = tokio::task::JoinSet::new();
        for (idx, job) in jobs.into_iter().enumerate() {
            let c = client.clone();
            set.spawn(async move {
                let res = match crate::custom_endpoints::validate_probe_url_dns(
                    &job.base_url,
                    allow_private_cfg,
                )
                .await
                {
                    Ok(()) => {
                        Self::fetch_provider_models_live(
                            &c,
                            &job.base_url,
                            job.api_key.as_deref(),
                            job.kind,
                        )
                        .await
                    }
                    Err(msg) => Err((None, msg)),
                };
                ProbeOutcome { idx, job, res }
            });
        }

        let mut collected: Vec<ProbeOutcome> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                collected.push(item);
            }
        }
        collected.sort_by_key(|item| item.idx);

        let mut provider_summaries = Vec::new();
        let mut models_flat = Vec::new();
        for item in collected {
            let ProbeOutcome { job, res, .. } = item;
            match res {
                Ok((status, models)) => {
                    for m in &models {
                        models_flat.push(json!({
                            "id": m,
                            "provider": job.id,
                            "provider_label": job.label,
                            "base_url": job.base_url
                        }));
                    }
                    provider_summaries.push(json!({
                        "id": job.id,
                        "label": job.label,
                        "base_url": job.base_url,
                        "ok": true,
                        "status_code": status,
                        "model_count": models.len(),
                        "models": models
                    }));
                }
                Err((status, error)) => {
                    provider_summaries.push(json!({
                        "id": job.id,
                        "label": job.label,
                        "base_url": job.base_url,
                        "ok": false,
                        "status_code": status,
                        "model_count": 0,
                        "models": [],
                        "error": error
                    }));
                }
            }
        }

        Json(json!({
            "ok": true,
            "providers": provider_summaries,
            "models": models_flat
        }))
    }
}
