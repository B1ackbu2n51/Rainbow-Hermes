//! Bidirektionale Langflow-Integration:
//! - Outbound (Rainbow Hermes → Langflow): Konfiguration, Verbindungstest, Flow-Discovery & Allowlist
//!   (`/api/integrations/langflow/config`, `/flows`, `/test`)
//! - Inbound (Langflow → Rainbow Hermes): Trigger-Endpunkt (`POST /api/integrations/langflow/trigger`,
//!   `sync` & `async`) sowie generierte Langflow Custom Component (`GET /api/integrations/langflow/component`).

use super::{AppState, GatewayServer};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Json},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

const MAX_CONCURRENT_LANGFLOW_ASYNC_RUNS: usize = 8;

static LANGFLOW_ASYNC_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LANGFLOW_ASYNC_RUNS)));

/// Prüft fail-closed, ob ein explizit per `X-Hermes-Profile` / `?profile=` angefordertes Profil existiert.
/// Verhindert stilles Fehlrouting in das aktive Profil bei Tippfehlern oder gelöschten Profilen.
fn ensure_requested_profile_exists(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<(), (StatusCode, Json<Value>)> {
    if let Some(profile_name) = crate::profile_pool::extract_requested_profile(headers, uri)
        && !state.profile_pool.exists(&profile_name)
    {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": format!("Profil '{profile_name}' nicht gefunden.")
            })),
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct LangflowConfigSaveRequest {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: Option<bool>,
    #[serde(default)]
    pub allowed_flows: Option<Vec<String>>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub toolset_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct LangflowComponentQuery {
    #[serde(default)]
    pub gateway_url: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LangflowTriggerRequest {
    #[serde(default)]
    pub prompt: Option<String>,
    /// Langflow-Konvention für Text-Inputs (`input_value` als Alias für `prompt`).
    #[serde(default)]
    pub input_value: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    /// Optionaler Skill- oder Skill-Gruppen-Name, der vorab per `skill_view` geladen werden soll.
    #[serde(default)]
    pub skill: Option<String>,
    /// `"sync"` (Standard: wartet auf Antwort) oder `"async"` (startet Run, liefert `run_id` & `poll_url`).
    #[serde(default)]
    pub mode: Option<String>,
}

const MAX_TRIGGER_PROMPT_CHARS: usize = 128_000;

fn validate_trigger_skill_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err("Ungültiger Skill-Name (1–96 Zeichen erforderlich).".to_string());
    }
    if trimmed == "."
        || trimmed.contains("..")
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(
            "Ungültiger Skill-Name (nur A–Z, 0–9, '-', '_', '.', '/' ohne '.'/'..' erlaubt)."
                .to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_trigger_identifier(raw: &str, field: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(format!(
            "Ungültiger Wert für '{field}' (1–{max_len} Zeichen erforderlich)."
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(format!("'{field}' darf keine Steuerzeichen enthalten."));
    }
    Ok(trimmed.to_string())
}

fn sanitize_component_gateway_url(raw: Option<&str>, default_port: u16) -> String {
    let fallback_port = if default_port == 0 { 8080 } else { default_port };
    let fallback = format!("http://127.0.0.1:{fallback_port}");
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback;
    };
    if candidate.len() > 256 || candidate.chars().any(|c| c.is_control()) {
        return fallback;
    }
    let Ok(parsed) = reqwest::Url::parse(candidate) else {
        return fallback;
    };
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return fallback;
    }
    parsed.as_str().trim_end_matches('/').to_string()
}

pub(crate) fn generate_langflow_custom_component_py(
    gateway_url: &str,
    default_profile: &str,
) -> String {
    let gw_lit = serde_json::to_string(gateway_url).unwrap_or_else(|_| "\"http://127.0.0.1:8080\"".to_string());
    let prof_lit = serde_json::to_string(default_profile).unwrap_or_else(|_| "\"default\"".to_string());
    format!(
        r#"# Rainbow Hermes Custom Component für Langflow (bidirektionale Bridge)
# Import: In Langflow auf "+ Custom Component" klicken und diesen Code einfügen
# oder im Verzeichnis `components/` deiner Langflow-Instanz ablegen.
from __future__ import annotations

import json
import urllib.error
import urllib.request

try:
    from lfx.custom.custom_component.component import Component
    from lfx.io import DropdownInput, IntInput, MessageTextInput, Output, SecretStrInput, StrInput
    from lfx.schema.data import Data
    from lfx.schema.message import Message
except ImportError:
    from langflow.custom import Component
    from langflow.io import DropdownInput, IntInput, MessageTextInput, Output, SecretStrInput, StrInput
    from langflow.schema import Data
    from langflow.schema.message import Message


class RainbowHermesAgentComponent(Component):
    display_name = "Rainbow Hermes Agent"
    description = "Startet einen Rainbow Hermes Agent-Turn (sync oder async) aus einem Langflow-Workflow."
    icon = "Sparkles"
    name = "RainbowHermesAgent"

    inputs = [
        MessageTextInput(
            name="prompt",
            display_name="Prompt / Aufgabe",
            info="Aufgabe oder Eingabetext für Rainbow Hermes.",
            required=True,
        ),
        StrInput(
            name="gateway_url",
            display_name="Rainbow Hermes Gateway URL",
            value={gw_lit},
            info="Basis-URL des Rainbow Hermes Gateways (z. B. http://127.0.0.1:8080).",
            required=True,
        ),
        SecretStrInput(
            name="api_token",
            display_name="Gateway API-Token",
            info="Pflicht: Bearer-Token aus Rainbow Hermes (Einstellungen -> Gateway / HERMES_GATEWAY_TOKEN).",
            required=True,
        ),
        StrInput(
            name="profile",
            display_name="Profil (optional)",
            value={prof_lit},
            info="Ziel-Profil in Rainbow Hermes (Header X-Hermes-Profile). Leer = aktives Profil.",
            advanced=True,
        ),
        StrInput(
            name="skill",
            display_name="Skill / Skill-Gruppe (optional)",
            value="",
            info="Optionaler Skill- oder Gruppen-Name, den Rainbow Hermes vorab laden soll.",
            advanced=True,
        ),
        StrInput(
            name="model",
            display_name="Modell-Override (optional)",
            value="",
            info="Optionales Modell für diesen Aufruf (überschreibt model.default nur für diesen Turn).",
            advanced=True,
        ),
        StrInput(
            name="session_id",
            display_name="Session-ID (optional)",
            value="",
            info="Optional feste Session-ID für fortlaufenden Kontext in Rainbow Hermes.",
            advanced=True,
        ),
        DropdownInput(
            name="mode",
            display_name="Ausführungsmodus",
            options=["sync", "async"],
            value="sync",
            info="sync wartet auf die fertige Antwort; async liefert sofort eine run_id + poll_url.",
        ),
        IntInput(
            name="timeout_secs",
            display_name="Timeout (Sekunden)",
            value=180,
            advanced=True,
        ),
    ]

    outputs = [
        Output(display_name="Antwort (Message)", name="message", method="run_hermes"),
        Output(display_name="Rohdaten (Data)", name="data", method="run_hermes_data"),
    ]

    def _invoke(self) -> dict:
        base = (self.gateway_url or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("gateway_url muss mit http:// oder https:// beginnen.")

        raw_prompt = getattr(self.prompt, "text", self.prompt)
        payload: dict = {{
            "prompt": str(raw_prompt or ""),
            "mode": (self.mode or "sync").strip().lower(),
        }}
        if getattr(self, "skill", None) and str(self.skill).strip():
            payload["skill"] = str(self.skill).strip()
        if getattr(self, "model", None) and str(self.model).strip():
            payload["model"] = str(self.model).strip()
        if getattr(self, "session_id", None) and str(self.session_id).strip():
            payload["session_id"] = str(self.session_id).strip()

        profile = (getattr(self, "profile", "") or "").strip()
        cache_key = (base, json.dumps(payload, sort_keys=True), profile)
        if getattr(self, "_last_result_key", None) == cache_key and isinstance(
            getattr(self, "_last_result", None), dict
        ):
            return self._last_result

        headers = {{
            "Content-Type": "application/json",
            "Accept": "application/json",
        }}
        token = (getattr(self, "api_token", "") or "").strip()
        if token:
            headers["Authorization"] = f"Bearer {{token}}"
        if profile:
            headers["X-Hermes-Profile"] = profile

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                raise urllib.error.HTTPError(
                    req.full_url, code, f"Redirect abgelehnt ({{code}})", hdrs, fp
                )

        opener = urllib.request.build_opener(_NoRedirectHandler())
        timeout = max(5, min(int(getattr(self, "timeout_secs", 180) or 180), 600))
        req = urllib.request.Request(
            f"{{base}}/api/integrations/langflow/trigger",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                res = json.loads(raw)
                self._last_result_key = cache_key
                self._last_result = res
                return res
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"Rainbow Hermes HTTP {{exc.code}}: {{detail}}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Rainbow Hermes nicht erreichbar ({{base}}): {{exc.reason}}") from exc

    def run_hermes(self) -> Message:
        res = self._invoke()
        if res.get("mode") == "async":
            text = f"Async-Run gestartet: run_id={{res.get('run_id')}} (poll: {{res.get('poll_url')}})"
        else:
            text = str(res.get("output_text") or res.get("response") or "")
        self.status = text[:160]
        return Message(text=text)

    def run_hermes_data(self) -> Data:
        res = self._invoke()
        return Data(data=res)
"#
    )
}

async fn update_langflow_run_status_retry(
    db: &hermes_state::StateDb,
    run_id: &str,
    status: &str,
    result: Option<&str>,
    error: Option<&str>,
) {
    for attempt in 1..=3u8 {
        if db.update_run_status(run_id, status, result, error).is_ok() {
            return;
        }
        if attempt < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(25 * u64::from(attempt))).await;
        }
    }
}

struct LangflowRunGuard {
    db: Arc<hermes_state::StateDb>,
    run_id: String,
    disarmed: bool,
}

impl LangflowRunGuard {
    fn new(db: Arc<hermes_state::StateDb>, run_id: String) -> Self {
        Self {
            db,
            run_id,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for LangflowRunGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let reason = if std::thread::panicking() {
                "Langflow-Async-Run wegen Panic abgebrochen"
            } else {
                "Langflow-Async-Run unerwartet vor Abschluss beendet"
            };
            let _ = self
                .db
                .update_run_status(&self.run_id, "failed", None, Some(reason));
        }
    }
}

fn build_langflow_config_response(state: &AppState, configs: &HashMap<String, String>) -> Value {
    let base_url = configs
        .get("langflow.base_url")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let api_key_configured = configs
        .get("langflow.api_key")
        .is_some_and(|v| !v.trim().is_empty());
    let allowed_flows =
        hermes_tools::parse_allowed_flows(configs.get("langflow.allowed_flows").map(String::as_str));
    let timeout_secs = configs
        .get("langflow.timeout_secs")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(5, 600))
        .unwrap_or(hermes_tools::langflow::DEFAULT_LANGFLOW_TIMEOUT_SECS);
    let toolset_enabled = hermes_tools::toolsets::is_toolset_toggle_enabled(configs, "langflow");
    let port = if state.port == 0 { 8080 } else { state.port };
    let profile = state.db.current().profile_name();
    json!({
        "ok": true,
        "base_url": base_url,
        "api_key_configured": api_key_configured,
        "allowed_flows": allowed_flows,
        "timeout_secs": timeout_secs,
        "toolset_enabled": toolset_enabled,
        "profile": profile,
        "trigger_url": format!("http://127.0.0.1:{port}/api/integrations/langflow/trigger"),
        "component_url": "/api/integrations/langflow/component",
    })
}

impl GatewayServer {
    /// `GET /api/integrations/langflow/config` — liefert profil-isolierte Langflow-Bridge-Config (API-Key redaktiert).
    pub(super) async fn langflow_config_get_handler(
        State(state): State<AppState>,
        headers: HeaderMap,
        uri: Uri,
    ) -> (StatusCode, Json<Value>) {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &headers, &uri) {
            return err_resp;
        }
        let configs = state.db.current().get_all_configs().unwrap_or_default();
        (StatusCode::OK, Json(build_langflow_config_response(&state, &configs)))
    }

    /// `POST /api/integrations/langflow/config` — validiert & speichert Langflow-Config atomar (API-Key DPAPI/AEAD-verschlüsselt).
    pub(super) async fn langflow_config_save_handler(
        State(state): State<AppState>,
        headers: HeaderMap,
        uri: Uri,
        Json(req): Json<LangflowConfigSaveRequest>,
    ) -> (StatusCode, Json<Value>) {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &headers, &uri) {
            return err_resp;
        }
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut deletes: Vec<&str> = Vec::new();

        if let Some(raw_url) = req.base_url {
            let trimmed = raw_url.trim().trim_end_matches('/').to_string();
            if !trimmed.is_empty()
                && let Err(err) = hermes_tools::validate_langflow_base_url(&trimmed)
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": err })),
                );
            }
            pairs.push(("langflow.base_url".to_string(), trimmed));
        }

        if req.clear_api_key == Some(true) {
            deletes.push("langflow.api_key");
        } else if let Some(raw_key) = req.api_key {
            let trimmed = raw_key.trim().to_string();
            if !trimmed.is_empty() {
                if trimmed.chars().any(|c| c.is_control()) || trimmed.len() > 2048 {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": "Langflow API-Key darf keine Steuerzeichen enthalten (max. 2048 Zeichen)."
                        })),
                    );
                }
                if trimmed.contains("••••") || trimmed == "***" || trimmed == "<redacted>" {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": "Maskierter Platzhalter kann nicht als API-Key gespeichert werden."
                        })),
                    );
                }
                pairs.push(("langflow.api_key".to_string(), trimmed));
            }
        }

        if let Some(raw_flows) = req.allowed_flows {
            let mut clean_flows: Vec<String> = Vec::new();
            for entry in raw_flows {
                let t = entry.trim();
                if t.is_empty() {
                    continue;
                }
                if t != "*"
                    && let Err(err) = hermes_tools::validate_langflow_flow_id(t)
                {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "ok": false, "error": err })),
                    );
                }
                if !clean_flows.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    clean_flows.push(t.to_string());
                }
            }
            let serialized = serde_json::to_string(&clean_flows).unwrap_or_else(|_| "[]".to_string());
            pairs.push(("langflow.allowed_flows".to_string(), serialized));
        }

        if let Some(secs) = req.timeout_secs {
            pairs.push(("langflow.timeout_secs".to_string(), secs.clamp(5, 600).to_string()));
        }

        let toolset_changed = req.toolset_enabled.is_some();
        if let Some(enabled) = req.toolset_enabled {
            pairs.push((
                "toolset.langflow".to_string(),
                if enabled { "true" } else { "false" }.to_string(),
            ));
        }

        let borrowed: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let db = state.db.current();
        if let Err(err) = db.set_configs_and_delete_atomic(&borrowed, &deletes) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "ok": false,
                    "error": format!("Langflow-Konfiguration konnte nicht gespeichert werden: {err}")
                })),
            );
        }

        let ts = chrono::Utc::now().to_rfc3339();
        let _ = state.event_bus.send(
            json!({
                "type": "config_synced",
                "keys": ["langflow.base_url", "langflow.allowed_flows", "langflow.timeout_secs"],
                "timestamp": ts
            })
            .to_string(),
        );
        if toolset_changed {
            let _ = state.event_bus.send(
                json!({
                    "type": "toolsets_updated",
                    "toolset": "langflow",
                    "timestamp": ts
                })
                .to_string(),
            );
        }

        let updated = db.get_all_configs().unwrap_or_default();
        (
            StatusCode::OK,
            Json(build_langflow_config_response(&state, &updated)),
        )
    }

    /// `GET /api/integrations/langflow/flows` — ruft verfügbare Flows von der konfigurierten Langflow-Instanz ab.
    pub(super) async fn langflow_flows_list_handler(
        State(state): State<AppState>,
        headers: HeaderMap,
        uri: Uri,
    ) -> (StatusCode, Json<Value>) {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &headers, &uri) {
            return err_resp;
        }
        let configs = state.db.current().get_all_configs().unwrap_or_default();
        if configs
            .get("langflow.base_url")
            .map(|s| s.trim())
            .unwrap_or("")
            .is_empty()
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Bitte zuerst eine Langflow Base-URL konfigurieren und speichern."
                })),
            );
        }
        match hermes_tools::list_langflow_flows(&configs, true).await {
            Ok(data) => (StatusCode::OK, Json(data)),
            Err(err) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err })),
            ),
        }
    }

    /// `POST /api/integrations/langflow/test` — prüft Erreichbarkeit & API-Key der Langflow-Instanz.
    pub(super) async fn langflow_test_handler(
        State(state): State<AppState>,
        headers: HeaderMap,
        uri: Uri,
    ) -> (StatusCode, Json<Value>) {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &headers, &uri) {
            return err_resp;
        }
        let configs = state.db.current().get_all_configs().unwrap_or_default();
        if configs
            .get("langflow.base_url")
            .map(|s| s.trim())
            .unwrap_or("")
            .is_empty()
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Bitte zuerst eine Langflow Base-URL eintragen und speichern."
                })),
            );
        }
        match hermes_tools::test_langflow_connection(&configs).await {
            Ok(data) => (StatusCode::OK, Json(data)),
            Err(err) => (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err })),
            ),
        }
    }

    /// `GET /api/integrations/langflow/component` — liefert die fertige Python Custom Component für Langflow.
    pub(super) async fn langflow_component_download_handler(
        State(state): State<AppState>,
        req_headers: HeaderMap,
        uri: Uri,
        Query(q): Query<LangflowComponentQuery>,
    ) -> impl IntoResponse {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &req_headers, &uri) {
            return err_resp.into_response();
        }
        let gw_url = sanitize_component_gateway_url(q.gateway_url.as_deref(), state.port);
        let profile = state.db.current().profile_name();
        let code = generate_langflow_custom_component_py(&gw_url, &profile);

        if q.format
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("json"))
        {
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "filename": "rainbow_hermes_component.py",
                    "gateway_url": gw_url,
                    "profile": profile,
                    "code": code,
                })),
            )
                .into_response();
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/x-python; charset=utf-8"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"rainbow_hermes_component.py\""),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        (StatusCode::OK, headers, code).into_response()
    }

    /// `POST /api/integrations/langflow/trigger` — Inbound-Trigger: Langflow startet Rainbow Hermes (`sync` oder `async`).
    /// Geschützt durch `profile_scope_middleware` + `token_gate` (Bearer-Token Pflicht, auch auf Loopback)
    /// und strikte externe Sicherheitsgrenze (`langflow:`-Session-Namespace + `security.parent_external_protocol=true`).
    pub(super) async fn langflow_trigger_handler(
        State(state): State<AppState>,
        headers: HeaderMap,
        uri: Uri,
        Json(req): Json<LangflowTriggerRequest>,
    ) -> impl IntoResponse {
        if let Err(err_resp) = ensure_requested_profile_exists(&state, &headers, &uri) {
            return err_resp.into_response();
        }
        let raw_prompt = req
            .prompt
            .as_deref()
            .or(req.input_value.as_deref())
            .unwrap_or("")
            .trim()
            .to_string();
        if raw_prompt.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "prompt (oder input_value) darf nicht leer sein."
                })),
            )
                .into_response();
        }
        if raw_prompt.chars().count() > MAX_TRIGGER_PROMPT_CHARS {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": format!("prompt überschreitet das Limit von {MAX_TRIGGER_PROMPT_CHARS} Zeichen.")
                })),
            )
                .into_response();
        }

        let mode = req
            .mode
            .as_deref()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "sync".to_string());
        if mode != "sync" && mode != "async" {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Ungültiger mode (nur 'sync' oder 'async' erlaubt)."
                })),
            )
                .into_response();
        }

        // Audit HIGH-01: Erzwinge strikten `langflow:`-Session-Namespace, damit ein Langflow-Aufruf
        // niemals eine lokale Desktop-Session oder deren Live-PC-Lease übernehmen kann.
        let session_id = match req.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match validate_trigger_identifier(raw, "session_id", 118) {
                Ok(v) => {
                    if v.to_ascii_lowercase().starts_with("langflow:") {
                        let suffix = v[9..].trim();
                        if suffix.is_empty() {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "ok": false,
                                    "error": "session_id nach 'langflow:' darf nicht leer sein."
                                })),
                            )
                                .into_response();
                        }
                        format!("langflow:{suffix}")
                    } else {
                        format!("langflow:{v}")
                    }
                }
                Err(err) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": err })))
                        .into_response();
                }
            },
            None => format!("langflow:{}", uuid::Uuid::new_v4().simple()),
        };

        let mut overrides: HashMap<String, String> = HashMap::new();
        overrides.insert("session.platform".to_string(), "langflow".to_string());
        // Audit HIGH-01 / R2-LOW-03: Markiere den Turn explizit als externes Protokoll
        // (kein `exec:`-Bypass, kein Live-PC-Lease, kein YOLO, strikter Approval-Floor).
        overrides.insert(
            "security.parent_external_protocol".to_string(),
            "true".to_string(),
        );
        overrides.insert("security.yolo_mode".to_string(), "false".to_string());
        overrides.insert("security.yolo".to_string(), "false".to_string());
        if let Some(raw_model) = req.model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match validate_trigger_identifier(raw_model, "model", 128) {
                Ok(m) => {
                    // Audit MEDIUM-05: Sowohl `model` als auch `model.default` setzen, da `turn_loop`
                    // `config_overrides["model"]` vor `configs["model"]` und `model.default` prüft.
                    overrides.insert("model".to_string(), m.clone());
                    overrides.insert("model.default".to_string(), m);
                }
                Err(err) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": err })))
                        .into_response();
                }
            }
        }

        let effective_prompt = if let Some(raw_skill) =
            req.skill.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            match validate_trigger_skill_name(raw_skill) {
                Ok(sk) => format!(
                    "[Langflow-Trigger: Bitte lade zuerst den Skill bzw. die Skill-Gruppe '{sk}' über skill_view und wende ihn auf die folgende Aufgabe an.]\n\n{raw_prompt}"
                ),
                Err(err) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": err })))
                        .into_response();
                }
            }
        } else {
            raw_prompt
        };

        let db = state.db.current();
        let agent = state.active_agent();

        if mode == "async" {
            // Audit LOW-08: Concurrency-Cap für parallele Async-Runs verhindern DoS/Task-Flooding.
            let Ok(permit) = Arc::clone(&*LANGFLOW_ASYNC_SEMAPHORE).try_acquire_owned() else {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "ok": false,
                        "error": format!(
                            "Zu viele parallele Langflow-Async-Runs aktiv (Limit: {MAX_CONCURRENT_LANGFLOW_ASYNC_RUNS}). Bitte kurz warten."
                        )
                    })),
                )
                    .into_response();
            };
            let run_id = format!("lf_{}", uuid::Uuid::new_v4().simple());
            if let Err(err) = db.create_run(&run_id, &session_id, &effective_prompt) {
                drop(permit);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "ok": false,
                        "error": format!("Langflow-Run konnte nicht gespeichert werden: {err}")
                    })),
                )
                    .into_response();
            }
            update_langflow_run_status_retry(&db, &run_id, "running", None, None).await;

            let scoped_db = hermes_state::current_scoped_profile_db();
            let db_bg = Arc::clone(&db);
            let rid = run_id.clone();
            let sid = session_id.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let work = async move {
                    let mut guard = LangflowRunGuard::new(Arc::clone(&db_bg), rid.clone());
                    match agent
                        .run_turn_with_overrides(&sid, &effective_prompt, &overrides)
                        .await
                    {
                        Ok(out) => {
                            let status = if out.aborted { "cancelled" } else { "completed" };
                            let err_note = if out.aborted { Some("Abgebrochen") } else { None };
                            update_langflow_run_status_retry(
                                &db_bg,
                                &rid,
                                status,
                                Some(&out.response),
                                err_note,
                            )
                            .await;
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            update_langflow_run_status_retry(
                                &db_bg,
                                &rid,
                                "failed",
                                None,
                                Some(&msg),
                            )
                            .await;
                        }
                    }
                    guard.disarm();
                };
                if let Some(profile_db) = scoped_db {
                    hermes_state::scope_profile_db(profile_db, work).await;
                } else {
                    work.await;
                }
            });

            return (
                StatusCode::ACCEPTED,
                Json(json!({
                    "ok": true,
                    "mode": "async",
                    "run_id": run_id,
                    "session_id": session_id,
                    "status": "running",
                    "poll_url": format!("/api/runs/{run_id}"),
                })),
            )
                .into_response();
        }

        // Synchroner Aufruf: wartet auf das Turn-Ergebnis und liefert Langflow-freundliche Felder zurück.
        match agent
            .run_turn_with_overrides(&session_id, &effective_prompt, &overrides)
            .await
        {
            Ok(out) => (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "mode": "sync",
                    "session_id": session_id,
                    "response": out.response,
                    "output_text": out.response,
                    "aborted": out.aborted,
                    "tool_calls": out.tool_calls,
                    "usage": {
                        "prompt_tokens": out.prompt_tokens,
                        "completion_tokens": out.completion_tokens,
                        "total_tokens": out.prompt_tokens.saturating_add(out.completion_tokens),
                        "api_calls": out.api_calls,
                    },
                })),
            )
                .into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "ok": false,
                    "mode": "sync",
                    "session_id": session_id,
                    "error": err.to_string(),
                })),
            )
                .into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_test_gateway(
        api_token: Option<&str>,
    ) -> (String, reqwest::Client, Arc<hermes_state::StateDb>) {
        let db = Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        let agent = Arc::new(hermes_agent::AgentLoop::new(Arc::clone(&db)));
        let remote = Arc::new(crate::RemoteSessionManager::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut state = AppState::new(agent, Arc::clone(&db), remote, port);
        state.api_token = api_token.map(String::from);
        let app = GatewayServer::create_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        (format!("http://127.0.0.1:{port}"), client, db)
    }

    #[tokio::test]
    async fn langflow_config_validates_ssrf_redacts_api_key_and_clears_atomically() {
        let (base, client, db) = spawn_test_gateway(None).await;

        // 1. Cloud metadata URL is rejected with 400
        let bad_resp = client
            .post(format!("{base}/api/integrations/langflow/config"))
            .json(&json!({ "base_url": "http://169.254.169.254/latest/meta-data" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // 2. Traversal flow ID is rejected with 400
        let bad_flow = client
            .post(format!("{base}/api/integrations/langflow/config"))
            .json(&json!({ "allowed_flows": ["../admin"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_flow.status(), StatusCode::BAD_REQUEST);

        // 2b. API-Key with CRLF or masked placeholder is rejected with 400 (LOW-02)
        let bad_key = client
            .post(format!("{base}/api/integrations/langflow/config"))
            .json(&json!({ "api_key": "bad\r\nheader" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_key.status(), StatusCode::BAD_REQUEST);

        // 2c. Unknown profile header returns 404 fail-closed (MEDIUM-01)
        let unknown_prof = client
            .get(format!("{base}/api/integrations/langflow/config"))
            .header("X-Hermes-Profile", "nonexistent-audit-profile")
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_prof.status(), StatusCode::NOT_FOUND);

        // 3. Valid save persists config, stores key, enables toolset, and NEVER leaks raw key
        let save_resp = client
            .post(format!("{base}/api/integrations/langflow/config"))
            .json(&json!({
                "base_url": "http://127.0.0.1:7860/",
                "api_key": "lf-super-secret",
                "allowed_flows": ["rag-flow", "RAG-FLOW", "invoice-bot"],
                "timeout_secs": 95,
                "toolset_enabled": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp.status(), StatusCode::OK);
        let saved: Value = save_resp.json().await.unwrap();
        assert_eq!(saved["ok"], true);
        assert_eq!(saved["base_url"], "http://127.0.0.1:7860");
        assert_eq!(saved["api_key_configured"], true);
        assert_eq!(saved["toolset_enabled"], true);
        assert_eq!(saved["timeout_secs"], 95);
        assert_eq!(saved["allowed_flows"], json!(["rag-flow", "invoice-bot"]));
        assert!(
            !saved.to_string().contains("lf-super-secret"),
            "response must never leak raw api_key"
        );
        assert_eq!(
            db.get_config("langflow.api_key").unwrap().as_deref(),
            Some("lf-super-secret")
        );

        // 4. Clear API key atomically deletes langflow.api_key
        let clear_resp = client
            .post(format!("{base}/api/integrations/langflow/config"))
            .json(&json!({ "clear_api_key": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(clear_resp.status(), StatusCode::OK);
        let cleared: Value = clear_resp.json().await.unwrap();
        assert_eq!(cleared["api_key_configured"], false);
        assert_eq!(db.get_config("langflow.api_key").unwrap(), None);
    }

    #[tokio::test]
    async fn langflow_component_sanitizes_gateway_url_against_code_injection() {
        let (base, client, _db) = spawn_test_gateway(None).await;

        // Injection attempt in gateway_url falls back cleanly to safe loopback URL
        let resp = client
            .get(format!(
                "{base}/api/integrations/langflow/component?format=json&gateway_url=http%3A%2F%2F127.0.0.1%3A8080%22%0Aimport%20os"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["gateway_url"], base);
        let code = body["code"].as_str().unwrap();
        assert!(code.contains("class RainbowHermesAgentComponent(Component):"));
        assert!(code.contains("_NoRedirectHandler"));
        assert!(code.contains("required=True"));
        assert!(!code.contains("import os"));

        // Raw Python download includes X-Content-Type-Options: nosniff (LOW-02)
        let py_resp = client
            .get(format!("{base}/api/integrations/langflow/component"))
            .send()
            .await
            .unwrap();
        assert_eq!(py_resp.status(), StatusCode::OK);
        assert_eq!(
            py_resp
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    #[tokio::test]
    async fn langflow_trigger_enforces_auth_validation_and_sync_async_modes() {
        assert!(hermes_agent::is_external_protocol_or_platform_session("langflow:abc"));
        // Fake local OpenAI-compatible LLM endpoint that records requested model
        let seen_model = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_model_srv = Arc::clone(&seen_model);
        let llm_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_port = llm_l.local_addr().unwrap().port();
        let llm_app = axum::Router::new().fallback(axum::routing::any(move |b: axum::body::Bytes| {
            let sm = Arc::clone(&seen_model_srv);
            async move {
                if let Ok(v) = serde_json::from_slice::<Value>(&b)
                    && let Some(m) = v["model"].as_str()
                {
                    *sm.lock().unwrap() = m.to_string();
                }
                axum::Json(json!({
                    "id": "lf-c1",
                    "object": "chat.completion",
                    "choices": [{
                        "message": { "role": "assistant", "content": "Rainbow Hermes antwortet an Langflow" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 7, "completion_tokens": 5 }
                }))
            }
        }));
        tokio::spawn(async move {
            let _ = axum::serve(llm_l, llm_app).await;
        });

        let (base, client, db) = spawn_test_gateway(Some("secret-gw-token")).await;
        db.set_config("model.provider", "custom").unwrap();
        db.set_config("model", "base-model").unwrap();
        db.set_config("model.name", "base-model").unwrap();
        db.set_config(
            "custom.endpoint.url",
            &format!("http://127.0.0.1:{llm_port}/v1"),
        )
        .unwrap();
        db.set_config("OPENAI_API_KEY", "test-key").unwrap();

        // 1. Missing Bearer token -> 401 Unauthorized
        let unauth = client
            .post(format!("{base}/api/integrations/langflow/trigger"))
            .json(&json!({ "prompt": "hi" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Empty prompt -> 400 Bad Request
        let empty = client
            .post(format!("{base}/api/integrations/langflow/trigger"))
            .header("authorization", "Bearer secret-gw-token")
            .json(&json!({ "prompt": "   " }))
            .send()
            .await
            .unwrap();
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

        // 3. Invalid skill path traversal & "." -> 400 Bad Request
        for bad_sk in ["../secrets", "."] {
            let bad_skill = client
                .post(format!("{base}/api/integrations/langflow/trigger"))
                .header("authorization", "Bearer secret-gw-token")
                .json(&json!({ "prompt": "hello", "skill": bad_sk }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_skill.status(), StatusCode::BAD_REQUEST);
        }

        // 4a. Direct `exec:` shortcut MUST be hard-blocked by external-session boundary (HIGH-01)
        //     and custom `session_id` MUST be isolated into `langflow:` namespace!
        let exec_resp = client
            .post(format!("{base}/api/integrations/langflow/trigger"))
            .header("authorization", "Bearer secret-gw-token")
            .json(&json!({
                "prompt": "exec: echo should-not-run-locally",
                "session_id": "local-desktop-session",
                "mode": "sync"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(exec_resp.status(), StatusCode::OK);
        let exec_body: Value = exec_resp.json().await.unwrap();
        assert_eq!(exec_body["session_id"], "langflow:local-desktop-session");
        assert!(
            exec_body["output_text"]
                .as_str()
                .unwrap_or("")
                .contains("Befehl blockiert"),
            "exec: shortcut must be blocked on langflow external sessions, got: {exec_body}"
        );

        // 4b. Normal sync prompt applies `model` override over existing `configs["model"]` (MEDIUM-05)!
        let sync_resp = client
            .post(format!("{base}/api/integrations/langflow/trigger"))
            .header("authorization", "Bearer secret-gw-token")
            .json(&json!({
                "prompt": "Synchroner Langflow-Aufruf",
                "session_id": "local-desktop-session",
                "model": "langflow-override-model",
                "mode": "sync"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sync_resp.status(), StatusCode::OK);
        let sync_body: Value = sync_resp.json().await.unwrap();
        assert_eq!(sync_body["ok"], true);
        assert_eq!(sync_body["mode"], "sync");
        assert_eq!(sync_body["session_id"], "langflow:local-desktop-session");
        assert_eq!(
            sync_body["output_text"],
            "Rainbow Hermes antwortet an Langflow"
        );
        assert_eq!(*seen_model.lock().unwrap(), "langflow-override-model");

        // 5. Async mode returns 202 Accepted with run_id & poll_url
        let async_resp = client
            .post(format!("{base}/api/integrations/langflow/trigger"))
            .header("authorization", "Bearer secret-gw-token")
            .json(&json!({
                "input_value": "Asynchroner Test aus Langflow",
                "skill": "design/brand-pack",
                "mode": "async"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(async_resp.status(), StatusCode::ACCEPTED);
        let body: Value = async_resp.json().await.unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["mode"], "async");
        assert!(body["run_id"].as_str().unwrap().starts_with("lf_"));
        assert!(body["poll_url"].as_str().unwrap().starts_with("/api/runs/lf_"));
    }

    #[tokio::test]
    async fn skills_learn_from_recording_and_toggle_group_validate_inputs() {
        let (base, client, _db) = spawn_test_gateway(None).await;

        // 1. Empty frames -> 400
        let empty_frames = client
            .post(format!("{base}/api/skills/learn-from-recording"))
            .json(&json!({ "frames": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(empty_frames.status(), StatusCode::BAD_REQUEST);

        // 2. SSRF URL in frame -> 400
        let ssrf_frame = client
            .post(format!("{base}/api/skills/learn-from-recording"))
            .json(&json!({
                "frames": [{ "data_url": "http://169.254.169.254/latest", "timestamp_ms": 0 }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf_frame.status(), StatusCode::BAD_REQUEST);

        // 3. Invalid group traversal in toggle-group -> ok: false
        let bad_grp = client
            .post(format!("{base}/api/skills/toggle-group"))
            .json(&json!({ "group": "../evil", "enabled": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_grp.status(), StatusCode::OK);
        let grp_body: Value = bad_grp.json().await.unwrap();
        assert_eq!(grp_body["ok"], false);
    }
}
