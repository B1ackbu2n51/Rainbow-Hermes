//! WP-4.6 — `/api/env`: Env-Var-Verwaltung (Kern des Upstream hermes_cli/web_routers/config_env.py).
//! `.env`-Datei unter der HERMES_HOME-Wurzel + Prozess-Umgebung; bekannter Katalog mit
//! Credential-Maskierung (`«redacted:…»`-Sentinel, der nie Schreibrecht erlangen kann).
//! Dokumentierte Deferrals: Provider-Cards/Catalog-Metadaten, Channel-managed Keys,
//! Config-YAML-Mirror-Reconciliation, Live-Credential-Probes.

use axum::extract::{Json, Query, State};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};

/// Thread-sicherer In-Memory-Env-Override (ersetzt unsicheres `std::env::set_var` im Multi-Thread-Server).
static RUNTIME_ENV_OVERRIDES: LazyLock<RwLock<HashMap<String, Option<String>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Geschützte Sicherheits-Env-Vars, die niemals über `PUT /api/env` überschrieben oder gelöscht werden dürfen.
const PROTECTED_ENV_KEYS: &[&str] = &[
    "HERMES_GATEWAY_TOKEN",
    "HERMES_MASTER_KEY",
    "HERMES_KEYSTORE_PATH",
    "HERMES_RELEASE_SIGNING_PUBKEY",
    "HERMES_UPDATE_SIGNING_PUBKEY",
    "HERMES_SIGNING_KEY",
];

fn is_protected_env_key(key: &str) -> bool {
    PROTECTED_ENV_KEYS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(key.trim()))
}

fn is_secret_env_key(key: &str) -> bool {
    if let Some((_, _, is_pw)) = KNOWN.iter().find(|(n, _, _)| *n == key) {
        return *is_pw;
    }
    hermes_state::secrets::is_sensitive_config_key(key)
        || !(key.ends_with("_URL") || key.ends_with("_HOST") || key.ends_with("_PORT"))
}

fn write_env_bytes_restricted(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// WP-8.2b: Query für `GET /api/env/reveal?key=X`.
#[derive(serde::Deserialize)]
pub struct RevealQuery {
    pub key: String,
}

/// `.env` unter der HERMES_HOME-Wurzel (%LOCALAPPDATA%\rusty-hermes\.env bzw. ~/.hermes/.env).
pub fn env_file_path() -> PathBuf {
    let root = hermes_state::StateDb::profiles_root()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    root.join(".env")
}

/// Bekannter Katalog (Auszug aus Upstream OPTIONAL_ENV_VARS + Provider-Cards).
const KNOWN: &[(&str, &str, bool)] = &[
    ("OPENAI_API_KEY", "OpenAI API key", true),
    ("ANTHROPIC_API_KEY", "Anthropic API key", true),
    ("GEMINI_API_KEY", "Google Gemini API key", true),
    ("OPENROUTER_API_KEY", "OpenRouter API key", true),
    ("XAI_API_KEY", "xAI (Grok) API key", true),
    ("DEEPSEEK_API_KEY", "DeepSeek API key", true),
    ("MISTRAL_API_KEY", "Mistral AI API key", true),
    ("GROQ_API_KEY", "Groq API key", true),
    ("COHERE_API_KEY", "Cohere API key", true),
    ("OPENAI_BASE_URL", "OpenAI-kompatible Base-URL (Override)", false),
    ("ANTHROPIC_BASE_URL", "Anthropic Base-URL (Override)", false),
    ("HERMES_GATEWAY_TOKEN", "Gateway-API-Token-Gate", true),
];

/// Display-only Credential-Sentinel (Upstream `redacted_credential_preview`).
pub fn redacted_preview(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() > 8 {
        format!(
            "«redacted:{}…{}»",
            chars[..4].iter().collect::<String>(),
            chars[chars.len() - 4..].iter().collect::<String>()
        )
    } else {
        "«redacted:****»".to_string()
    }
}

/// Erkennt aktuelle und Legacy-Previews per Shape (Upstream `is_redacted_credential_preview`).
pub fn is_redacted_preview(submitted: &str) -> bool {
    if submitted.starts_with("«redacted:") && submitted.ends_with('»') {
        return true;
    }
    // Legacy-Masken: 4+ Zeichen, "...", 4+ Zeichen (Produzenten-Shape von mask_secret).
    submitted.find("...").is_some_and(|pos| {
        let len = submitted.len();
        pos >= 4 && len.saturating_sub(pos + 3) >= 4
    })
}

pub enum EnvLine {
    Var(String, String),
    Other(String),
}

/// `.env` parsen (KEY=VALUE, optionale Quotes, #-Kommentare); entschlüsselt `enc:dpapi:v1:` / `enc:aead:v1:` transparent.
pub fn parse_env_file(path: &Path) -> Vec<EnvLine> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(|line| {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                return EnvLine::Other(line.to_string());
            }
            if let Some(eq) = t.find('=') {
                let key = t[..eq].trim().to_string();
                let mut val = t[eq + 1..].trim().to_string();
                if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                    || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
                {
                    let c: Vec<char> = val.chars().collect();
                    val = c[1..c.len() - 1].iter().collect();
                }
                if hermes_state::secrets::is_encrypted_value(&val) {
                    val = hermes_state::secrets::unprotect_secret(&val).unwrap_or(val);
                }
                if !key.is_empty() && key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
                    return EnvLine::Var(key, val);
                }
            }
            EnvLine::Other(line.to_string())
        })
        .collect()
}

/// `.env` schreiben: bestehende Keys in-place aktualisieren, neue anhängen, Fremdzeilen erhalten.
/// Verbietet Zeilenumbrüche/NUL (Newline-Injection-Schutz) und verschlüsselt Secret-Werte optional.
pub fn save_env_file(path: &Path, entries: &[(String, String)]) -> std::io::Result<()> {
    save_env_file_with_encryption(path, entries, false)
}

pub fn save_env_file_with_encryption(
    path: &Path,
    entries: &[(String, String)],
    encrypt_secrets: bool,
) -> std::io::Result<()> {
    for (k, v) in entries {
        if k.contains(['\r', '\n', '\0', '=']) || v.contains(['\r', '\n', '\0']) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Env-Key oder Wert enthält unzulässige Steuerzeichen (CR/LF/NUL)",
            ));
        }
    }
    let mut lines = parse_env_file_raw(path);
    for (key, value) in entries {
        let persisted = if encrypt_secrets
            && is_secret_env_key(key)
            && !value.is_empty()
            && !hermes_state::secrets::is_encrypted_value(value)
        {
            hermes_state::secrets::protect_secret(value).map_err(std::io::Error::other)?
        } else {
            value.clone()
        };
        match lines.iter_mut().find(|l| matches!(l, EnvLine::Var(k, _) if k == key)) {
            Some(slot) => *slot = EnvLine::Var(key.clone(), persisted),
            None => lines.push(EnvLine::Var(key.clone(), persisted)),
        }
    }
    let body = lines
        .iter()
        .map(|l| match l {
            EnvLine::Var(k, v) => format!("{}={}", k, v),
            EnvLine::Other(s) => s.clone(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    write_env_bytes_restricted(path, &body)
}

fn parse_env_file_raw(path: &Path) -> Vec<EnvLine> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(|line| {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                return EnvLine::Other(line.to_string());
            }
            if let Some(eq) = t.find('=') {
                let key = t[..eq].trim().to_string();
                let mut val = t[eq + 1..].trim().to_string();
                if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                    || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
                {
                    let c: Vec<char> = val.chars().collect();
                    val = c[1..c.len() - 1].iter().collect();
                }
                if !key.is_empty() && key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
                    return EnvLine::Var(key, val);
                }
            }
            EnvLine::Other(line.to_string())
        })
        .collect()
}

/// `.env`-Key entfernen.
pub fn remove_env_file_key(path: &Path, key: &str) -> std::io::Result<()> {
    let lines = parse_env_file_raw(path);
    let body = lines
        .iter()
        .filter(|l| !matches!(l, EnvLine::Var(k, _) if k == key))
        .map(|l| match l {
            EnvLine::Var(k, v) => format!("{}={}", k, v),
            EnvLine::Other(s) => s.clone(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    write_env_bytes_restricted(path, &body)
}

/// Wert eines Keys: `.env` zuerst, dann thread-sicherer Runtime-Override, dann Prozess-Umgebung.
fn effective_value(path: &Path, key: &str) -> Option<String> {
    let from_file = parse_env_file(path)
        .into_iter()
        .find_map(|l| match l {
            EnvLine::Var(k, v) if k == key => Some(v),
            _ => None,
        });
    if from_file.is_some() {
        return from_file;
    }
    if let Some(ov) = RUNTIME_ENV_OVERRIDES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .cloned()
    {
        return ov;
    }
    std::env::var(key).ok()
}

fn row(name: &str, value: Option<&str>, description: &str, is_password: bool, custom: bool) -> Value {
    let category = if custom {
        "custom"
    } else if name.ends_with("_BASE_URL") || name.contains("URL") {
        "endpoint"
    } else {
        "provider"
    };
    json!({
        "is_set": value.is_some(),
        "redacted_value": value.map(redacted_preview),
        "description": description,
        "category": category,
        "is_password": is_password || custom,
        "custom": custom,
    })
}

/// GET /api/env — Zeilen für bekannte + Custom-Keys.
pub async fn get_env_vars(
    State(_state): State<crate::gateway_server::AppState>,
) -> Json<Value> {
    let path = env_file_path();
    let file_entries: Vec<(String, String)> = parse_env_file(&path)
        .into_iter()
        .filter_map(|l| match l {
            EnvLine::Var(k, v) => Some((k, v)),
            _ => None,
        })
        .collect();

    let mut result = serde_json::Map::new();
    for (name, description, is_password) in KNOWN {
        let value = effective_value(&path, name);
        result.insert(name.to_string(), row(name, value.as_deref(), description, *is_password, false));
    }
    // Custom-Keys aus .env: immer "set", standardmäßig Secrets.
    for (name, value) in &file_entries {
        if !result.contains_key(name) {
            result.insert(name.clone(), row(name, Some(value), "", true, true));
        }
    }
    Json(Value::Object(result))
}

/// PUT /api/env — {key, value: string|null}; null/leer = löschen.
pub async fn set_env_var(
    State(state): State<crate::gateway_server::AppState>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let key = req.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if !key.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') || key.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Ungültiger Env-Var-Name.".into()));
    }
    if is_protected_env_key(&key) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Sicherheitskritische Env-Var '{}' darf nicht über /api/env geändert werden.", key),
        ));
    }
    let value = req.get("value").and_then(|v| v.as_str()).map(|s| s.to_string());

    if let Some(ref v) = value
        && v.contains(['\r', '\n', '\0'])
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Wert darf keine Zeilenumbrüche oder NUL-Bytes enthalten.".into(),
        ));
    }
    if value.as_deref().is_some_and(is_redacted_preview) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Redakte Preview-Werte dürfen nicht geschrieben werden.".into(),
        ));
    }

    let encrypt_secrets = state
        .db
        .get_config("security.encrypt_secrets")
        .ok()
        .flatten()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));

    let path = env_file_path();
    match value.as_deref() {
        Some(v) if !v.is_empty() => {
            save_env_file_with_encryption(&path, &[(key.clone(), v.to_string())], encrypt_secrets)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!(".env write failed: {}", e)))?;
            RUNTIME_ENV_OVERRIDES
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.clone(), Some(v.to_string()));
            // In StateDb spiegeln (dort automatisch mit DPAPI/AEAD geschützt), damit Provider ohne `set_var` UB den Wert sofort sehen.
            let _ = state.db.set_config(&key, v);
        }
        _ => {
            remove_env_file_key(&path, &key)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!(".env write failed: {}", e)))?;
            RUNTIME_ENV_OVERRIDES
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.clone(), None);
            let _ = state.db.delete_config(&key);
        }
    }

    let value = effective_value(&path, &key);
    let known = KNOWN.iter().find(|(n, _, _)| *n == key);
    let (description, is_password) = match known {
        Some((_, d, p)) => (*d, *p),
        None => ("", true),
    };
    Ok(Json(row(&key, value.as_deref(), description, is_password, known.is_none())))
}

/// Prüft, ob ein Key für `/api/env/reveal` freigegeben ist (KNOWN oder explizit im Vault, niemals HERMES_GATEWAY_TOKEN).
pub(crate) fn is_revealable_env_key(path: &std::path::Path, key: &str) -> bool {
    if key.trim().is_empty() || key.eq_ignore_ascii_case("HERMES_GATEWAY_TOKEN") {
        return false;
    }
    if KNOWN.iter().any(|(n, _, _)| *n == key) {
        return true;
    }
    parse_env_file(path)
        .into_iter()
        .any(|l| matches!(l, EnvLine::Var(k, _) if k == key))
}

/// GET /api/env/reveal?key=X — echter Wert eines einzelnen Keys (lokal-only; SPA-Copy-Button).
pub async fn reveal_env_var(
    State(_state): State<crate::gateway_server::AppState>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Query(q): Query<RevealQuery>,
) -> (StatusCode, Json<Value>) {
    if !addr.ip().is_loopback() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Secret-Reveal ist nur über Loopback (127.0.0.1) erlaubt" })),
        );
    }
    let path = env_file_path();
    if is_protected_env_key(&q.key) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": format!("Env-Var '{}' darf nicht über /api/env/reveal abgefragt werden", q.key) })),
        );
    }
    let Some(v) = effective_value(&path, &q.key) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("Env-Var '{}' ist nicht gesetzt", q.key) })),
        );
    };
    if !is_revealable_env_key(&path, &q.key) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": format!("Env-Var '{}' darf nicht über /api/env/reveal abgefragt werden", q.key) })),
        );
    }
    (StatusCode::OK, Json(json!({ "ok": true, "key": q.key, "value": v })))
}

pub fn routes() -> axum::Router<crate::gateway_server::AppState> {
    use axum::routing::get;
    axum::Router::new()
        .route("/api/env", get(get_env_vars).put(set_env_var))
        // WP-8.2b: Einzel-Key-Reveal für den Vault-Copy-Button (lokal-only Gateway).
        .route("/api/env/reveal", get(reveal_env_var))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_roundtrip_preserves_comments_and_order() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".env");
        std::fs::write(&path, "# comment\nFOO=1\nBAR=\"quoted value\"\n").unwrap();

        save_env_file(&path, &[("FOO".into(), "2".to_string()), ("NEW_KEY".into(), "x".to_string())]).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("# comment"), "Kommentar muss erhalten bleiben");
        assert!(content.contains("FOO=2"));
        assert!(content.contains("BAR=\"quoted value\"") || content.contains("BAR=quoted value"));
        assert!(content.contains("NEW_KEY=x"));

        let lines = parse_env_file(&path);
        let foo = lines.iter().find_map(|l| match l { EnvLine::Var(k, v) if k == "FOO" => Some(v.clone()), _ => None }).unwrap();
        assert_eq!(foo, "2");

        remove_env_file_key(&path, "NEW_KEY").unwrap();
        let lines = parse_env_file(&path);
        assert!(!lines.iter().any(|l| matches!(l, EnvLine::Var(k, _) if k == "NEW_KEY")));
    }

    #[test]
    fn redaction_preview_roundtrip() {
        let preview = redacted_preview("sk-abcdef123456");
        assert!(preview.starts_with("«redacted:"));
        assert!(is_redacted_preview(&preview));
        // Legacy-Masken werden ebenfalls erkannt.
        assert!(is_redacted_preview("abcd...wxyz"));
        // Echte Werte nicht.
        assert!(!is_redacted_preview("sk-abcdef123456"));
    }

    #[test]
    fn env_row_masking() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".env");
        std::fs::write(&path, "OPENAI_API_KEY=sk-supersecret123\nMY_CUSTOM_TOKEN=abc\n").unwrap();

        // Zeilen-Bau wie im Handler (Pfad-injiziert).
        let file_entries: Vec<(String, String)> = parse_env_file(&path)
            .into_iter()
            .filter_map(|l| match l { EnvLine::Var(k, v) => Some((k, v)), _ => None })
            .collect();
        let mut result = serde_json::Map::new();
        for (name, description, is_password) in KNOWN {
            let value = effective_value(&path, name);
            result.insert(name.to_string(), row(name, value.as_deref(), description, *is_password, false));
        }
        for (name, value) in &file_entries {
            if !result.contains_key(name) {
                result.insert(name.clone(), row(name, Some(value), "", true, true));
            }
        }

        let openai = &result["OPENAI_API_KEY"];
        assert_eq!(openai["is_set"], true);
        assert!(openai["redacted_value"].as_str().unwrap().starts_with("«redacted:"));
        assert!(!serde_json::to_string(&result).unwrap().contains("sk-supersecret123"), "Rohwert darf nicht leaken");

        let custom = &result["MY_CUSTOM_TOKEN"];
        assert_eq!(custom["custom"], true);
        assert_eq!(custom["is_password"], true);
    }

    #[test]
    fn reveal_gate_blocks_gateway_token_and_unlisted_process_vars() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".env");
        std::fs::write(&path, "MY_CUSTOM_SECRET=val\nHERMES_GATEWAY_TOKEN=tok\n").unwrap();

        assert!(!is_revealable_env_key(&path, "HERMES_GATEWAY_TOKEN"));
        assert!(!is_revealable_env_key(&path, "PATH"));
        assert!(!is_revealable_env_key(&path, "AWS_SECRET_ACCESS_KEY"));
        assert!(is_revealable_env_key(&path, "OPENAI_API_KEY"));
        assert!(is_revealable_env_key(&path, "MY_CUSTOM_SECRET"));
    }

    #[tokio::test]
    async fn set_env_var_rejects_crlf_protected_keys_and_encrypts_at_rest() {
        let _guard = crate::test_env::ENV_LOCK.lock().await;
        let tmp_home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("RUSTY_HERMES_HOME");
        struct HomeRestore(Option<std::ffi::OsString>);
        impl Drop for HomeRestore {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("RUSTY_HERMES_HOME", v),
                        None => std::env::remove_var("RUSTY_HERMES_HOME"),
                    }
                }
            }
        }
        let _restore = HomeRestore(prev_home);
        unsafe { std::env::set_var("RUSTY_HERMES_HOME", tmp_home.path()) };

        let db = std::sync::Arc::new(hermes_state::StateDb::open_in_memory().unwrap());
        db.set_config("security.encrypt_secrets", "true").unwrap();
        let agent = std::sync::Arc::new(hermes_agent::AgentLoop::new(std::sync::Arc::clone(&db)));
        let remote = std::sync::Arc::new(crate::RemoteSessionManager::new());
        let state = crate::gateway_server::AppState::new(agent, db, remote, 0);

        // CR / LF / NUL values rejected with 400 BAD_REQUEST
        for bad_val in ["bad\nINJECTED=1", "bad\rINJECTED=1", "bad\0nul"] {
            let err = set_env_var(
                State(state.clone()),
                Json(json!({ "key": "OPENAI_API_KEY", "value": bad_val })),
            )
            .await
            .expect_err("control characters must be rejected");
            assert_eq!(err.0, StatusCode::BAD_REQUEST, "val={bad_val:?}");
        }

        // Protected gateway/crypto keys rejected with 403 FORBIDDEN
        for protected in [
            "HERMES_GATEWAY_TOKEN",
            "HERMES_MASTER_KEY",
            "HERMES_RELEASE_SIGNING_PUBKEY",
        ] {
            let err = set_env_var(
                State(state.clone()),
                Json(json!({ "key": protected, "value": "override-attempt" })),
            )
            .await
            .expect_err("protected key must be rejected");
            assert_eq!(err.0, StatusCode::FORBIDDEN, "key={protected}");
        }

        // Redacted preview cannot overwrite an existing key (400 BAD_REQUEST)
        let preview = redacted_preview("sk-live-env-secret-999");
        let err = set_env_var(
            State(state),
            Json(json!({ "key": "OPENAI_API_KEY", "value": preview })),
        )
        .await
        .expect_err("redacted preview must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // Encrypted .env roundtrip: ciphertext on disk, plaintext transparently restored by parse_env_file
        let tmp = tempfile::tempdir().unwrap();
        let env_path = tmp.path().join(".env");
        save_env_file_with_encryption(
            &env_path,
            &[("OPENAI_API_KEY".into(), "sk-live-env-secret-999".into())],
            true,
        )
        .unwrap();
        let raw_on_disk = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            !raw_on_disk.contains("sk-live-env-secret-999"),
            "plaintext secret must not appear on disk: {raw_on_disk}"
        );
        assert!(
            raw_on_disk.contains("enc:"),
            "encrypted prefix expected on disk: {raw_on_disk}"
        );
        let parsed = parse_env_file(&env_path);
        let restored = parsed.iter().find_map(|l| match l {
            EnvLine::Var(k, v) if k == "OPENAI_API_KEY" => Some(v.as_str()),
            _ => None,
        });
        assert_eq!(restored, Some("sk-live-env-secret-999"));
    }
}
