//! WP-0.2: Sanitization of borrowed credential payloads (upstream parity with
//! `credential_persistence.py`).
//!
//! Credentials that Hermes *borrows* from external sources (env vars, foreign OAuth
//! flows) must not be persisted in plaintext: before a row touches disk, every
//! secret-looking key is replaced by a SHA-256 fingerprint (`sha256:<16 hex chars>`).
//! Owned credentials (manual entries and the persistable provider/source pairs below)
//! are stored as-is.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// (provider, source) pairs whose credentials Hermes owns and may persist verbatim.
pub const PERSISTABLE_PROVIDER_SOURCES: &[(&str, &str)] = &[
    ("anthropic", "hermes_pkce"),
    ("minimax-oauth", "oauth"),
    ("nous", "device_code"),
    ("openai-codex", "device_code"),
    ("xai-oauth", "device_code"),
];

/// Normalizes a JSON key for secret detection: inserts `_` at camelCase boundaries
/// (lower→Upper transitions, manual char iteration — no regex), lowercases, and maps
/// `-`/`.` to `_`. Examples: `accessToken` → `access_token`, `client-id` → `client_id`,
/// `API.Key` → `api_key`.
fn normalize_key(k: &str) -> String {
    let chars: Vec<char> = k.chars().collect();
    let mut out = String::with_capacity(chars.len() + 4);
    for (i, c) in chars.iter().enumerate() {
        if i > 0 && c.is_ascii_uppercase() && chars[i - 1].is_ascii_lowercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    let mut s = String::with_capacity(out.len());
    for c in out.chars() {
        if c == '-' || c == '.' {
            s.push('_');
        } else {
            s.push(c);
        }
    }
    s
}

/// Metadata keys that may look secret-ish but are safe to persist (normalized form).
const SAFE_SECRETISH_METADATA_KEYS: &[&str] = &[
    "secret_fingerprint",
    "secret_source",
    "token_type",
    "scope",
    "client_id",
    "agent_key_id",
    "agent_key_expires_at",
    "agent_key_expires_in",
    "agent_key_reused",
    "agent_key_obtained_at",
    "expires_at",
    "expires_at_ms",
    "expires_in",
    "last_refresh",
    "last_status",
    "last_status_at",
    "last_error_code",
    "last_error_reason",
    "last_error_message",
    "last_error_reset_at",
];

/// Keys that always hold a secret value (normalized form).
const SECRET_VALUE_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "agent_key",
    "api_key",
    "apikey",
    "api_token",
    "auth_token",
    "authorization",
    "bearer_token",
    "client_secret",
    "credential",
    "credentials",
    "id_token",
    "oauth_token",
    "private_key",
    "secret_key",
    "session_token",
    "password",
    "secret",
    "token",
    "tokens",
];

/// Suffixes that mark a key as secret-bearing (normalized form).
const SECRET_VALUE_SUFFIXES: &[&str] = &[
    "_api_key",
    "_api_token",
    "_access_token",
    "_auth_token",
    "_refresh_token",
    "_bearer_token",
    "_client_secret",
    "_id_token",
    "_oauth_token",
    "_private_key",
    "_session_token",
    "_secret_key",
    "_password",
    "_secret",
    "_token",
    "_key",
];

/// True when `source` marks a credential borrowed from outside Hermes (and therefore
/// not persistable in plaintext). Empty/"manual"/"manual:*" sources are owned; the
/// persistable provider/source pairs are owned as well. Everything else is borrowed.
pub fn is_borrowed_credential_source(source: &str, provider_id: Option<&str>) -> bool {
    if source.is_empty() || source == "manual" || source.starts_with("manual:") {
        return false;
    }
    if let Some(pid) = provider_id {
        for (p, s) in PERSISTABLE_PROVIDER_SOURCES {
            if *p == pid && *s == source {
                return false;
            }
        }
    }
    true
}

/// Fingerprint of a secret value: `sha256:` + first 16 hex chars of its SHA-256.
/// Returns `None` for empty input (nothing to fingerprint).
pub fn fingerprint_secret_value(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest
        .iter()
        .take(8)
        .map(|b| format!("{:02x}", b))
        .collect();
    Some(format!("sha256:{hex}"))
}

/// True when `key` (after normalization) is not safe metadata and either matches a known
/// secret key or ends with a secret suffix.
fn is_secret_payload_key(key: &str) -> bool {
    let n = normalize_key(key);
    if SAFE_SECRETISH_METADATA_KEYS.contains(&n.as_str()) {
        return false;
    }
    SECRET_VALUE_KEYS.contains(&n.as_str()) || SECRET_VALUE_SUFFIXES.iter().any(|s| n.ends_with(s))
}

/// Sanitizes a borrowed credential payload in place: removes every secret-payload key and
/// inserts `secret_fingerprint` (SHA-256 of the first non-empty secret value, preferred
/// keys first). No-op for owned payloads (non-borrowed source).
pub fn sanitize_borrowed_credential_payload(
    payload: &mut Map<String, Value>,
    provider_id: Option<&str>,
) {
    let source = payload.get("source").and_then(Value::as_str).unwrap_or("");
    if !is_borrowed_credential_source(source, provider_id) {
        return;
    }

    // Preferred secret keys first (upstream order), then any other secret-payload key.
    const PREFERRED: &[&str] = &[
        "agent_key",
        "access_token",
        "refresh_token",
        "api_key",
        "token",
        "secret",
    ];
    let mut fingerprint: Option<String> = None;
    for k in PREFERRED {
        if let Some(v) = payload.get(*k).and_then(Value::as_str)
            && !v.is_empty()
        {
            fingerprint = fingerprint_secret_value(v);
            break;
        }
    }
    if fingerprint.is_none() {
        // Deterministic fallback: sorted key order, first non-empty string value wins.
        let mut keys: Vec<&String> = payload
            .keys()
            .filter(|k| is_secret_payload_key(k))
            .collect();
        keys.sort();
        for k in keys {
            if let Some(v) = payload.get(k.as_str()).and_then(Value::as_str)
                && !v.is_empty()
            {
                fingerprint = fingerprint_secret_value(v);
                break;
            }
        }
    }

    // Remove all secret-payload keys recursively (including nested objects/arrays).
    strip_secrets_in_map(payload, 0);

    if let Some(fp) = fingerprint {
        payload.insert("secret_fingerprint".to_string(), Value::String(fp));
    }
}

const MAX_DEPTH: usize = 64;

fn strip_secrets_in_map(map: &mut Map<String, Value>, depth: usize) {
    if depth >= MAX_DEPTH {
        map.clear();
        return;
    }
    let to_remove: Vec<String> = map
        .keys()
        .filter(|k| is_secret_payload_key(k))
        .cloned()
        .collect();
    for k in to_remove {
        map.remove(&k);
    }
    for v in map.values_mut() {
        strip_secrets_in_value(v, depth + 1);
    }
}

fn strip_secrets_in_value(val: &mut Value, depth: usize) {
    if depth >= MAX_DEPTH {
        *val = Value::Null;
        return;
    }
    match val {
        Value::Object(m) => strip_secrets_in_map(m, depth),
        Value::Array(arr) => {
            for item in arr {
                strip_secrets_in_value(item, depth + 1);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_nested_secrets_in_borrowed_payloads() {
        let mut map = serde_json::json!({
            "source": "device_code",
            "scope": "read",
            "oauth": {
                "access_token": "secret-nested-at",
                "nested": [{ "clientSecret": "secret-nested-cs", "client_id": "pub-id" }]
            }
        })
        .as_object()
        .unwrap()
        .clone();
        sanitize_borrowed_credential_payload(&mut map, None);
        let oauth = map["oauth"].as_object().unwrap();
        assert!(!oauth.contains_key("access_token"));
        let nested_obj = oauth["nested"][0].as_object().unwrap();
        assert!(!nested_obj.contains_key("clientSecret"));
        assert_eq!(nested_obj["client_id"], "pub-id");
    }

    #[test]
    fn normalize_key_cases() {
        assert_eq!(normalize_key("accessToken"), "access_token");
        assert_eq!(normalize_key("client-id"), "client_id");
        assert_eq!(normalize_key("API.Key"), "api_key");
        assert_eq!(normalize_key("already_snake"), "already_snake");
        assert_eq!(normalize_key("X"), "x");
    }

    #[test]
    fn fingerprint_format_and_determinism() {
        let fp = fingerprint_secret_value("sk-test-123").unwrap();
        assert!(fp.starts_with("sha256:"), "got: {}", fp);
        assert_eq!(
            fp.len(),
            7 + 16,
            "fingerprint must be sha256: + 16 hex chars"
        );
        assert_eq!(fp, fingerprint_secret_value("sk-test-123").unwrap());
        assert_ne!(fp, fingerprint_secret_value("other-value").unwrap());
        assert_eq!(fingerprint_secret_value(""), None);
    }

    #[test]
    fn is_borrowed_source_matrix() {
        // Owned sources.
        assert!(!is_borrowed_credential_source("manual", Some("openrouter")));
        assert!(!is_borrowed_credential_source("manual:device_code", None));
        assert!(!is_borrowed_credential_source("", Some("nous")));
        // Persistable provider/source pairs are owned.
        assert!(!is_borrowed_credential_source("device_code", Some("nous")));
        assert!(!is_borrowed_credential_source(
            "hermes_pkce",
            Some("anthropic")
        ));
        assert!(!is_borrowed_credential_source(
            "oauth",
            Some("minimax-oauth")
        ));
        // Same source with a different provider is borrowed.
        assert!(is_borrowed_credential_source(
            "device_code",
            Some("openrouter")
        ));
        // Everything else is borrowed.
        assert!(is_borrowed_credential_source("env:X", None));
        assert!(is_borrowed_credential_source("oauth", Some("openrouter")));
    }

    #[test]
    fn sanitize_borrowed_env_row_strips_secret_keeps_metadata() {
        let mut payload = serde_json::json!({
            "source": "env:TEST_VAR",
            "access_token": "sk-test-123",
            "scope": "openid profile",
            "client_id": "abc-123",
            "expires_at_ms": 1799999999000i64,
        })
        .as_object_mut()
        .unwrap()
        .clone();

        sanitize_borrowed_credential_payload(&mut payload, Some("openrouter"));

        assert!(
            !payload.contains_key("access_token"),
            "secret must be removed"
        );
        let expected = fingerprint_secret_value("sk-test-123").unwrap();
        assert_eq!(
            payload.get("secret_fingerprint"),
            Some(&Value::String(expected))
        );
        // Metadata preserved.
        assert_eq!(
            payload.get("scope"),
            Some(&serde_json::json!("openid profile"))
        );
        assert_eq!(
            payload.get("client_id"),
            Some(&serde_json::json!("abc-123"))
        );
        assert_eq!(
            payload.get("expires_at_ms"),
            Some(&serde_json::json!(1799999999000i64))
        );
    }

    #[test]
    fn sanitize_owned_manual_row_unchanged() {
        let mut payload = serde_json::json!({
            "source": "manual",
            "access_token": "sk-test-123",
            "scope": "openid",
        })
        .as_object_mut()
        .unwrap()
        .clone();

        sanitize_borrowed_credential_payload(&mut payload, Some("openrouter"));

        assert_eq!(
            payload.get("access_token"),
            Some(&serde_json::json!("sk-test-123"))
        );
        assert!(!payload.contains_key("secret_fingerprint"));
    }

    #[test]
    fn sanitize_prefers_agent_key_and_catches_suffix_keys() {
        let mut payload = serde_json::json!({
            "source": "env:X",
            "agent_key": "ak-1",
            "access_token": "at-2",
            "my_custom_api_key": "ck-3",
        })
        .as_object_mut()
        .unwrap()
        .clone();

        sanitize_borrowed_credential_payload(&mut payload, None);

        assert!(!payload.contains_key("agent_key"));
        assert!(!payload.contains_key("access_token"));
        assert!(
            !payload.contains_key("my_custom_api_key"),
            "suffix _api_key must be stripped"
        );
        // Fingerprint comes from the preferred key (agent_key), first non-empty wins.
        assert_eq!(
            payload.get("secret_fingerprint"),
            Some(&Value::String(fingerprint_secret_value("ak-1").unwrap()))
        );
    }

    #[test]
    fn sanitize_borrowed_row_without_secrets_is_noop() {
        let mut payload = serde_json::json!({
            "source": "env:X",
            "scope": "openid",
        })
        .as_object_mut()
        .unwrap()
        .clone();

        sanitize_borrowed_credential_payload(&mut payload, None);

        assert!(!payload.contains_key("secret_fingerprint"));
        assert_eq!(payload.get("source"), Some(&serde_json::json!("env:X")));
    }
}
