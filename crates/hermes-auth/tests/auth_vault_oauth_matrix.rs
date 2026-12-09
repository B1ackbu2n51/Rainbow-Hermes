//! Comprehensive integration test matrix for `hermes-auth`:
//! Borrowed-credential sanitization & fingerprinting, AuthStore atomic persistence & corruption
//! quarantine, StoreLock concurrency, CredentialPool strategies/cooldowns/rotation/resolution,
//! `.env` hydration, profile fallback isolation, and MCP-OAuth token storage.
//! Uses isolated per-test temp directories and explicit-path APIs (zero env-var races).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

use hermes_auth::mcp_tokens::save_mcp_tokens_in;
use hermes_auth::pool::{
    load_pool_at, read_credential_pool_at, suppress_credential_source_at,
    unsuppress_credential_source_at, write_credential_pool_at,
};
use hermes_auth::{
    AuthStore, PERSISTABLE_PROVIDER_SOURCES, PooledCredential, StoreLock,
    fingerprint_secret_value, get_pool_strategy, is_borrowed_credential_source,
    sanitize_borrowed_credential_payload, sanitize_profile_name,
};
use serde_json::{Value, json};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hermes_auth_matrix_{}_{}",
            prefix,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cred(provider: &str, id: &str, label: &str, token: &str) -> PooledCredential {
    let mut c = PooledCredential::new(provider);
    c.id = id.to_string();
    c.label = label.to_string();
    c.access_token = token.to_string();
    c.source = "manual".to_string();
    c
}

// ============================================================================
// Section 1: Borrowed credential source & fingerprint matrix (30 tests)
// ============================================================================

fn assert_borrowed_source(src: &str, prov: Option<&str>, expected: bool) {
    assert_eq!(is_borrowed_credential_source(src, prov), expected);
}

#[test]
fn src_empty_is_owned() {
    assert_borrowed_source("", Some("openai"), false);
}

#[test]
fn src_manual_is_owned() {
    assert_borrowed_source("manual", Some("openai"), false);
}

#[test]
fn src_manual_colon_is_owned() {
    assert_borrowed_source("manual:imported", None, false);
}

#[test]
fn src_anthropic_pkce_is_owned() {
    assert_borrowed_source("hermes_pkce", Some("anthropic"), false);
}

#[test]
fn src_minimax_oauth_is_owned() {
    assert_borrowed_source("oauth", Some("minimax-oauth"), false);
}

#[test]
fn src_nous_device_code_is_owned() {
    assert_borrowed_source("device_code", Some("nous"), false);
}

#[test]
fn src_codex_device_code_is_owned() {
    assert_borrowed_source("device_code", Some("openai-codex"), false);
}

#[test]
fn src_xai_device_code_is_owned() {
    assert_borrowed_source("device_code", Some("xai-oauth"), false);
}

#[test]
fn src_anthropic_device_code_is_borrowed() {
    assert_borrowed_source("device_code", Some("anthropic"), true);
}

#[test]
fn src_openai_pkce_is_borrowed() {
    assert_borrowed_source("hermes_pkce", Some("openai"), true);
}

#[test]
fn src_env_openai_is_borrowed() {
    assert_borrowed_source("env:OPENAI_API_KEY", Some("openai"), true);
}

#[test]
fn src_env_nous_is_borrowed() {
    assert_borrowed_source("env:NOUS_API_KEY", Some("nous"), true);
}

#[test]
fn src_foreign_oauth_is_borrowed() {
    assert_borrowed_source("foreign_oauth", Some("anthropic"), true);
}

#[test]
fn src_device_code_no_provider_is_borrowed() {
    assert_borrowed_source("device_code", None, true);
}

#[test]
fn persistable_provider_sources_matches_five_known_pairs() {
    assert_eq!(PERSISTABLE_PROVIDER_SOURCES.len(), 5);
    for (p, s) in PERSISTABLE_PROVIDER_SOURCES {
        assert!(!is_borrowed_credential_source(s, Some(p)));
    }
}

#[test]
fn fingerprint_empty_returns_none() {
    assert_eq!(fingerprint_secret_value(""), None);
}

#[test]
fn fingerprint_format_is_sha256_plus_16_lowercase_hex() {
    let fp = fingerprint_secret_value("sk-secret-value-123").unwrap();
    let hex = fp.strip_prefix("sha256:").expect("sha256 prefix");
    assert_eq!(hex.len(), 16);
    assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn fingerprint_is_deterministic_and_distinct() {
    let a1 = fingerprint_secret_value("secret-A").unwrap();
    let a2 = fingerprint_secret_value("secret-A").unwrap();
    let b = fingerprint_secret_value("secret-B").unwrap();
    assert_eq!(a1, a2);
    assert_ne!(a1, b);
}

#[test]
fn fingerprint_handles_utf8_secrets() {
    let fp = fingerprint_secret_value("geheim-äöü-🚀").unwrap();
    assert!(fp.starts_with("sha256:"));
    assert_eq!(fp.len(), 23);
}

fn assert_sanitize_strips_key(key: &str) {
    let mut map = json!({
        "source": "env:MY_VAR",
        key: "super-secret-value-999",
        "scope": "read:all",
        "client_id": "pub-client-id"
    })
    .as_object()
    .unwrap()
    .clone();
    sanitize_borrowed_credential_payload(&mut map, Some("openai"));
    assert!(!map.contains_key(key), "key {} must be stripped", key);
    assert_eq!(map["scope"], "read:all");
    assert_eq!(map["client_id"], "pub-client-id");
    assert!(map["secret_fingerprint"].as_str().unwrap().starts_with("sha256:"));
}

#[test]
fn san_strip_access_token() {
    assert_sanitize_strips_key("access_token");
}

#[test]
fn san_strip_refresh_token() {
    assert_sanitize_strips_key("refresh_token");
}

#[test]
fn san_strip_agent_key() {
    assert_sanitize_strips_key("agent_key");
}

#[test]
fn san_strip_api_key() {
    assert_sanitize_strips_key("api_key");
}

#[test]
fn san_strip_camel_access_token() {
    assert_sanitize_strips_key("accessToken");
}

#[test]
fn san_strip_camel_client_secret() {
    assert_sanitize_strips_key("clientSecret");
}

#[test]
fn san_strip_dotted_api_key() {
    assert_sanitize_strips_key("API.Key");
}

#[test]
fn san_strip_dashed_auth_token() {
    assert_sanitize_strips_key("auth-token");
}

#[test]
fn san_strip_password() {
    assert_sanitize_strips_key("password");
}

#[test]
fn san_strip_private_key() {
    assert_sanitize_strips_key("private_key");
}

#[test]
fn san_strip_custom_suffix_secret() {
    assert_sanitize_strips_key("webhook_signing_secret");
}

#[test]
fn sanitize_preserves_safe_metadata_keys() {
    let mut map = json!({
        "source": "env:TOK",
        "access_token": "sec-1",
        "token_type": "Bearer",
        "expires_at": "2030-01-01T00:00:00Z",
        "expires_in": 3600,
        "last_status": "ok",
        "last_error_code": 200,
        "agent_key_id": "ak-pub-1"
    })
    .as_object()
    .unwrap()
    .clone();
    sanitize_borrowed_credential_payload(&mut map, None);
    assert!(!map.contains_key("access_token"));
    assert_eq!(map["token_type"], "Bearer");
    assert_eq!(map["expires_in"], 3600);
    assert_eq!(map["agent_key_id"], "ak-pub-1");
}

#[test]
fn sanitize_leaves_owned_pkce_and_manual_payloads_untouched() {
    let mut pkce = json!({"source": "hermes_pkce", "access_token": "real-pkce-tok"})
        .as_object()
        .unwrap()
        .clone();
    sanitize_borrowed_credential_payload(&mut pkce, Some("anthropic"));
    assert_eq!(pkce["access_token"], "real-pkce-tok");
    assert!(!pkce.contains_key("secret_fingerprint"));

    let mut manual = json!({"source": "manual", "access_token": "real-manual-tok"})
        .as_object()
        .unwrap()
        .clone();
    sanitize_borrowed_credential_payload(&mut manual, Some("openai"));
    assert_eq!(manual["access_token"], "real-manual-tok");
}

#[test]
fn sanitize_strips_deeply_nested_objects_and_arrays() {
    let mut map = json!({
        "source": "env:NESTED",
        "nested": {
            "items": [
                {"api_key": "secret-1", "label": "ok-1"},
                {"inner": {"refreshToken": "secret-2", "client_id": "cid-2"}}
            ]
        }
    })
    .as_object()
    .unwrap()
    .clone();
    sanitize_borrowed_credential_payload(&mut map, None);
    let dumped = serde_json::to_string(&map).unwrap();
    assert!(!dumped.contains("secret-1"));
    assert!(!dumped.contains("secret-2"));
    assert!(dumped.contains("ok-1"));
    assert!(dumped.contains("cid-2"));
}

#[test]
fn sanitize_prefers_agent_key_for_fingerprint_over_access_token() {
    let mut map = json!({
        "source": "env:NOUS",
        "agent_key": "ak-primary",
        "access_token": "at-secondary"
    })
    .as_object()
    .unwrap()
    .clone();
    sanitize_borrowed_credential_payload(&mut map, Some("nous"));
    assert_eq!(
        map["secret_fingerprint"].as_str(),
        fingerprint_secret_value("ak-primary").as_deref()
    );
}

// ============================================================================
// Section 2: AuthStore atomic persistence, quarantine & StoreLock (20 tests)
// ============================================================================

#[test]
fn store_empty_defaults() {
    let s = AuthStore::empty();
    assert_eq!(s.version, 1);
    assert!(s.updated_at.is_none());
    assert!(s.active_provider.is_none());
    assert!(s.providers.is_empty());
    assert!(s.credential_pool.is_empty());
    assert!(s.suppressed_sources.is_empty());
}

#[test]
fn store_load_missing_returns_empty() {
    let tmp = TempDir::new("missing");
    let loaded = AuthStore::load(&tmp.path().join("nope.json")).unwrap();
    assert_eq!(loaded.version, 1);
    assert!(loaded.providers.is_empty());
}

#[test]
fn store_save_creates_parent_dirs_and_stamps_updated_at() {
    let tmp = TempDir::new("parents");
    let p = tmp.path().join("a/b/c/auth.json");
    let mut s = AuthStore::empty();
    s.active_provider = Some("anthropic".into());
    s.save(&p).unwrap();
    assert!(p.exists());
    let loaded = AuthStore::load(&p).unwrap();
    assert_eq!(loaded.active_provider.as_deref(), Some("anthropic"));
    assert!(loaded.updated_at.is_some());
}

#[test]
fn store_save_leaves_no_temp_files() {
    let tmp = TempDir::new("notmp");
    let p = tmp.path().join("auth.json");
    AuthStore::empty().save(&p).unwrap();
    let temps: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(temps.is_empty());
}

#[test]
fn store_corrupt_json_quarantined_to_corrupt_sidecar() {
    let tmp = TempDir::new("corrupt");
    let p = tmp.path().join("auth.json");
    std::fs::write(&p, "{not valid json!!!").unwrap();
    let loaded = AuthStore::load(&p).unwrap();
    assert!(loaded.providers.is_empty());
    assert!(!p.exists());
    assert!(tmp.path().join("auth.json.corrupt").exists());
}

#[test]
fn store_truncated_file_quarantined_and_loads_empty() {
    let tmp = TempDir::new("trunc");
    let p = tmp.path().join("auth.json");
    std::fs::write(&p, "{\"version\": 1,").unwrap();
    let loaded = AuthStore::load(&p).unwrap();
    assert_eq!(loaded.version, 1);
    assert!(tmp.path().join("auth.json.corrupt").exists());
}

#[test]
fn store_roundtrip_preserves_providers_and_suppressed_sources() {
    let tmp = TempDir::new("rt");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.providers.insert("openai".into(), json!({"base_url": "https://api.openai.com/v1"}));
    s.suppressed_sources.insert("openai".into(), vec!["env:OPENAI_API_KEY".into()]);
    s.save(&p).unwrap();
    let back = AuthStore::load(&p).unwrap();
    assert_eq!(back.providers["openai"]["base_url"], "https://api.openai.com/v1");
    assert_eq!(back.suppressed_sources["openai"], vec!["env:OPENAI_API_KEY"]);
}

#[test]
fn store_lock_creates_and_removes_sidecar_on_drop() {
    let tmp = TempDir::new("lock");
    let p = tmp.path().join("auth.json");
    let lock_path = tmp.path().join("auth.json.lock");
    {
        let _lock = StoreLock::acquire(&p).unwrap();
        assert!(lock_path.exists());
        let body = std::fs::read_to_string(&lock_path).unwrap();
        assert!(body.contains(':'));
    }
    assert!(!lock_path.exists());
}

#[test]
fn store_lock_serializes_8_concurrent_writers_without_lost_updates() {
    let tmp = TempDir::new("conc");
    let p = Arc::new(tmp.path().join("auth.json"));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for i in 0..8 {
        let p = Arc::clone(&p);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            let entry = cred("openai", &format!("id{i:04}"), &format!("lbl-{i}"), &format!("sk-{i}"));
            write_credential_pool_at(&p, "openai", vec![entry], &[]).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.entries().len(), 8);
}

#[test]
fn store_overwrite_updates_timestamp_and_content() {
    let tmp = TempDir::new("overwrite");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.active_provider = Some("first".into());
    s.save(&p).unwrap();
    s.active_provider = Some("second".into());
    s.save(&p).unwrap();
    assert_eq!(AuthStore::load(&p).unwrap().active_provider.as_deref(), Some("second"));
}

#[test]
fn store_handles_empty_json_object_with_defaults() {
    let tmp = TempDir::new("emptyobj");
    let p = tmp.path().join("auth.json");
    std::fs::write(&p, "{}").unwrap();
    let loaded = AuthStore::load(&p).unwrap();
    assert_eq!(loaded.version, 1);
    assert!(loaded.credential_pool.is_empty());
}

#[test]
fn store_save_handles_utf8_labels_and_provider_values() {
    let tmp = TempDir::new("utf8");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.providers.insert("custom".into(), json!({"note": "Schlüssel 🚀 日本語"}));
    s.save(&p).unwrap();
    let back = AuthStore::load(&p).unwrap();
    assert_eq!(back.providers["custom"]["note"], "Schlüssel 🚀 日本語");
}

#[test]
fn store_lock_reacquirable_sequentially() {
    let tmp = TempDir::new("seq");
    let p = tmp.path().join("auth.json");
    for _ in 0..5 {
        let _lock = StoreLock::acquire(&p).unwrap();
    }
    assert!(!tmp.path().join("auth.json.lock").exists());
}

#[test]
fn store_lock_handles_stale_dead_pid_file() {
    let tmp = TempDir::new("stale");
    let p = tmp.path().join("auth.json");
    let lock_path = tmp.path().join("auth.json.lock");
    // Unlikely dead PID with a valid UUID token should be cleanly recovered.
    std::fs::write(&lock_path, format!("99999999:{}", uuid::Uuid::new_v4())).unwrap();
    let _lock = StoreLock::acquire(&p).unwrap();
    assert!(lock_path.exists());
}

#[test]
fn store_lock_creates_missing_parent_directory() {
    let tmp = TempDir::new("lockdir");
    let p = tmp.path().join("nested/dir/auth.json");
    let _lock = StoreLock::acquire(&p).unwrap();
    assert!(tmp.path().join("nested/dir/auth.json.lock").exists());
}

#[test]
fn store_multiple_providers_coexist_cleanly() {
    let tmp = TempDir::new("multi");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "oa0001", "o1", "sk-o1")], &[]).unwrap();
    write_credential_pool_at(&p, "anthropic", vec![cred("anthropic", "an0001", "a1", "sk-a1")], &[]).unwrap();
    let oa = load_pool_at(&p, "openai", None, None).unwrap();
    let an = load_pool_at(&p, "anthropic", None, None).unwrap();
    assert_eq!(oa.entries()[0].access_token, "sk-o1");
    assert_eq!(an.entries()[0].access_token, "sk-a1");
}

#[test]
fn store_read_credential_pool_single_vs_all() {
    let tmp = TempDir::new("readall");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "p1", vec![cred("p1", "id0001", "l1", "t1")], &[]).unwrap();
    write_credential_pool_at(&p, "p2", vec![cred("p2", "id0002", "l2", "t2")], &[]).unwrap();
    let one = read_credential_pool_at(&p, Some("p1"), None).unwrap();
    assert_eq!(one.as_array().unwrap().len(), 1);
    let missing = read_credential_pool_at(&p, Some("p3"), None).unwrap();
    assert!(missing.as_array().unwrap().is_empty());
    let all = read_credential_pool_at(&p, None, None).unwrap();
    assert_eq!(all.as_object().unwrap().len(), 2);
}

#[test]
fn store_write_pool_honors_removed_ids_and_merges_concurrent() {
    let tmp = TempDir::new("merge");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "id0001", "first", "sk-1");
    let c2 = cred("openai", "id0002", "second", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1.clone(), c2], &[]).unwrap();
    // Write c3 while explicitly removing id0002; id0001 must survive via merge!
    let c3 = cred("openai", "id0003", "third", "sk-3");
    let merged = write_credential_pool_at(&p, "openai", vec![c3], &["id0002".into()]).unwrap();
    let ids: Vec<&str> = merged.iter().map(|e| e.id.as_str()).collect();
    assert!(ids.contains(&"id0001"));
    assert!(ids.contains(&"id0003"));
    assert!(!ids.contains(&"id0002"));
}

#[test]
fn store_write_pool_sanitizes_borrowed_env_entry_on_disk() {
    let tmp = TempDir::new("san_disk");
    let p = tmp.path().join("auth.json");
    let mut e = cred("openai", "env001", "env-key", "sk-secret-must-not-touch-disk");
    e.source = "env:OPENAI_API_KEY".into();
    write_credential_pool_at(&p, "openai", vec![e], &[]).unwrap();
    let raw = std::fs::read_to_string(&p).unwrap();
    assert!(!raw.contains("sk-secret-must-not-touch-disk"));
    assert!(raw.contains("secret_fingerprint"));
    assert!(raw.contains("sha256:"));
}

#[test]
fn store_write_pool_keeps_owned_pkce_token_on_disk() {
    let tmp = TempDir::new("pkce_disk");
    let p = tmp.path().join("auth.json");
    let mut e = cred("anthropic", "pkce01", "claude-pkce", "sk-ant-owned-pkce-token");
    e.source = "hermes_pkce".into();
    e.auth_type = "oauth".into();
    write_credential_pool_at(&p, "anthropic", vec![e], &[]).unwrap();
    let raw = std::fs::read_to_string(&p).unwrap();
    assert!(raw.contains("sk-ant-owned-pkce-token"));
}

// ============================================================================
// Section 3: CredentialPool strategies, cooldowns, terminal errors & resolution (28 tests)
// ============================================================================

#[test]
fn pool_fill_first_always_picks_highest_priority() {
    let tmp = TempDir::new("ff");
    let p = tmp.path().join("auth.json");
    let mut c1 = cred("openai", "aaa111", "primary", "sk-1");
    c1.priority = 0;
    let mut c2 = cred("openai", "bbb222", "backup", "sk-2");
    c2.priority = 1;
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert!(pool.has_credentials());
    assert_eq!(pool.select_with_strategy(None, "fill_first").unwrap().id, "aaa111");
    assert_eq!(pool.select_with_strategy(None, "fill_first").unwrap().id, "aaa111");
    assert_eq!(pool.current().unwrap().request_count, 2);
}

#[test]
fn pool_least_used_balances_across_entries() {
    let tmp = TempDir::new("lu");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "aaa111", "a", "sk-1");
    let c2 = cred("openai", "bbb222", "b", "sk-2");
    let c3 = cred("openai", "ccc333", "c", "sk-3");
    write_credential_pool_at(&p, "openai", vec![c1, c2, c3], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let s1 = pool.select_with_strategy(None, "least_used").unwrap().id.clone();
    let s2 = pool.select_with_strategy(None, "least_used").unwrap().id.clone();
    let s3 = pool.select_with_strategy(None, "least_used").unwrap().id.clone();
    assert_eq!(vec![s1, s2, s3], vec!["aaa111", "bbb222", "ccc333"]);
}

#[test]
fn pool_random_strategy_rotates_deterministically() {
    let tmp = TempDir::new("rand");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "aaa111", "a", "sk-1");
    let c2 = cred("openai", "bbb222", "b", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let first = pool.select_with_strategy(None, "random").unwrap().id.clone();
    let second = pool.select_with_strategy(None, "random").unwrap().id.clone();
    assert_ne!(first, second);
}

#[test]
fn pool_peek_does_not_increment_request_count_or_set_current() {
    let tmp = TempDir::new("peek");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "aaa111", "a", "sk-1")], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.peek().unwrap().request_count, 0);
    assert!(pool.current().is_none());
}

#[test]
fn pool_keyless_entry_is_not_eligible() {
    let tmp = TempDir::new("keyless");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "empty1", "e", "")], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert!(!pool.has_credentials());
    assert!(pool.peek().is_none());
    assert!(pool.select(None).is_none());
}

fn assert_terminal_error(reason: &str) {
    let tmp = TempDir::new("term");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "dead01", "a", "sk-1");
    let c2 = cred("openai", "live02", "b", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let next = pool
        .mark_exhausted_and_rotate(401, Some(reason), None, Some("dead01"), None)
        .unwrap();
    assert_eq!(next.id, "live02");
    let dead = pool.entries().iter().find(|e| e.id == "dead01").unwrap();
    assert_eq!(dead.last_status.as_deref(), Some("dead"));
    assert_eq!(dead.last_error_reason.as_deref(), Some(reason));
}

#[test]
fn term_token_invalidated() {
    assert_terminal_error("token_invalidated");
}

#[test]
fn term_token_revoked() {
    assert_terminal_error("token_revoked");
}

#[test]
fn term_invalid_token() {
    assert_terminal_error("invalid_token");
}

#[test]
fn term_invalid_grant() {
    assert_terminal_error("invalid_grant");
}

#[test]
fn term_unauthorized_client() {
    assert_terminal_error("unauthorized_client");
}

#[test]
fn term_refresh_token_reused() {
    assert_terminal_error("refresh_token_reused");
}

#[test]
fn pool_429_with_model_sets_model_scoped_cooldown_only() {
    let tmp = TempDir::new("m429");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "id0001", "a", "sk-1");
    let c2 = cred("openai", "id0002", "b", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let next = pool
        .mark_exhausted_and_rotate(429, Some("rate_limit"), None, Some("id0001"), Some("gpt-4o"))
        .unwrap();
    assert_eq!(next.id, "id0002");
    // Same row id0001 is STILL eligible for a different model!
    assert_eq!(pool.select(Some("gpt-4o-mini")).unwrap().id, "id0001");
    // Still benched for gpt-4o
    assert_eq!(pool.select(Some("gpt-4o")).unwrap().id, "id0002");
}

#[test]
fn pool_401_non_terminal_benches_for_300s_and_rotates() {
    let tmp = TempDir::new("c401");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "id0001", "a", "sk-1");
    let c2 = cred("openai", "id0002", "b", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let before = chrono::Utc::now().timestamp() as f64;
    let next = pool
        .mark_exhausted_and_rotate(401, Some("temporary_auth_blip"), None, Some("id0001"), None)
        .unwrap();
    assert_eq!(next.id, "id0002");
    let benched = pool.entries().iter().find(|e| e.id == "id0001").unwrap();
    assert_eq!(benched.last_status.as_deref(), Some("exhausted"));
    let until = benched.last_status_at.unwrap();
    assert!(until >= before + 290.0 && until <= before + 320.0);
}

#[test]
fn pool_500_benches_for_3600s_when_multiple_rows() {
    let tmp = TempDir::new("c500");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "id0001", "a", "sk-1");
    let c2 = cred("openai", "id0002", "b", "sk-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let before = chrono::Utc::now().timestamp() as f64;
    pool.mark_exhausted_and_rotate(500, Some("server_error"), None, Some("id0001"), None);
    let until = pool.entries()[0].last_status_at.unwrap();
    assert!(until >= before + 3580.0);
}

#[test]
fn pool_single_non_dead_row_caps_cooldown_at_60s() {
    let tmp = TempDir::new("cap60");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "solo01", "s", "sk-1")], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let before = chrono::Utc::now().timestamp() as f64;
    assert!(pool.mark_exhausted_and_rotate(503, Some("overloaded"), None, Some("solo01"), None).is_none());
    let until = pool.entries()[0].last_status_at.unwrap();
    assert!(until <= before + 70.0, "single entry cooldown must cap at 60s: {until}");
}

#[test]
fn pool_provider_reset_epoch_overrides_cooldown() {
    let tmp = TempDir::new("reset_ep");
    let p = tmp.path().join("auth.json");
    let mut c1 = cred("openai", "id0001", "a", "sk-1");
    let target = chrono::Utc::now().timestamp() as f64 + 1234.0;
    c1.last_error_reset_at = Some(target);
    write_credential_pool_at(&p, "openai", vec![c1], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    pool.mark_exhausted_and_rotate(429, Some("quota"), None, Some("id0001"), None);
    assert!((pool.entries()[0].last_status_at.unwrap() - target).abs() < 1.0);
}

#[test]
fn pool_expired_exhausted_row_becomes_eligible_again() {
    let tmp = TempDir::new("expired");
    let p = tmp.path().join("auth.json");
    let mut c1 = cred("openai", "id0001", "a", "sk-1");
    c1.last_status = Some("exhausted".into());
    c1.last_status_at = Some(1.0); // Long in the past
    write_credential_pool_at(&p, "openai", vec![c1], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.select(None).unwrap().id, "id0001");
}

#[test]
fn pool_mark_exhausted_by_api_key_hint() {
    let tmp = TempDir::new("hint");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "id0001", "a", "sk-hint-1");
    let c2 = cred("openai", "id0002", "b", "sk-hint-2");
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let next = pool
        .mark_exhausted_and_rotate(429, Some("rate"), Some("sk-hint-1"), None, None)
        .unwrap();
    assert_eq!(next.id, "id0002");
}

#[test]
fn pool_error_message_truncated_to_300_chars() {
    let tmp = TempDir::new("trunc_err");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "id0001", "a", "sk-1")], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    let long_err = "e".repeat(600);
    pool.mark_exhausted_and_rotate(500, Some(&long_err), None, Some("id0001"), None);
    assert_eq!(pool.entries()[0].last_error_message.as_ref().unwrap().chars().count(), 300);
}

#[test]
fn pool_resolve_target_by_id_label_index_and_errors() {
    let tmp = TempDir::new("res");
    let p = tmp.path().join("auth.json");
    let c1 = cred("openai", "aaa111", "Primary", "sk-1");
    let c2 = cred("openai", "bbb222", "DupLabel", "sk-2");
    let c3 = cred("openai", "ccc333", "duplabel", "sk-3");
    write_credential_pool_at(&p, "openai", vec![c1, c2, c3], &[]).unwrap();
    let pool = load_pool_at(&p, "openai", None, None).unwrap();

    assert_eq!(pool.resolve_target("aaa111").unwrap().0, 0);
    assert_eq!(pool.resolve_target("primary").unwrap().0, 0);
    assert_eq!(pool.resolve_target("2").unwrap().1.id, "bbb222");
    assert!(pool.resolve_target("duplabel").unwrap_err().contains("ambiguous"));
    assert!(pool.resolve_target("0").is_err());
    assert!(pool.resolve_target("99").is_err());
    assert!(pool.resolve_target("missing").is_err());
}

#[test]
fn model_runtime_api_key_nous_vs_other_providers() {
    let mut nous = PooledCredential::new("nous");
    nous.access_token = "at-1".into();
    assert_eq!(nous.runtime_api_key(), "at-1");
    nous.agent_key = Some("ak-1".into());
    assert_eq!(nous.runtime_api_key(), "ak-1");

    let mut oa = PooledCredential::new("openai");
    oa.access_token = "at-2".into();
    oa.agent_key = Some("ignored".into());
    assert_eq!(oa.runtime_api_key(), "at-2");
}

#[test]
fn model_extra_fields_roundtrip_json() {
    let mut c = PooledCredential::new("anthropic");
    c.extra.insert("org_id".into(), json!("org-42"));
    c.extra.insert("scopes".into(), json!(["read", "write"]));
    let val = serde_json::to_value(&c).unwrap();
    assert!(val.get("provider").is_none());
    let back: PooledCredential = serde_json::from_value(val).unwrap();
    assert_eq!(back.extra["org_id"], "org-42");
    assert_eq!(back.extra["scopes"][1], "write");
}

#[test]
fn model_new_generates_distinct_6_char_hex_ids() {
    let a = PooledCredential::new("openai");
    let b = PooledCredential::new("openai");
    assert_eq!(a.id.len(), 6);
    assert_eq!(b.id.len(), 6);
    assert_ne!(a.id, b.id);
}

#[test]
fn pool_strategy_defaults_to_fill_first() {
    assert_eq!(get_pool_strategy("openai"), "fill_first");
    assert_eq!(get_pool_strategy("anthropic"), "fill_first");
}

#[test]
fn pool_normalizes_sparse_priorities_on_load() {
    let tmp = TempDir::new("prio");
    let p = tmp.path().join("auth.json");
    let mut c1 = cred("openai", "id0001", "a", "sk-1");
    c1.priority = 50;
    let mut c2 = cred("openai", "id0002", "b", "sk-2");
    c2.priority = 10;
    write_credential_pool_at(&p, "openai", vec![c1, c2], &[]).unwrap();
    let pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.entries()[0].id, "id0002");
    assert_eq!(pool.entries()[0].priority, 0);
    assert_eq!(pool.entries()[1].id, "id0001");
    assert_eq!(pool.entries()[1].priority, 1);
}

#[test]
fn pool_expired_model_cooldown_allows_reselection() {
    let tmp = TempDir::new("mexp");
    let p = tmp.path().join("auth.json");
    let mut c1 = cred("openai", "id0001", "a", "sk-1");
    c1.model_cooldowns = Some([("gpt-4o".to_string(), 1.0)].into_iter().collect());
    write_credential_pool_at(&p, "openai", vec![c1], &[]).unwrap();
    let mut pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.select(Some("gpt-4o")).unwrap().id, "id0001");
}

// ============================================================================
// Section 4: `.env` hydration, suppression, seeding & profile fallback (16 tests)
// ============================================================================

#[test]
fn load_pool_hydrates_env_var_from_dotenv_file_with_quotes_and_export() {
    let tmp = TempDir::new("dotenv");
    let p = tmp.path().join("auth.json");
    let env_file = tmp.path().join(".env");
    std::fs::write(
        &env_file,
        "# comment\nexport TEST_DOTENV_KEY_1=\"sk-from-dotenv-1\"\nTEST_DOTENV_KEY_2='sk-single-2'\n",
    )
    .unwrap();

    let mut e1 = cred("openai", "env001", "e1", "");
    e1.source = "env:TEST_DOTENV_KEY_1".into();
    let mut e2 = cred("openai", "env002", "e2", "");
    e2.source = "env:TEST_DOTENV_KEY_2".into();
    write_credential_pool_at(&p, "openai", vec![e1, e2], &[]).unwrap();

    let pool = load_pool_at(&p, "openai", None, Some(&env_file)).unwrap();
    assert_eq!(pool.entries().len(), 2);
    assert_eq!(pool.entries()[0].access_token, "sk-from-dotenv-1");
    assert_eq!(pool.entries()[1].access_token, "sk-single-2");
    // Disk still must NOT contain hydrated plaintext!
    let disk = std::fs::read_to_string(&p).unwrap();
    assert!(!disk.contains("sk-from-dotenv-1"));
    assert!(!disk.contains("sk-single-2"));
}

#[test]
fn load_pool_prunes_stale_env_row_and_keeps_manual_row() {
    let tmp = TempDir::new("prune");
    let p = tmp.path().join("auth.json");
    let env_file = tmp.path().join(".env");
    std::fs::write(&env_file, "").unwrap();

    let mut env_row = cred("openai", "env999", "gone", "sk-temp");
    env_row.source = "env:DEFINITELY_UNSET_HERMES_TEST_VAR_XYZ".into();
    let manual_row = cred("openai", "man001", "keep", "sk-keep");
    write_credential_pool_at(&p, "openai", vec![env_row, manual_row], &[]).unwrap();

    let pool = load_pool_at(&p, "openai", None, Some(&env_file)).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].id, "man001");

    // Re-loading must NOT resurrect pruned env row.
    let pool2 = load_pool_at(&p, "openai", None, Some(&env_file)).unwrap();
    assert_eq!(pool2.entries().len(), 1);
}

#[test]
fn load_pool_seeds_from_provider_tokens_map() {
    let tmp = TempDir::new("seed");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.providers.insert(
        "nous".into(),
        json!({"tokens": {"access_token": "nous-at-1", "refresh_token": "nous-rt-1"}}),
    );
    s.save(&p).unwrap();

    let pool = load_pool_at(&p, "nous", None, None).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].source, "device_code");
    assert_eq!(pool.entries()[0].auth_type, "oauth");
    assert_eq!(pool.entries()[0].access_token, "nous-at-1");
    assert_eq!(pool.entries()[0].refresh_token.as_deref(), Some("nous-rt-1"));
}

#[test]
fn suppress_source_blocks_device_code_seeding_and_unsuppress_re_enables() {
    let tmp = TempDir::new("supp");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.providers.insert(
        "nous".into(),
        json!({"tokens": {"access_token": "nous-at-1"}}),
    );
    s.save(&p).unwrap();

    suppress_credential_source_at(&p, "nous", "device_code").unwrap();
    // Idempotent duplicate suppression
    suppress_credential_source_at(&p, "nous", "device_code").unwrap();
    let pool = load_pool_at(&p, "nous", None, None).unwrap();
    assert!(pool.entries().is_empty());

    assert!(unsuppress_credential_source_at(&p, "nous", "device_code").unwrap());
    assert!(!unsuppress_credential_source_at(&p, "nous", "device_code").unwrap());
    let pool2 = load_pool_at(&p, "nous", None, None).unwrap();
    assert_eq!(pool2.entries().len(), 1);
}

#[test]
fn profile_global_fallback_merges_only_when_local_empty_without_writing_local() {
    let tmp = TempDir::new("fb");
    let global_p = tmp.path().join("global/auth.json");
    let local_p = tmp.path().join("profiles/work/auth.json");
    write_credential_pool_at(&global_p, "openai", vec![cred("openai", "glb001", "g", "sk-global")], &[]).unwrap();

    let pool = load_pool_at(&local_p, "openai", Some(&global_p), None).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].id, "glb001");
    // Profile stays an island: local file was NOT written!
    assert!(!local_p.exists());
}

#[test]
fn profile_local_rows_override_global_fallback() {
    let tmp = TempDir::new("override");
    let global_p = tmp.path().join("global/auth.json");
    let local_p = tmp.path().join("profiles/work/auth.json");
    write_credential_pool_at(&global_p, "openai", vec![cred("openai", "glb001", "g", "sk-global")], &[]).unwrap();
    write_credential_pool_at(&local_p, "openai", vec![cred("openai", "loc001", "l", "sk-local")], &[]).unwrap();

    let pool = load_pool_at(&local_p, "openai", Some(&global_p), None).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].id, "loc001");
}

#[test]
fn profile_global_fallback_ignores_corrupt_global_file() {
    let tmp = TempDir::new("corrupt_glb");
    let global_p = tmp.path().join("global/auth.json");
    let local_p = tmp.path().join("profiles/work/auth.json");
    std::fs::create_dir_all(global_p.parent().unwrap()).unwrap();
    std::fs::write(&global_p, "{{bad").unwrap();
    write_credential_pool_at(&local_p, "openai", vec![cred("openai", "loc001", "l", "sk-local")], &[]).unwrap();

    let pool = load_pool_at(&local_p, "openai", Some(&global_p), None).unwrap();
    assert_eq!(pool.entries().len(), 1);
}

#[test]
fn suppress_blocks_env_hydration() {
    let tmp = TempDir::new("supp_env");
    let p = tmp.path().join("auth.json");
    let env_file = tmp.path().join(".env");
    std::fs::write(&env_file, "SUPP_TEST_KEY=sk-should-not-hydrate\n").unwrap();
    let mut e = cred("openai", "env001", "e", "");
    e.source = "env:SUPP_TEST_KEY".into();
    write_credential_pool_at(&p, "openai", vec![e], &[]).unwrap();
    suppress_credential_source_at(&p, "openai", "env:SUPP_TEST_KEY").unwrap();

    let pool = load_pool_at(&p, "openai", None, Some(&env_file)).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].access_token, "");
}

#[test]
fn read_credential_pool_at_merges_global_fallback_per_provider() {
    let tmp = TempDir::new("read_fb");
    let global_p = tmp.path().join("global/auth.json");
    let local_p = tmp.path().join("local/auth.json");
    write_credential_pool_at(&global_p, "openai", vec![cred("openai", "g1", "g", "sk-g")], &[]).unwrap();
    write_credential_pool_at(&local_p, "anthropic", vec![cred("anthropic", "l1", "l", "sk-l")], &[]).unwrap();

    let all = read_credential_pool_at(&local_p, None, Some(&global_p)).unwrap();
    assert_eq!(all["openai"].as_array().unwrap().len(), 1);
    assert_eq!(all["anthropic"].as_array().unwrap().len(), 1);
}

#[test]
fn unsuppress_unknown_provider_returns_false() {
    let tmp = TempDir::new("unsupp_none");
    let p = tmp.path().join("auth.json");
    assert!(!unsuppress_credential_source_at(&p, "nonexistent", "env:X").unwrap());
}

#[test]
fn dotenv_ignores_empty_values_and_comments() {
    let tmp = TempDir::new("dotenv_empty");
    let p = tmp.path().join("auth.json");
    let env_file = tmp.path().join(".env");
    std::fs::write(&env_file, "# VAR_EMPTY=1\nVAR_EMPTY=\nVAR_SPACES=\"   \"\n").unwrap();
    let mut e = cred("openai", "env001", "e", "");
    e.source = "env:VAR_EMPTY".into();
    write_credential_pool_at(&p, "openai", vec![e], &[]).unwrap();
    let pool = load_pool_at(&p, "openai", None, Some(&env_file)).unwrap();
    assert!(pool.entries().is_empty());
}

#[test]
fn load_pool_does_not_duplicate_device_code_seed_on_reload() {
    let tmp = TempDir::new("seed_once");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.providers.insert("nous".into(), json!({"tokens": {"access_token": "tok-1"}}));
    s.save(&p).unwrap();

    let p1 = load_pool_at(&p, "nous", None, None).unwrap();
    let p2 = load_pool_at(&p, "nous", None, None).unwrap();
    assert_eq!(p1.entries().len(), 1);
    assert_eq!(p2.entries().len(), 1);
}

#[test]
fn load_pool_same_local_and_global_path_no_double_merge() {
    let tmp = TempDir::new("samepath");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "id01", "a", "sk-1")], &[]).unwrap();
    let pool = load_pool_at(&p, "openai", Some(&p), None).unwrap();
    assert_eq!(pool.entries().len(), 1);
}

#[test]
fn write_credential_pool_at_empty_list_with_removed_id_clears_provider() {
    let tmp = TempDir::new("clear");
    let p = tmp.path().join("auth.json");
    write_credential_pool_at(&p, "openai", vec![cred("openai", "id01", "a", "sk-1")], &[]).unwrap();
    let res = write_credential_pool_at(&p, "openai", vec![], &["id01".into()]).unwrap();
    assert!(res.is_empty());
    assert!(load_pool_at(&p, "openai", None, None).unwrap().entries().is_empty());
}

#[test]
fn load_pool_skips_malformed_row_without_crashing() {
    let tmp = TempDir::new("malformed_row");
    let p = tmp.path().join("auth.json");
    let mut s = AuthStore::empty();
    s.credential_pool.insert(
        "openai".into(),
        vec![
            json!("not-an-object"),
            serde_json::to_value(cred("openai", "good01", "ok", "sk-ok")).unwrap(),
        ],
    );
    s.save(&p).unwrap();
    let pool = load_pool_at(&p, "openai", None, None).unwrap();
    assert_eq!(pool.entries().len(), 1);
    assert_eq!(pool.entries()[0].id, "good01");
}

#[test]
fn pool_entry_expires_at_and_last_refresh_roundtrip() {
    let tmp = TempDir::new("expiry_rt");
    let p = tmp.path().join("auth.json");
    let mut c = cred("anthropic", "oa0001", "oauth", "at-123");
    c.source = "hermes_pkce".into();
    c.auth_type = "oauth".into();
    c.expires_at = Some("2030-05-01T12:00:00Z".into());
    c.expires_at_ms = Some(1903867200000);
    c.last_refresh = Some("2026-01-01T00:00:00Z".into());
    write_credential_pool_at(&p, "anthropic", vec![c], &[]).unwrap();
    let pool = load_pool_at(&p, "anthropic", None, None).unwrap();
    let loaded = &pool.entries()[0];
    assert_eq!(loaded.expires_at.as_deref(), Some("2030-05-01T12:00:00Z"));
    assert_eq!(loaded.expires_at_ms, Some(1903867200000));
    assert_eq!(loaded.last_refresh.as_deref(), Some("2026-01-01T00:00:00Z"));
}

// ============================================================================
// Section 5: MCP-OAuth token storage & profile sanitization (14 tests)
// ============================================================================

fn assert_mcp_token_filename(server: &str, expected_file: &str) {
    let tmp = TempDir::new("mcp");
    let tok = json!({"access_token": "mcp-tok", "token_type": "Bearer"});
    let path = save_mcp_tokens_in(tmp.path(), server, &tok).unwrap();
    assert_eq!(path.file_name().unwrap().to_str().unwrap(), expected_file);
    assert_eq!(path.parent().unwrap(), tmp.path());
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(
        !disk.contains("mcp-tok"),
        "MCP token file must not store plaintext secret on disk"
    );
    let raw: Value = serde_json::from_str(&disk).unwrap();
    assert_eq!(raw["encrypted"], true);
    let ct = raw["ciphertext"].as_str().expect("encrypted ciphertext");
    let plain = hermes_state::secrets::unprotect_secret(ct).expect("decrypt mcp tokens");
    let decoded: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(decoded, tok);
}

#[test]
fn mcp_save_simple() {
    assert_mcp_token_filename("github", "github.json");
}

#[test]
fn mcp_save_traversal_neutralized() {
    assert_mcp_token_filename("../../etc/passwd", "______etc_passwd.json");
}

#[test]
fn mcp_save_windows_backslash() {
    assert_mcp_token_filename(r"..\secret\tok", "___secret_tok.json");
}

#[test]
fn mcp_save_empty_fallback() {
    assert_mcp_token_filename("", "server.json");
}

#[test]
fn mcp_save_spaces_and_symbols() {
    assert_mcp_token_filename("My MCP Server! #1", "My_MCP_Server___1.json");
}

#[test]
fn mcp_save_utf8_server_name() {
    assert_mcp_token_filename("münchen-🚀", "m_nchen__.json");
}

#[test]
fn mcp_save_overwrites_atomically_without_tmp_leftovers() {
    let tmp = TempDir::new("mcp_ov");
    let p1 = save_mcp_tokens_in(tmp.path(), "linear", &json!({"access_token": "v1"})).unwrap();
    let p2 = save_mcp_tokens_in(tmp.path(), "linear", &json!({"access_token": "v2"})).unwrap();
    assert_eq!(p1, p2);
    let disk = std::fs::read_to_string(&p2).unwrap();
    assert!(!disk.contains("\"v2\""), "overwrite must remain encrypted on disk");
    let raw: Value = serde_json::from_str(&disk).unwrap();
    assert_eq!(raw["encrypted"], true);
    let ct = raw["ciphertext"].as_str().expect("encrypted ciphertext");
    let plain = hermes_state::secrets::unprotect_secret(ct).expect("decrypt overwritten mcp tokens");
    let decoded: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(decoded["access_token"], "v2");
    let temps: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(temps.is_empty());
}

fn assert_auth_profile_sanitize(raw: &str, expected: &str) {
    assert_eq!(sanitize_profile_name(raw), expected);
}

#[test]
fn auth_prof_simple() {
    assert_auth_profile_sanitize("work", "work");
}

#[test]
fn auth_prof_traversal() {
    assert_auth_profile_sanitize("../root", "___root");
}

#[test]
fn auth_prof_empty() {
    assert_auth_profile_sanitize("", "profile");
}

#[test]
fn auth_prof_spaces() {
    assert_auth_profile_sanitize("   ", "profile");
}

#[test]
fn auth_prof_null() {
    assert_auth_profile_sanitize("a\0b", "a_b");
}

#[test]
fn auth_prof_valid_chars() {
    assert_auth_profile_sanitize("team-01_prod", "team-01_prod");
}

#[test]
fn auth_prof_truncates_to_64_chars() {
    let s = "x".repeat(90);
    assert_eq!(sanitize_profile_name(&s).len(), 64);
}
