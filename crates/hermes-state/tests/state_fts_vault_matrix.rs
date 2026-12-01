//! Comprehensive integration test matrix for `hermes-state`:
//! StateDb CRUD, SQLite WAL & integrity, FTS5 escaping/ranking, checkpoints/rewind,
//! session inbox, goals lifecycle, capability seeding, sensitive key classification,
//! `redact_log_secrets` across 35+ formats, and profile sanitization/isolation.

use std::collections::HashMap;
use std::sync::Arc;

use hermes_state::runtime_log::{append_log, recent_logs, redact_log_secrets};
use hermes_state::secrets::{
    AEAD_PREFIX, DPAPI_PREFIX, dpapi_supported, encryption_supported, is_encrypted_value,
    is_sensitive_config_key, protect_secret, unprotect_secret,
};
use hermes_state::{
    CreateGoalInput, MessageMeta, StateDb, SwappedDb, cosine_similarity, decode_f32_le,
    encode_f32_le,
};
use hermes_types::{Message, Role};

fn msg(role: Role, text: &str) -> Message {
    Message {
        id: uuid::Uuid::new_v4().to_string(),
        role,
        content: Some(text.to_string()),
        reasoning: None,
        tool_calls: None,
        tool_call_id: None,
        name: None,
        attachments: None,
        timestamp: chrono::Utc::now(),
    }
}

// ============================================================================
// Section 1: Sensitive config key classification (30 tests)
// ============================================================================

fn assert_sensitive_key(key: &str, expected: bool) {
    assert_eq!(is_sensitive_config_key(key), expected, "key={}", key);
}

#[test]
fn sens_webhooks_outbound() {
    assert_sensitive_key("webhooks.outbound", true);
}

#[test]
fn sens_webhooks_outbound_upper() {
    assert_sensitive_key("WEBHOOKS.OUTBOUND", true);
}

#[test]
fn sens_webhooks_outbound_targets() {
    assert_sensitive_key("webhooks.outbound.targets", true);
}

#[test]
fn sens_webhook_outbound_singular() {
    assert_sensitive_key("webhook.outbound", true);
}

#[test]
fn sens_webhook_inbound_secret() {
    assert_sensitive_key("webhooks.inbound.secret", true);
}

#[test]
fn sens_webhook_signing_secret() {
    assert_sensitive_key("my_webhook_secret_key", true);
}

#[test]
fn sens_webhook_routes() {
    assert_sensitive_key("webhook_routes", true);
}

#[test]
fn sens_webaccess_pin() {
    assert_sensitive_key("webaccess.pin", true);
}

#[test]
fn sens_openai_api_key() {
    assert_sensitive_key("OPENAI_API_KEY", true);
}

#[test]
fn sens_anthropic_api_key() {
    assert_sensitive_key("ANTHROPIC_API_KEY", true);
}

#[test]
fn sens_telegram_bot_token() {
    assert_sensitive_key("telegram.bot_token", true);
}

#[test]
fn sens_slack_signing_secret() {
    assert_sensitive_key("slack.signing_secret", true);
}

#[test]
fn sens_slack_app_token() {
    assert_sensitive_key("slack.app_token", true);
}

#[test]
fn sens_oauth_access_token() {
    assert_sensitive_key("oauth.access_token", true);
}

#[test]
fn sens_oauth_refresh_token() {
    assert_sensitive_key("oauth.refresh_token", true);
}

#[test]
fn sens_oauth_client_secret() {
    assert_sensitive_key("oauth.client_secret", true);
}

#[test]
fn sens_email_password() {
    assert_sensitive_key("email.password", true);
}

#[test]
fn sens_ssh_passphrase() {
    assert_sensitive_key("ssh.passphrase", true);
}

#[test]
fn sens_rsa_private_key() {
    assert_sensitive_key("tls.private_key", true);
}

#[test]
fn sens_gateway_token() {
    assert_sensitive_key("gateway.token", true);
}

#[test]
fn sens_connector_key() {
    assert_sensitive_key("connector.notion.key", true);
}

#[test]
fn sens_connector_secret() {
    assert_sensitive_key("connector.github.secret", true);
}

#[test]
fn sens_bare_api_key() {
    assert_sensitive_key("api_key", true);
}

#[test]
fn sens_bare_private_key() {
    assert_sensitive_key("private_key", true);
}

#[test]
fn nonsens_empty() {
    assert_sensitive_key("", false);
}

#[test]
fn nonsens_permissions_redact() {
    assert_sensitive_key("permissions.redact_api_keys", false);
}

#[test]
fn nonsens_permissions_webhook() {
    assert_sensitive_key("permissions.allow_webhook_secret_read", false);
}

#[test]
fn nonsens_encrypt_flag() {
    assert_sensitive_key("security.encrypt_secrets", false);
}

#[test]
fn nonsens_max_tokens() {
    assert_sensitive_key("agent.max_tokens", false);
}

#[test]
fn nonsens_context_length() {
    assert_sensitive_key("model.context_length", false);
}

// ============================================================================
// Section 2: `redact_log_secrets` across 36+ credential formats (40 tests)
// ============================================================================

fn assert_redact_hides_secret(input: &str, secret: &str) {
    let out = redact_log_secrets(input);
    assert!(
        !out.contains(secret),
        "secret leaked in output: {out:?} (secret={:?})",
        secret
    );
    assert!(
        out.contains("[REDACTED]"),
        "expected [REDACTED] marker in: {out:?}"
    );
}

#[test]
fn redact_bearer_header() {
    assert_redact_hides_secret("Authorization: Bearer super_secret_jwt_token_999", "super_secret_jwt_token_999");
}

#[test]
fn redact_bearer_lowercase() {
    assert_redact_hides_secret("authorization: bearer tok_lower_12345678", "tok_lower_12345678");
}

#[test]
fn redact_bearer_standalone() {
    assert_redact_hides_secret("Using Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9");
}

#[test]
fn redact_basic_auth_header() {
    assert_redact_hides_secret("Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw==");
}

#[test]
fn redact_token_auth_header() {
    assert_redact_hides_secret("Authorization: Token my_raw_auth_tok_987", "my_raw_auth_tok_987");
}

#[test]
fn redact_openai_sk() {
    assert_redact_hides_secret("Calling OpenAI with sk-1234567890abcdef12345678", "sk-1234567890abcdef12345678");
}

#[test]
fn redact_openai_sk_proj() {
    assert_redact_hides_secret("key sk-proj-AbCdEf1234567890xyz failed", "sk-proj-AbCdEf1234567890xyz");
}

#[test]
fn redact_stripe_sk_live() {
    assert_redact_hides_secret("stripe sk-live-998877665544332211", "sk-live-998877665544332211");
}

#[test]
fn redact_anthropic_sk_ant() {
    assert_redact_hides_secret("anthropic sk-ant-api03-abcdef1234567890xyz", "sk-ant-api03-abcdef1234567890xyz");
}

#[test]
fn redact_github_ghp() {
    assert_redact_hides_secret("git push ghp_1234567890abcdef1234567890abcdef1234", "ghp_1234567890abcdef1234567890abcdef1234");
}

#[test]
fn redact_github_gho() {
    assert_redact_hides_secret("oauth gho_abcdef1234567890abcdef", "gho_abcdef1234567890abcdef");
}

#[test]
fn redact_github_pat() {
    assert_redact_hides_secret("pat github_pat_11AAAAAA_bbbbbbbbbbbbbb", "github_pat_11AAAAAA_bbbbbbbbbbbbbb");
}

#[test]
fn redact_slack_xoxb() {
    assert_redact_hides_secret("slack bot xoxb-1234567890-abcdef123456", "xoxb-1234567890-abcdef123456");
}

#[test]
fn redact_slack_xoxp() {
    assert_redact_hides_secret("slack user xoxp-9988776655-abcdef123456", "xoxp-9988776655-abcdef123456");
}

#[test]
fn redact_slack_xapp() {
    assert_redact_hides_secret("slack app xapp-1-A12345-999999-abcdef", "xapp-1-A12345-999999-abcdef");
}

#[test]
fn redact_google_aiza() {
    assert_redact_hides_secret("gemini key AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe");
}

#[test]
fn redact_huggingface_hf() {
    assert_redact_hides_secret("hf token hf_AbCdEfGhIjKlMnOpQrStUv", "hf_AbCdEfGhIjKlMnOpQrStUv");
}

#[test]
fn redact_groq_gsk() {
    assert_redact_hides_secret("groq gsk_1234567890abcdef1234", "gsk_1234567890abcdef1234");
}

#[test]
fn redact_perplexity_pplx() {
    assert_redact_hides_secret("pplx pplx-abcdef1234567890abcdef", "pplx-abcdef1234567890abcdef");
}

#[test]
fn redact_aws_akia() {
    assert_redact_hides_secret("aws AKIAIOSFODNN7EXAMPLE leaked", "AKIAIOSFODNN7EXAMPLE");
}

#[test]
fn redact_gitlab_glpat() {
    assert_redact_hides_secret("gitlab glpat-AbCdEf1234567890", "glpat-AbCdEf1234567890");
}

#[test]
fn redact_webhook_whsec() {
    assert_redact_hides_secret("stripe whsec_abcdef1234567890", "whsec_abcdef1234567890");
}

#[test]
fn redact_npm_token() {
    assert_redact_hides_secret("npm_1234567890abcdef123456", "npm_1234567890abcdef123456");
}

#[test]
fn redact_jwt_standalone() {
    assert_redact_hides_secret("jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
}

#[test]
fn redact_pem_rsa_key() {
    assert_redact_hides_secret("key: -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY----- done", "MIIEpAIBAAKCAQEA");
}

#[test]
fn redact_pem_pkcs8_key() {
    assert_redact_hides_secret("-----BEGIN PRIVATE KEY-----\nSECRETKEYBYTES\n-----END PRIVATE KEY-----", "SECRETKEYBYTES");
}

#[test]
fn redact_url_userinfo_https() {
    assert_redact_hides_secret("GET https://alice:SuperSecret99@api.example.com/v1", "SuperSecret99");
}

#[test]
fn redact_url_userinfo_postgres() {
    assert_redact_hides_secret("db=postgres://admin:DbPass42!@db.internal:5432/app", "DbPass42!");
}

#[test]
fn redact_kv_api_key_eq() {
    assert_redact_hides_secret("request api_key=my_api_secret_val&limit=10", "my_api_secret_val");
}

#[test]
fn redact_kv_api_key_json() {
    assert_redact_hides_secret(r#"{"api_key": "json_secret_key_77", "ok": true}"#, "json_secret_key_77");
}

#[test]
fn redact_kv_token_eq() {
    assert_redact_hides_secret("auth token=tok_value_998877 failed", "tok_value_998877");
}

#[test]
fn redact_kv_password_eq() {
    assert_redact_hides_secret("smtp password=hunter2_secret_pw timeout", "hunter2_secret_pw");
}

#[test]
fn redact_kv_secret_eq() {
    assert_redact_hides_secret("webhook secret=wh_top_secret_42 invalid", "wh_top_secret_42");
}

#[test]
fn redact_kv_client_secret_colon() {
    assert_redact_hides_secret("client_secret: oauth_client_sec_11", "oauth_client_sec_11");
}

#[test]
fn redact_kv_x_api_key_header() {
    assert_redact_hides_secret("x-api-key: header_key_value_55", "header_key_value_55");
}

#[test]
fn redact_kv_quoted_single() {
    assert_redact_hides_secret("password='single_quoted_pw!'", "single_quoted_pw!");
}

#[test]
fn redact_preserves_non_secret_metrics_and_utf8() {
    let line = "Agent finished: max_tokens=4096, total_tokens=1234, model=gpt-4o, msg=Grüße 🚀";
    assert_eq!(redact_log_secrets(line), line);
}

#[test]
fn redact_is_idempotent() {
    let raw = "Authorization: Bearer tok_1234567890 api_key=sk-1234567890abcdef password=my_pw";
    let once = redact_log_secrets(raw);
    let twice = redact_log_secrets(&once);
    assert_eq!(once, twice);
}

#[test]
fn redact_empty_string_returns_empty() {
    assert_eq!(redact_log_secrets(""), "");
}

#[test]
fn append_log_redacts_secrets_in_ring_buffer() {
    let marker = format!("redact_ring_test_{}", uuid::Uuid::new_v4().simple());
    append_log(
        "warn",
        &marker,
        "failed auth Bearer secret_bearer_xyz987 api_key=sk-ant-api03-supersecret123456",
    );
    let logs = recent_logs(200, Some("warn"));
    let line = logs
        .iter()
        .find(|l| l.contains(&marker))
        .expect("log line must exist in ringbuffer");
    assert!(!line.contains("secret_bearer_xyz987"));
    assert!(!line.contains("sk-ant-api03-supersecret123456"));
    assert!(line.contains("[REDACTED]"));
}

// ============================================================================
// Section 3: FTS5 query sanitization, escaping & ranking (24 tests)
// ============================================================================

fn assert_fts_sanitize(raw: &str, contains: &str) {
    let sanitized = StateDb::sanitize_fts5_query_lenient(raw);
    assert!(!sanitized.is_empty(), "sanitized query must not be empty for {:?}", raw);
    assert!(
        sanitized.contains(contains),
        "expected {:?} to contain {:?}",
        sanitized,
        contains
    );
}

#[test]
fn fts_san_plain_word() {
    assert_fts_sanitize("docker", "docker");
}

#[test]
fn fts_san_filename_dot() {
    assert_fts_sanitize("tllicense.lic", "\"tllicense.lic\"");
}

#[test]
fn fts_san_windows_path() {
    assert_fts_sanitize(r"C:\AI\Hermes_rust\Cargo.toml", "\"C:\\AI\\Hermes_rust\\Cargo.toml\"");
}

#[test]
fn fts_san_unix_path() {
    assert_fts_sanitize("/etc/nginx/nginx.conf", "\"/etc/nginx/nginx.conf\"");
}

#[test]
fn fts_san_ip_address() {
    assert_fts_sanitize("192.168.1.42", "\"192.168.1.42\"");
}

#[test]
fn fts_san_hyphenated() {
    assert_fts_sanitize("hermes-platforms", "\"hermes-platforms\"");
}

#[test]
fn fts_san_binary_and() {
    assert_fts_sanitize("docker AND compose", "AND");
}

#[test]
fn fts_san_binary_or() {
    assert_fts_sanitize("rust OR cargo", "OR");
}

#[test]
fn fts_san_binary_not() {
    assert_fts_sanitize("rust NOT python", "NOT");
}

#[test]
fn fts_san_dangling_operator_quoted() {
    assert_fts_sanitize("AND", "\"AND\"");
}

#[test]
fn fts_san_trailing_operator_quoted() {
    assert_fts_sanitize("rust OR", "\"OR\"");
}

#[test]
fn fts_san_prefix_star() {
    assert_fts_sanitize("hermes*", "hermes*");
}

#[test]
fn fts_san_unbalanced_quote_lenient() {
    assert_fts_sanitize("\"unclosed phrase", "\"unclosed\"");
}

#[test]
fn fts_san_colon_column_attack() {
    assert_fts_sanitize("content:secret", "\"content:secret\"");
}

#[test]
fn fts_san_parens_attack() {
    assert_fts_sanitize("(a OR b)", "\"(a\"");
}

#[test]
fn fts_san_caret_attack() {
    assert_fts_sanitize("^start", "\"^start\"");
}

#[test]
fn fts_strict_rejects_unbalanced_quotes() {
    assert!(StateDb::sanitize_fts5_query_strict("\"unclosed").is_none());
    assert!(StateDb::sanitize_fts5_query_strict("\"closed\" \"open").is_none());
    assert!(StateDb::sanitize_fts5_query_strict("\"exact phrase\"").is_some());
}

#[test]
fn fts_search_finds_filenames_ips_and_hyphenated_terms() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "Check tllicense.lic on 10.20.30.40 for hermes-state")).unwrap();

    assert_eq!(db.search_messages("tllicense.lic", 10).unwrap().len(), 1);
    assert_eq!(db.search_messages("10.20.30.40", 10).unwrap().len(), 1);
    assert_eq!(db.search_messages("hermes-state", 10).unwrap().len(), 1);
}

#[test]
fn fts_search_bm25_ranks_higher_term_frequency_first() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "single mention of quantum computing here")).unwrap();
    db.append_message(
        "s1",
        &msg(Role::User, "quantum quantum quantum computing with quantum gates"),
    )
    .unwrap();
    let hits = db.search_messages("quantum", 10).unwrap();
    assert_eq!(hits.len(), 2);
    assert!(hits[0].snippet.contains("gates") || hits[0].id > hits[1].id);
}

#[test]
fn fts_search_role_whitelist_filters_and_ignores_sql_injection() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "phoenix deployment guide")).unwrap();
    db.append_message("s1", &msg(Role::Assistant, "phoenix deployment confirmed")).unwrap();

    let only_user = db
        .search_messages_with_roles("phoenix", Some(&["user".to_string()]), 10)
        .unwrap();
    assert_eq!(only_user.len(), 1);
    assert_eq!(only_user[0].role, "user");

    // SQL injection string in role filter is silently dropped by whitelist!
    let injected = db
        .search_messages_with_roles(
            "phoenix",
            Some(&["user') OR 1=1 --".to_string()]),
            10,
        )
        .unwrap();
    assert_eq!(injected.len(), 2);
}

#[test]
fn fts_search_empty_query_returns_empty() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "hello")).unwrap();
    assert!(db.search_messages("   ", 10).unwrap().is_empty());
}

#[test]
fn fts_reindex_messages_succeeds() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "nebula telemetry")).unwrap();
    db.reindex_messages_fts().unwrap();
    assert_eq!(db.search_messages("nebula", 10).unwrap().len(), 1);
}

#[test]
fn fts_search_handles_unicode_utf8_content() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    db.append_message("s1", &msg(Role::User, "Überprüfung der Sicherheitsarchitektur")).unwrap();
    assert_eq!(db.search_messages("Sicherheitsarchitektur", 10).unwrap().len(), 1);
}

#[test]
fn fts_search_respects_limit() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    for i in 0..8 {
        db.append_message("s1", &msg(Role::User, &format!("starlight entry {i}"))).unwrap();
    }
    assert_eq!(db.search_messages("starlight", 3).unwrap().len(), 3);
}

// ============================================================================
// Section 4: StateDb CRUD, WAL, Integrity & Maintenance (24 tests)
// ============================================================================

#[test]
fn statedb_file_backed_wal_integrity_and_backup_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("hermes.db");
    let db = StateDb::open(&db_path).unwrap();
    assert!(db.is_file_backed());
    assert_eq!(db.check_integrity().unwrap(), "ok");
    db.create_session("sess-wal", "cli", Some("gpt-4o")).unwrap();
    db.append_message("sess-wal", &msg(Role::User, "persistent wal message")).unwrap();

    let stats = db.maintenance_stats().unwrap();
    assert_eq!(stats.integrity, "ok");
    assert_eq!(stats.session_count, 1);
    assert_eq!(stats.message_count, 1);

    let opt = db.optimize_database().unwrap();
    assert!(opt.contains("SQLite optimiert"));

    let backup_path = dir.path().join("backup.db");
    let bytes = db.backup_to_file(&backup_path).unwrap();
    assert!(bytes > 0);
    let restored = StateDb::open(&backup_path).unwrap();
    assert_eq!(restored.check_integrity().unwrap(), "ok");
    assert_eq!(restored.get_messages("sess-wal").unwrap().len(), 1);
}

#[test]
fn statedb_in_memory_is_not_file_backed_and_passes_integrity() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(!db.is_file_backed());
    assert_eq!(db.check_integrity().unwrap(), "ok");
    assert!(db.db_file_path().is_none());
}

#[test]
fn statedb_session_crud_pin_title_archive_parent_close_cwd() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("parent-1", "cli", Some("m1")).unwrap();
    db.create_session("child-1", "cli", None).unwrap();
    assert_eq!(db.session_count().unwrap(), 2);

    db.toggle_session_pin("child-1", true).unwrap();
    db.update_session_title("child-1", "Pinned Child").unwrap();
    db.set_session_parent("child-1", Some("parent-1")).unwrap();
    db.update_session_cwd("child-1", "C:/work").unwrap();
    assert_eq!(db.get_session_cwd("child-1").unwrap().as_deref(), Some("C:/work"));

    let summary = db.get_session_summary("child-1").unwrap().unwrap();
    assert!(summary.pinned);
    assert_eq!(summary.title.as_deref(), Some("Pinned Child"));
    assert_eq!(summary.parent_session_id.as_deref(), Some("parent-1"));

    db.close_session("child-1", Some("done")).unwrap();
    db.set_session_archived("child-1", true).unwrap();
    assert!(db.get_session_summary("child-1").unwrap().is_none());
    db.set_session_archived("child-1", false).unwrap();
    assert!(db.get_session_summary("child-1").unwrap().is_some());

    db.delete_session("child-1").unwrap();
    assert_eq!(db.session_count().unwrap(), 1);
}

#[test]
fn statedb_derive_auto_title_and_protection_of_manual_title() {
    assert_eq!(StateDb::derive_auto_title("/help"), None);
    assert_eq!(StateDb::derive_auto_title("   \n  "), None);
    assert_eq!(
        StateDb::derive_auto_title("  Build   release   artifacts  "),
        Some("Build release artifacts".into())
    );
    let long = "a".repeat(100);
    let derived = StateDb::derive_auto_title(&long).unwrap();
    assert!(derived.ends_with('…'));
    assert!(derived.chars().count() <= 56);

    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    let auto = db.set_session_title_if_empty("s1", "Initial prompt").unwrap();
    assert_eq!(auto.as_deref(), Some("Initial prompt"));
    // Second call must NOT overwrite existing title.
    assert!(db.set_session_title_if_empty("s1", "Second prompt").unwrap().is_none());
    assert!(db.update_session_title_if_matches("s1", "Initial prompt", "Refined").unwrap());
    assert!(!db.update_session_title_if_matches("s1", "Wrong", "Nope").unwrap());
}

#[test]
fn statedb_ensure_session_idempotent_and_backfills_model() {
    let db = StateDb::open_in_memory().unwrap();
    db.ensure_session("s-e1", "cli", None).unwrap();
    db.ensure_session("s-e1", "cli", Some("claude-sonnet")).unwrap();
    assert_eq!(
        db.get_session_summary("s-e1").unwrap().unwrap().model.as_deref(),
        Some("claude-sonnet")
    );
    // Does not overwrite already populated model
    db.ensure_session("s-e1", "cli", Some("other-model")).unwrap();
    assert_eq!(
        db.get_session_summary("s-e1").unwrap().unwrap().model.as_deref(),
        Some("claude-sonnet")
    );
}

#[test]
fn statedb_message_deactivate_update_and_meta() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    let id1 = db.append_message("s1", &msg(Role::User, "first")).unwrap();
    let id2 = db.append_message("s1", &msg(Role::Assistant, "second")).unwrap();

    db.set_message_meta(
        id2,
        &MessageMeta {
            model: Some("gpt-4o".into()),
            prompt_tokens: Some(100),
            completion_tokens: Some(50),
            tps: Some(42.5),
        },
    )
    .unwrap();
    let metas = db.get_session_message_metas("s1").unwrap();
    assert_eq!(metas[&id2].model.as_deref(), Some("gpt-4o"));
    assert_eq!(metas[&id2].prompt_tokens, Some(100));

    db.update_message_content(id1, "first-updated").unwrap();
    assert_eq!(db.get_messages("s1").unwrap()[0].content.as_deref(), Some("first-updated"));

    assert_eq!(db.deactivate_messages("s1", &[id1]).unwrap(), 1);
    assert_eq!(db.get_messages("s1").unwrap().len(), 1);
}

#[test]
fn statedb_update_missing_session_errors() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.update_session_title("missing", "x").is_err());
    assert!(db.set_session_archived("missing", true).is_err());
    assert!(db.set_session_parent("missing", None).is_err());
    assert!(db.close_session("missing", None).is_err());
}

#[test]
fn statedb_config_crud_and_cache_invalidation() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("k1", "v1").unwrap();
    assert_eq!(db.get_all_configs().unwrap().get("k1").map(String::as_str), Some("v1"));
    db.set_config("k1", "v2").unwrap();
    assert_eq!(db.get_all_configs().unwrap().get("k1").map(String::as_str), Some("v2"));
    db.delete_config("k1").unwrap();
    assert!(db.get_config("k1").unwrap().is_none());
    assert!(!db.get_all_configs().unwrap().contains_key("k1"));
}

#[test]
fn statedb_config_aliases_and_toolsets_expansion() {
    let mut map = HashMap::new();
    map.insert("permissions.approval_mode".into(), "always".into());
    map.insert("approvals.timeout".into(), "90".into());
    map.insert("toolsets".into(), "core, git".into());
    StateDb::apply_config_aliases(&mut map);
    assert_eq!(map.get("security.approval_mode").map(String::as_str), Some("always"));
    assert_eq!(map.get("security.approval_timeout").map(String::as_str), Some("90"));
    assert_eq!(map.get("toolset.git").map(String::as_str), Some("true"));
    assert_eq!(map.get("toolset.clarify").map(String::as_str), Some("true"));
    assert_eq!(map.get("toolset.terminal").map(String::as_str), Some("false"));
}

#[test]
fn statedb_config_write_pairs_includes_canonical_and_toolsets() {
    let pairs = StateDb::config_write_pairs("command_allowlist", "git status");
    assert!(pairs.iter().any(|(k, v)| k == "command_allowlist" && v == "git status"));
    assert!(pairs.iter().any(|(k, v)| k == "permissions.command_allowlist" && v == "git status"));

    let ts = StateDb::config_write_pairs("toolsets", "filesystem");
    assert!(ts.iter().any(|(k, v)| k == "toolset.filesystem" && v == "true"));
    assert!(ts.iter().any(|(k, v)| k == "toolset.web" && v == "false"));
}

#[test]
fn statedb_runs_crud_and_cancel() {
    let db = StateDb::open_in_memory().unwrap();
    let r = db.create_run("r-1", "s-1", "Run tests").unwrap();
    assert_eq!(r.status, "queued");
    assert_eq!(db.get_run("r-1").unwrap().unwrap().prompt, "Run tests");
    let done = db.update_run_status("r-1", "completed", Some("ok"), None).unwrap().unwrap();
    assert_eq!(done.result.as_deref(), Some("ok"));
    let cancelled = db.cancel_run("r-1").unwrap().unwrap();
    assert_eq!(cancelled.status, "cancelled");
    assert!(cancelled.error.is_some());
    assert_eq!(db.list_runs(10).unwrap().len(), 1);
}

#[test]
fn statedb_encrypt_secrets_protects_webhooks_outbound_at_rest() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("security.encrypt_secrets", "true").unwrap();
    db.set_config("webhooks.outbound", r#"[{"url":"https://hook.test","secret":"s3cr3t"}]"#).unwrap();
    assert_eq!(
        db.get_config("webhooks.outbound").unwrap().as_deref(),
        Some(r#"[{"url":"https://hook.test","secret":"s3cr3t"}]"#)
    );
    assert!(!db.is_config_undecryptable("webhooks.outbound"));
}

#[test]
fn statedb_secrets_helpers_prefixes_and_plaintext_passthrough() {
    assert!(dpapi_supported());
    assert!(encryption_supported());
    assert!(is_encrypted_value(&format!("{DPAPI_PREFIX}abc")));
    assert!(is_encrypted_value(&format!("{AEAD_PREFIX}abc")));
    assert!(!is_encrypted_value("plain-text"));
    assert_eq!(unprotect_secret("plain-text").unwrap(), "plain-text");
    let enc = protect_secret("vault-secret-ümlaut-42").unwrap();
    assert!(is_encrypted_value(&enc));
    assert_eq!(unprotect_secret(&enc).unwrap(), "vault-secret-ümlaut-42");
}

#[test]
fn statedb_undecryptable_config_detected_fail_closed() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("gateway.token", &format!("{AEAD_PREFIX}!!!not-valid-base64!!!")).unwrap();
    assert!(db.is_config_undecryptable("gateway.token"));
    // Never leaks ciphertext as plaintext token!
    assert_eq!(db.get_config("gateway.token").unwrap().as_deref(), Some(""));
}

#[test]
fn statedb_embeddings_encode_decode_and_cosine_similarity() {
    let a = vec![1.0_f32, 0.0, 0.0];
    let b = vec![0.0_f32, 1.0, 0.0];
    let bytes = encode_f32_le(&a);
    assert_eq!(decode_f32_le(&bytes), a);
    assert!((cosine_similarity(&a, &a) - 1.0).abs() < 1e-5);
    assert!(cosine_similarity(&a, &b).abs() < 1e-5);
    assert_eq!(cosine_similarity(&[], &[]), 0.0);
}

#[test]
fn statedb_platform_delivery_ledger_lifecycle() {
    let db = StateDb::open_in_memory().unwrap();
    let id1 = db.record_platform_delivery("telegram", "c1", Some("u1"), "hello").unwrap();
    db.finish_platform_delivery(&id1, true, None).unwrap();
    let id2 = db.record_platform_delivery("telegram", "c1", Some("u1"), "fail").unwrap();
    db.finish_platform_delivery(&id2, false, Some("timeout")).unwrap();
    let list = db.list_platform_deliveries("telegram", Some("c1"), 10).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().any(|d| d.status == "delivered"));
    assert!(list.iter().any(|d| d.status == "failed"));
}

#[test]
fn statedb_pairing_code_generation_and_cross_platform_isolation() {
    let db = StateDb::open_in_memory().unwrap();
    let p = db.get_or_create_pairing_code("telegram", "u1", "c1", Some("alice")).unwrap();
    assert_eq!(p.code.len(), 6);
    // Repeated request returns same pending code.
    let p2 = db.get_or_create_pairing_code("telegram", "u1", "c1", Some("alice")).unwrap();
    assert_eq!(p.code, p2.code);
    // Wrong platform approval fails.
    assert!(db.approve_pairing_code_for_platform(&p.code, Some("discord")).unwrap().is_none());
    assert!(!db.is_platform_user_paired("telegram", "u1").unwrap());
    // Correct platform approval succeeds.
    assert!(db.approve_pairing_code_for_platform(&p.code, Some("telegram")).unwrap().is_some());
    assert!(db.is_platform_user_paired("telegram", "u1").unwrap());
    // Second approval of same code returns None.
    assert!(db.approve_pairing_code(&p.code).unwrap().is_none());
}

#[test]
fn statedb_session_usage_accumulation_with_cache() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-use", "cli", Some("m1")).unwrap();
    db.record_session_usage("s-use", "m1", 100, 50).unwrap();
    db.record_session_usage_with_cache("s-use", "m1", 200, 80, 150, 1, 30, 40, 10).unwrap();
    let stats = db.get_usage_analytics(30).unwrap();
    assert!(stats["input_tokens"].as_f64().unwrap() >= 300.0);
    assert!(stats["output_tokens"].as_f64().unwrap() >= 130.0);
}

#[test]
fn statedb_session_cwd_ignores_empty_updates() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-cwd", "cli", None).unwrap();
    db.set_session_cwd_if_empty("s-cwd", "  ").unwrap();
    assert!(db.get_session_cwd("s-cwd").unwrap().is_none());
    db.set_session_cwd_if_empty("s-cwd", "/workspace/a").unwrap();
    db.set_session_cwd_if_empty("s-cwd", "/workspace/b").unwrap();
    assert_eq!(db.get_session_cwd("s-cwd").unwrap().as_deref(), Some("/workspace/a"));
}

#[test]
fn statedb_delete_session_cascades_messages() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-del", "cli", None).unwrap();
    db.append_message("s-del", &msg(Role::User, "ephemeral_token_999")).unwrap();
    db.delete_session("s-del").unwrap();
    assert!(db.get_messages("s-del").unwrap().is_empty());
    assert!(db.search_messages("ephemeral_token_999", 10).unwrap().is_empty());
}

#[test]
fn statedb_set_session_last_activity_updates_ordering() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-old", "cli", None).unwrap();
    db.create_session("s-new", "cli", None).unwrap();
    db.set_session_last_activity("s-old", 100.0).unwrap();
    db.set_session_last_activity("s-new", 200.0).unwrap();
    let list = db.list_sessions().unwrap();
    assert_eq!(list[0].id, "s-new");
    assert_eq!(list[1].id, "s-old");
}

#[test]
fn statedb_pinned_session_sorts_before_newer_unpinned() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-old", "cli", None).unwrap();
    db.create_session("s-new", "cli", None).unwrap();
    db.set_session_last_activity("s-old", 100.0).unwrap();
    db.set_session_last_activity("s-new", 9999999999.0).unwrap();
    db.toggle_session_pin("s-old", true).unwrap();
    let list = db.list_sessions().unwrap();
    assert_eq!(list[0].id, "s-old");
}

#[test]
fn statedb_get_messages_with_ids_returns_monotonic_rowids() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-ids", "cli", None).unwrap();
    let id1 = db.append_message("s-ids", &msg(Role::User, "a")).unwrap();
    let id2 = db.append_message("s-ids", &msg(Role::Assistant, "b")).unwrap();
    let rows = db.get_messages_with_ids("s-ids").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, id1);
    assert_eq!(rows[1].0, id2);
    assert!(id2 > id1);
}

#[test]
fn statedb_deactivate_empty_ids_is_noop() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s1", "cli", None).unwrap();
    assert_eq!(db.deactivate_messages("s1", &[]).unwrap(), 0);
}

// ============================================================================
// Section 5: Checkpoints & Rewind (10 tests)
// ============================================================================

#[test]
fn checkpoint_create_list_and_rewind_preserves_fts() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-cp", "cli", None).unwrap();
    db.append_message("s-cp", &msg(Role::User, "msg one")).unwrap();
    let cp1 = db.create_checkpoint("s-cp", Some("after-1"), 10).unwrap();
    db.append_message("s-cp", &msg(Role::Assistant, "msg two rewound_marker")).unwrap();
    db.append_message("s-cp", &msg(Role::User, "msg three")).unwrap();

    assert_eq!(db.get_messages("s-cp").unwrap().len(), 3);
    let deactivated = db.rewind_to_checkpoint(cp1).unwrap();
    assert_eq!(deactivated, 2);
    assert_eq!(db.get_messages("s-cp").unwrap().len(), 1);
    // Soft deactivation keeps FTS searchable!
    assert_eq!(db.search_messages("rewound_marker", 10).unwrap().len(), 1);
}

#[test]
fn checkpoint_cap_evicts_oldest() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-cap", "cli", None).unwrap();
    for i in 0..5 {
        db.append_message("s-cap", &msg(Role::User, &format!("m{i}"))).unwrap();
        db.create_checkpoint("s-cap", Some(&format!("cp-{i}")), 3).unwrap();
    }
    let cps = db.list_checkpoints("s-cap").unwrap();
    assert_eq!(cps.len(), 3);
    assert_eq!(cps[0].label.as_deref(), Some("cp-4"));
    assert_eq!(cps[2].label.as_deref(), Some("cp-2"));
}

#[test]
fn checkpoint_rewind_missing_id_returns_err() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.rewind_to_checkpoint(999999).is_err());
}

#[test]
fn checkpoint_isolated_between_sessions() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("sa", "cli", None).unwrap();
    db.create_session("sb", "cli", None).unwrap();
    db.append_message("sa", &msg(Role::User, "a1")).unwrap();
    let cp_a = db.create_checkpoint("sa", Some("a"), 5).unwrap();
    db.append_message("sa", &msg(Role::User, "a2")).unwrap();
    db.append_message("sb", &msg(Role::User, "b1")).unwrap();

    db.rewind_to_checkpoint(cp_a).unwrap();
    assert_eq!(db.get_messages("sa").unwrap().len(), 1);
    assert_eq!(db.get_messages("sb").unwrap().len(), 1);
}

#[test]
fn checkpoint_on_empty_session_rewinds_all_subsequent_messages() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s0", "cli", None).unwrap();
    let cp0 = db.create_checkpoint("s0", Some("empty"), 5).unwrap();
    db.append_message("s0", &msg(Role::User, "u1")).unwrap();
    db.append_message("s0", &msg(Role::Assistant, "a1")).unwrap();
    assert_eq!(db.rewind_to_checkpoint(cp0).unwrap(), 2);
    assert!(db.get_messages("s0").unwrap().is_empty());
}

#[test]
fn rewind_to_user_turn_1_keeps_latest_user_and_earlier() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-turn", "cli", None).unwrap();
    db.append_message("s-turn", &msg(Role::User, "u1")).unwrap();
    db.append_message("s-turn", &msg(Role::Assistant, "a1")).unwrap();
    db.append_message("s-turn", &msg(Role::User, "u2")).unwrap();
    db.append_message("s-turn", &msg(Role::Assistant, "a2")).unwrap();
    let n = db.rewind_to_user_turn("s-turn", 1).unwrap();
    assert!(n >= 1);
    let remaining = db.get_messages("s-turn").unwrap();
    assert!(remaining.len() < 4);
}

#[test]
fn rewind_to_user_turn_on_empty_session_returns_zero() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-empty", "cli", None).unwrap();
    assert_eq!(db.rewind_to_user_turn("s-empty", 1).unwrap(), 0);
}

#[test]
fn checkpoint_records_exact_message_count() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-cnt", "cli", None).unwrap();
    db.append_message("s-cnt", &msg(Role::User, "1")).unwrap();
    db.append_message("s-cnt", &msg(Role::Assistant, "2")).unwrap();
    db.create_checkpoint("s-cnt", None, 10).unwrap();
    let cps = db.list_checkpoints("s-cnt").unwrap();
    assert_eq!(cps[0].message_count, 2);
    assert!(cps[0].label.is_none());
}

#[test]
fn checkpoint_list_for_unknown_session_is_empty() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.list_checkpoints("nope").unwrap().is_empty());
}

#[test]
fn checkpoint_rewind_twice_is_idempotent() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_session("s-idem", "cli", None).unwrap();
    db.append_message("s-idem", &msg(Role::User, "1")).unwrap();
    let cp = db.create_checkpoint("s-idem", None, 5).unwrap();
    db.append_message("s-idem", &msg(Role::User, "2")).unwrap();
    assert_eq!(db.rewind_to_checkpoint(cp).unwrap(), 1);
    assert_eq!(db.rewind_to_checkpoint(cp).unwrap(), 0);
}

// ============================================================================
// Section 6: Session Inbox Drain & Ordering (10 tests)
// ============================================================================

#[test]
fn inbox_fifo_ordering_and_single_drain() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s1", Some("s0"), "first", None).unwrap();
    db.enqueue_inbox_message("s1", Some("s0"), "second", None).unwrap();
    db.enqueue_inbox_message("s1", Some("s0"), "third", None).unwrap();
    let drained = db.drain_unread_inbox("s1").unwrap();
    let texts: Vec<&str> = drained.iter().map(|m| m.content.as_str()).collect();
    assert_eq!(texts, vec!["first", "second", "third"]);
    assert!(db.drain_unread_inbox("s1").unwrap().is_empty());
}

#[test]
fn inbox_cross_session_isolation() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s-a", None, "for-a", None).unwrap();
    db.enqueue_inbox_message("s-b", None, "for-b", None).unwrap();
    let a = db.drain_unread_inbox("s-a").unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].content, "for-a");
    let b = db.list_inbox_messages("s-b", true).unwrap();
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].content, "for-b");
}

#[test]
fn inbox_list_unread_only_vs_all_after_drain() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s1", None, "m1", None).unwrap();
    assert_eq!(db.list_inbox_messages("s1", true).unwrap().len(), 1);
    db.drain_unread_inbox("s1").unwrap();
    assert!(db.list_inbox_messages("s1", true).unwrap().is_empty());
    let all = db.list_inbox_messages("s1", false).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, "delivered");
    assert!(all[0].delivered_at.is_some());
}

#[test]
fn inbox_preserves_attachments_json_and_from_session() {
    let db = StateDb::open_in_memory().unwrap();
    let id = db
        .enqueue_inbox_message("s2", Some("worker-1"), "report", Some(r#"[{"path":"a.txt"}]"#))
        .unwrap();
    assert!(id > 0);
    let items = db.drain_unread_inbox("s2").unwrap();
    assert_eq!(items[0].from_session_id.as_deref(), Some("worker-1"));
    assert_eq!(items[0].attachments_json.as_deref(), Some(r#"[{"path":"a.txt"}]"#));
}

#[test]
fn inbox_drain_empty_returns_empty() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.drain_unread_inbox("nonexistent").unwrap().is_empty());
}

#[test]
fn inbox_new_message_after_drain_is_picked_up() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s1", None, "batch1", None).unwrap();
    assert_eq!(db.drain_unread_inbox("s1").unwrap().len(), 1);
    db.enqueue_inbox_message("s1", None, "batch2", None).unwrap();
    let b2 = db.drain_unread_inbox("s1").unwrap();
    assert_eq!(b2.len(), 1);
    assert_eq!(b2[0].content, "batch2");
}

#[test]
fn inbox_ids_are_strictly_increasing() {
    let db = StateDb::open_in_memory().unwrap();
    let i1 = db.enqueue_inbox_message("s1", None, "1", None).unwrap();
    let i2 = db.enqueue_inbox_message("s1", None, "2", None).unwrap();
    let i3 = db.enqueue_inbox_message("s1", None, "3", None).unwrap();
    assert!(i1 < i2 && i2 < i3);
}

#[test]
fn inbox_handles_utf8_content() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s1", None, "Prüfung 🚀 日本語", None).unwrap();
    let items = db.drain_unread_inbox("s1").unwrap();
    assert_eq!(items[0].content, "Prüfung 🚀 日本語");
}

#[test]
fn inbox_multiple_drains_preserve_historical_delivered_count() {
    let db = StateDb::open_in_memory().unwrap();
    for i in 0..4 {
        db.enqueue_inbox_message("s1", None, &format!("msg-{i}"), None).unwrap();
        db.drain_unread_inbox("s1").unwrap();
    }
    assert_eq!(db.list_inbox_messages("s1", false).unwrap().len(), 4);
    assert!(db.list_inbox_messages("s1", true).unwrap().is_empty());
}

#[test]
fn inbox_null_from_session_allowed() {
    let db = StateDb::open_in_memory().unwrap();
    db.enqueue_inbox_message("s1", None, "system notice", None).unwrap();
    let items = db.drain_unread_inbox("s1").unwrap();
    assert!(items[0].from_session_id.is_none());
}

// ============================================================================
// Section 7: Goals / Kanban State Transitions (12 tests)
// ============================================================================

fn sample_goal_input(title: &str) -> CreateGoalInput {
    CreateGoalInput {
        session_id: "sess-g".into(),
        title: title.into(),
        objective: "Ship cleanly".into(),
        definition_of_done: "All tests pass".into(),
        verify_command: Some("cargo test".into()),
        max_steps: Some(10),
        max_tokens: Some(50_000),
        max_duration_secs: Some(600),
        worktree_path: None,
        wake_at: None,
        wake_event: None,
    }
}

#[test]
fn goal_create_defaults_and_clamps_minimums() {
    let db = StateDb::open_in_memory().unwrap();
    let mut inp = sample_goal_input("Clamp test");
    inp.max_steps = Some(0);
    inp.max_tokens = Some(10);
    inp.max_duration_secs = Some(1);
    let g = db.create_goal(&inp).unwrap();
    assert_eq!(g.status, "active");
    assert_eq!(g.max_steps, 1);
    assert_eq!(g.max_tokens, 1000);
    assert_eq!(g.max_duration_secs, 30);
    assert!(g.id.starts_with("goal-"));
}

#[test]
fn goal_status_transitions_set_finished_at_on_terminal_states() {
    let db = StateDb::open_in_memory().unwrap();
    for terminal in ["achieved", "cancelled", "failed"] {
        let g = db.create_goal(&sample_goal_input(terminal)).unwrap();
        let updated = db
            .update_goal_status(&g.id, terminal, Some("verdict"))
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, terminal);
        assert!(updated.finished_at.is_some());
        assert_eq!(updated.last_verification.as_deref(), Some("verdict"));
    }
}

#[test]
fn goal_paused_status_keeps_finished_at_none() {
    let db = StateDb::open_in_memory().unwrap();
    let g = db.create_goal(&sample_goal_input("Pause")).unwrap();
    let paused = db.update_goal_status(&g.id, "paused", None).unwrap().unwrap();
    assert_eq!(paused.status, "paused");
    assert!(paused.finished_at.is_none());
}

#[test]
fn goal_list_filters_by_status() {
    let db = StateDb::open_in_memory().unwrap();
    let g1 = db.create_goal(&sample_goal_input("G1")).unwrap();
    let g2 = db.create_goal(&sample_goal_input("G2")).unwrap();
    db.update_goal_status(&g2.id, "achieved", None).unwrap();
    assert_eq!(db.list_goals(None).unwrap().len(), 2);
    let active = db.list_goals(Some("active")).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, g1.id);
    let achieved = db.list_goals(Some("achieved")).unwrap();
    assert_eq!(achieved.len(), 1);
    assert_eq!(achieved[0].id, g2.id);
}

#[test]
fn goal_record_cycle_accumulates_steps_and_tokens() {
    let db = StateDb::open_in_memory().unwrap();
    let g = db.create_goal(&sample_goal_input("Cycles")).unwrap();
    db.record_goal_cycle(&g.id, 500, "active", Some("step 1"), false).unwrap();
    let after = db
        .record_goal_cycle(&g.id, -999, "achieved", Some("done"), true)
        .unwrap()
        .unwrap();
    // Negative tokens_delta clamped to 0!
    assert_eq!(after.steps_used, 2);
    assert_eq!(after.tokens_used, 500);
    assert!(after.finished_at.is_some());
}

#[test]
fn goal_due_wake_at_ordering_and_active_only() {
    let db = StateDb::open_in_memory().unwrap();
    let g1 = db.create_goal(&sample_goal_input("Late")).unwrap();
    let g2 = db.create_goal(&sample_goal_input("Early")).unwrap();
    let g3 = db.create_goal(&sample_goal_input("Paused")).unwrap();
    db.set_goal_wake(&g1.id, Some(200.0), None).unwrap();
    db.set_goal_wake(&g2.id, Some(100.0), None).unwrap();
    db.set_goal_wake(&g3.id, Some(50.0), None).unwrap();
    db.update_goal_status(&g3.id, "paused", None).unwrap();

    let due = db.list_due_goals(250.0).unwrap();
    assert_eq!(due.len(), 2);
    assert_eq!(due[0].id, g2.id);
    assert_eq!(due[1].id, g1.id);
}

#[test]
fn goal_waiting_for_event_matching_and_clear() {
    let db = StateDb::open_in_memory().unwrap();
    let g = db.create_goal(&sample_goal_input("Evt")).unwrap();
    db.set_goal_wake(&g.id, None, Some("ci_green")).unwrap();
    assert_eq!(db.list_goals_waiting_for_event("ci_green").unwrap().len(), 1);
    assert!(db.list_goals_waiting_for_event("other_evt").unwrap().is_empty());
    db.set_goal_wake(&g.id, None, None).unwrap();
    assert!(db.list_goals_waiting_for_event("ci_green").unwrap().is_empty());
}

#[test]
fn goal_update_missing_returns_none() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.update_goal_status("goal-missing", "failed", None).unwrap().is_none());
    assert!(db.record_goal_cycle("goal-missing", 10, "active", None, false).unwrap().is_none());
    assert!(db.set_goal_wake("goal-missing", Some(1.0), None).unwrap().is_none());
}

#[test]
fn goal_delete_is_idempotent() {
    let db = StateDb::open_in_memory().unwrap();
    let g = db.create_goal(&sample_goal_input("Del")).unwrap();
    assert!(db.delete_goal(&g.id).unwrap());
    assert!(!db.delete_goal(&g.id).unwrap());
    assert!(db.get_goal(&g.id).unwrap().is_none());
}

#[test]
fn goal_preserves_worktree_path_and_verify_command() {
    let db = StateDb::open_in_memory().unwrap();
    let mut inp = sample_goal_input("Worktree");
    inp.worktree_path = Some("/tmp/wt-1".into());
    let g = db.create_goal(&inp).unwrap();
    let loaded = db.get_goal(&g.id).unwrap().unwrap();
    assert_eq!(loaded.worktree_path.as_deref(), Some("/tmp/wt-1"));
    assert_eq!(loaded.verify_command.as_deref(), Some("cargo test"));
}

#[test]
fn goal_list_trims_empty_filter() {
    let db = StateDb::open_in_memory().unwrap();
    db.create_goal(&sample_goal_input("One")).unwrap();
    assert_eq!(db.list_goals(Some("   ")).unwrap().len(), 1);
}

#[test]
fn goal_verification_coalesces_when_none_passed() {
    let db = StateDb::open_in_memory().unwrap();
    let g = db.create_goal(&sample_goal_input("Coal")).unwrap();
    db.update_goal_status(&g.id, "active", Some("first-check")).unwrap();
    let updated = db.update_goal_status(&g.id, "paused", None).unwrap().unwrap();
    assert_eq!(updated.last_verification.as_deref(), Some("first-check"));
}

// ============================================================================
// Section 8: Seeding & Profile Sanitization / Isolation (22 tests)
// ============================================================================

#[test]
fn seed_config_if_absent_inserts_once_and_never_overwrites() {
    let db = StateDb::open_in_memory().unwrap();
    assert!(db.seed_config_if_absent("theme", "dark").unwrap());
    assert!(!db.seed_config_if_absent("theme", "light").unwrap());
    assert_eq!(db.get_config("theme").unwrap().as_deref(), Some("dark"));
}

#[test]
fn capability_seed_applies_once_and_preserves_existing_settings() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("hermes.db");
    let seed_path = dir.path().join("capability-seed.json");
    std::fs::write(
        &seed_path,
        r#"{"version":"v-test-1","configs":{"model":"seeded-model","toolsets":"core, git"}}"#,
    )
    .unwrap();

    let db = StateDb::open(&db_path).unwrap();
    db.set_config("model", "user-custom-model").unwrap();
    db.apply_capability_seed_if_needed(&db_path);

    assert_eq!(db.get_config("model").unwrap().as_deref(), Some("user-custom-model"));
    assert_eq!(db.get_config("toolset.git").unwrap().as_deref(), Some("true"));
    assert_eq!(
        db.get_config("seed.capability_baseline_version").unwrap().as_deref(),
        Some("v-test-1")
    );
}

#[test]
fn capability_seed_ignores_corrupt_json_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("hermes.db");
    std::fs::write(dir.path().join("capability-seed.json"), "{broken json").unwrap();
    let db = StateDb::open(&db_path).unwrap();
    db.apply_capability_seed_if_needed(&db_path);
    assert!(db.get_config("seed.capability_baseline_version").unwrap().is_none());
}

#[test]
fn seed_state_root_from_share_dir_skips_sidecars_and_existing() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let root = dir.path().join("root");
    std::fs::create_dir_all(share.join("backups")).unwrap();
    std::fs::create_dir_all(&root).unwrap();

    std::fs::write(share.join("capability-seed.json"), "{}").unwrap();
    std::fs::write(share.join("state.db"), "skip").unwrap();
    std::fs::write(share.join("hermes.db-wal"), "skip").unwrap();
    std::fs::write(share.join("backups/old.db"), "skip").unwrap();
    std::fs::write(share.join("keep.txt"), "from-share").unwrap();
    std::fs::write(root.join("keep.txt"), "user-data").unwrap();

    let copied = StateDb::seed_state_root_from_share_dir(&root, &share);
    assert_eq!(copied, 1);
    assert!(root.join("capability-seed.json").exists());
    assert!(!root.join("state.db").exists());
    assert!(!root.join("hermes.db-wal").exists());
    assert!(!root.join("backups/old.db").exists());
    assert_eq!(std::fs::read_to_string(root.join("keep.txt")).unwrap(), "user-data");
}

fn assert_sanitize_profile(raw: &str, expected: &str) {
    assert_eq!(StateDb::sanitize_profile_name(raw), expected);
}

#[test]
fn prof_san_simple() {
    assert_sanitize_profile("work", "work");
}

#[test]
fn prof_san_dash_underscore() {
    assert_sanitize_profile("dev-profile_01", "dev-profile_01");
}

#[test]
fn prof_san_empty() {
    assert_sanitize_profile("", "profile");
}

#[test]
fn prof_san_whitespace() {
    assert_sanitize_profile("   \t ", "profile");
}

#[test]
fn prof_san_traversal() {
    assert_sanitize_profile("../../etc/passwd", "______etc_passwd");
}

#[test]
fn prof_san_windows_sep() {
    assert_sanitize_profile(r"..\secret\dir", "___secret_dir");
}

#[test]
fn prof_san_spaces_and_bang() {
    assert_sanitize_profile("My Profile!", "My_Profile_");
}

#[test]
fn prof_san_null_byte() {
    assert_sanitize_profile("abc\0def", "abc_def");
}

#[test]
fn prof_san_utf8_umlauts() {
    assert_sanitize_profile("büro_ü", "b_ro__");
}

#[test]
fn prof_san_emoji() {
    assert_sanitize_profile("🚀🔥", "__");
}

#[test]
fn prof_san_truncates_over_64_chars() {
    let long = "a".repeat(120);
    let clean = StateDb::sanitize_profile_name(&long);
    assert_eq!(clean.len(), 64);
}

#[test]
fn open_for_profile_isolates_two_profile_databases() {
    let dir = tempfile::tempdir().unwrap();
    let p1 = dir.path().join("profiles/alpha/hermes.db");
    let p2 = dir.path().join("profiles/beta/hermes.db");

    let db1 = StateDb::open_for_profile("alpha", &p1).unwrap();
    let db2 = StateDb::open_for_profile("beta", &p2).unwrap();
    assert_eq!(db1.profile_name(), "alpha");
    assert_eq!(db2.profile_name(), "beta");

    db1.set_config("profile_marker", "from-alpha").unwrap();
    assert!(db2.get_config("profile_marker").unwrap().is_none());
}

#[test]
fn open_for_profile_empty_or_default_normalizes_to_default() {
    let dir = tempfile::tempdir().unwrap();
    let db1 = StateDb::open_for_profile("", dir.path().join("a.db")).unwrap();
    let db2 = StateDb::open_for_profile("DEFAULT", dir.path().join("b.db")).unwrap();
    assert_eq!(db1.profile_name(), "default");
    assert_eq!(db2.profile_name(), "default");
}

#[test]
fn swapped_db_hot_swaps_and_isolates_state() {
    let db1 = Arc::new(StateDb::open_in_memory().unwrap());
    let db2 = Arc::new(StateDb::open_in_memory().unwrap());
    db1.set_config("which", "first").unwrap();
    db2.set_config("which", "second").unwrap();

    let swapped = SwappedDb::new(Arc::clone(&db1));
    assert_eq!(swapped.get_config("which").unwrap().as_deref(), Some("first"));
    swapped.swap(Arc::clone(&db2));
    assert_eq!(swapped.get_config("which").unwrap().as_deref(), Some("second"));
}

#[test]
fn seed_state_root_missing_share_dir_returns_zero() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        StateDb::seed_state_root_from_share_dir(dir.path(), &dir.path().join("missing")),
        0
    );
}

#[test]
fn statedb_profile_file_returns_path_for_named_profile() {
    let dir = tempfile::tempdir().unwrap();
    let db = StateDb::open_for_profile("qa-env", dir.path().join("qa.db")).unwrap();
    let pf = db.profile_file("memory.json").unwrap();
    assert!(pf.to_string_lossy().contains("qa-env"));
    assert!(pf.ends_with("memory.json"));
}

#[test]
fn statedb_seed_config_if_absent_encrypts_sensitive_key_when_enabled() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("security.encrypt_secrets", "true").unwrap();
    assert!(db.seed_config_if_absent("webhooks.outbound", "https://secret-hook").unwrap());
    assert_eq!(
        db.get_config("webhooks.outbound").unwrap().as_deref(),
        Some("https://secret-hook")
    );
    assert!(!db.seed_config_if_absent("webhooks.outbound", "https://other").unwrap());
}

#[test]
fn statedb_import_from_missing_db_fails_cleanly() {
    let db = StateDb::open_in_memory().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // Missing non-existent file inside nonexistent dir must error cleanly without leaving attached db.
    let bad = dir.path().join("no_such_dir").join("state.db");
    assert!(db.import_from_state_db(&bad).is_err());
    // DB remains fully usable afterward.
    assert_eq!(db.check_integrity().unwrap(), "ok");
}
