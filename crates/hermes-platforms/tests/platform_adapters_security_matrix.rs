//! Comprehensive security & behavior test matrix for `hermes-platforms` across all 16 adapters.
//! Isolated (in-memory StateDb, zero process-wide env mutations, zero dummy assertions).

use std::collections::HashMap;
use std::sync::Arc;

use hermes_platforms::bluebubbles::BlueBubblesAdapter;
use hermes_platforms::discord::DiscordAdapter;
use hermes_platforms::email::{
    EmailConfig, extract_canonical_email_addr, validate_no_header_crlf,
};
use hermes_platforms::google_chat::GoogleChatAdapter;
use hermes_platforms::irc::IrcAdapter;
use hermes_platforms::line::LineAdapter;
use hermes_platforms::matrix::MatrixAdapter;
use hermes_platforms::mattermost::MattermostAdapter;
use hermes_platforms::ntfy::NtfyAdapter;
use hermes_platforms::signal::SignalAdapter;
use hermes_platforms::simplex::SimplexAdapter;
use hermes_platforms::slack::{SlackAdapter, SlackIngress};
use hermes_platforms::teams::TeamsAdapter;
use hermes_platforms::telegram::TelegramAdapter;
use hermes_platforms::whatsapp::WhatsAppAdapter;
use hermes_platforms::whatsapp_cloud::WhatsAppCloudAdapter;
use hermes_platforms::{
    PlatformMessage, canonicalize_messaging_address, chunk_message, config_bool,
    configured_allowlist_entries, constant_time_eq, is_platform_sender_authorized,
};
use hermes_state::StateDb;
use serde_json::json;

// ============================================================================
// Section 1: UTF-8 multi-byte safety & canonicalization (40 tests)
// ============================================================================

macro_rules! canon_tests {
    ($($name:ident => $input:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(canonicalize_messaging_address($input), $expected);
            }
        )*
    };
}

canon_tests! {
    canon_utf8_umlauts_8 => "ääääääää", "ääääääää";
    canon_utf8_umlauts_1 => "ä", "ä";
    canon_utf8_umlauts_2 => "ää", "ää";
    canon_utf8_umlauts_3 => "äää", "äää";
    canon_utf8_umlauts_4 => "ääää", "ääää";
    canon_utf8_umlauts_5 => "äääää", "äääää";
    canon_utf8_umlauts_6 => "ääääää", "ääääää";
    canon_utf8_umlauts_7 => "äääääää", "äääääää";
    canon_utf8_mixed_german => "öüäßÖÜÄ", "öüäßÖÜÄ";
    canon_utf8_emoji_single => "🚀", "🚀";
    canon_utf8_emoji_multi => "🚀🔥💻🎉✨", "🚀🔥💻🎉✨";
    canon_utf8_emoji_zwj_family => "👨‍👩‍👧‍👦", "👨‍👩‍👧‍👦";
    canon_utf8_cjk => "中文用户标识符测试", "中文用户标识符测试";
    canon_utf8_japanese => "日本語ユーザー名テスト", "日本語ユーザー名テスト";
    canon_utf8_korean => "한국어사용자아이디", "한국어사용자아이디";
    canon_utf8_cyrillic => "пользователь_тест", "пользователь_тест";
    canon_utf8_arabic => "مستخدم_اختبار", "مستخدم_اختبار";
    canon_utf8_combining_marks => "e\u{0301}a\u{0308}o\u{0308}u\u{0308}", "e\u{0301}a\u{0308}o\u{0308}u\u{0308}";
    canon_utf8_ascii_prefix_plus_umlaut => "wääääääääääää", "wääääääääääää";
    canon_utf8_signal_prefix_plus_umlaut => "signal:ääääääää", "ääääääää";
    canon_utf8_whatsapp_prefix_plus_emoji => "whatsapp:🚀🔥🎉", "🚀🔥🎉";
    canon_utf8_imessage_semi_utf8 => "iMessage;-;äää@example.com", "äää@example.com";
    canon_prefix_whatsapp_upper => "WHATSAPP:+49 170 1234567", "+491701234567";
    canon_prefix_whatsapp_cloud => "whatsapp_cloud:491701234567", "+491701234567";
    canon_prefix_signal_mixed => "SiGnAl:+1 (555) 123-4567", "+15551234567";
    canon_prefix_bluebubbles => "bluebubbles:+49-151-999888", "+49151999888";
    canon_prefix_imessage => "iMessage:Alice@iCloud.COM", "alice@icloud.com";
    canon_prefix_tel => "tel:+44 20 7946 0958", "+442079460958";
    canon_prefix_nested => "whatsapp:tel:+49 170 555666", "+49170555666";
    canon_imessage_semicolon_phone => "iMessage;-;+49 170 111-222", "+49170111222";
    canon_wa_jid_s_whatsapp_net => "491701234567@s.whatsapp.net", "+491701234567";
    canon_wa_jid_with_device => "491701234567:12@s.whatsapp.net", "+491701234567";
    canon_wa_jid_c_us => "491701234567@c.us", "+491701234567";
    canon_wa_jid_lid => "1234567890:3@lid", "1234567890@lid";
    canon_signal_uuid_upper => "A1B2C3D4-E5F6-7890-ABCD-1234567890AB", "a1b2c3d4-e5f6-7890-abcd-1234567890ab";
    canon_email_lowercase => "Alice.Smith@Example.ORG", "alice.smith@example.org";
    canon_device_suffix_phone => "+491701234567:42", "+491701234567";
    canon_short_digits_not_phone => "12345", "12345";
    canon_empty_whitespace => "   ", "";
    canon_non_digit_colon_preserved => "user:alpha", "user:alpha";
}

// ============================================================================
// Section 2: UTF-8 multi-byte sender IDs across all 16 platforms (32 tests)
// ============================================================================

macro_rules! utf8_platform_auth_tests {
    ($($reject_name:ident, $allow_name:ident => $platform:expr;)*) => {
        $(
            #[test]
            fn $reject_name() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config(&format!("messaging.{}.allowlist", $platform), "allowed_ascii_user")
                    .unwrap();
                assert!(!is_platform_sender_authorized(
                    &db,
                    $platform,
                    "ääääääää",
                    Some("🚀🔥🎉")
                ));
                assert!(!is_platform_sender_authorized(
                    &db,
                    $platform,
                    "中文用户标识符",
                    Some("ääääääää")
                ));
                assert!(!is_platform_sender_authorized(
                    &db,
                    $platform,
                    "🚀🔥💻🎉✨",
                    None
                ));
            }

            #[test]
            fn $allow_name() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config(&format!("messaging.{}.allowlist", $platform), "ääääääää")
                    .unwrap();
                assert!(is_platform_sender_authorized(
                    &db,
                    $platform,
                    "ääääääää",
                    None
                ));
            }
        )*
    };
}

utf8_platform_auth_tests! {
    utf8_auth_reject_telegram, utf8_auth_allow_telegram => "telegram";
    utf8_auth_reject_discord, utf8_auth_allow_discord => "discord";
    utf8_auth_reject_slack, utf8_auth_allow_slack => "slack";
    utf8_auth_reject_matrix, utf8_auth_allow_matrix => "matrix";
    utf8_auth_reject_signal, utf8_auth_allow_signal => "signal";
    utf8_auth_reject_email, utf8_auth_allow_email => "email";
    utf8_auth_reject_whatsapp, utf8_auth_allow_whatsapp => "whatsapp";
    utf8_auth_reject_whatsapp_cloud, utf8_auth_allow_whatsapp_cloud => "whatsapp_cloud";
    utf8_auth_reject_teams, utf8_auth_allow_teams => "teams";
    utf8_auth_reject_google_chat, utf8_auth_allow_google_chat => "google_chat";
    utf8_auth_reject_irc, utf8_auth_allow_irc => "irc";
    utf8_auth_reject_line, utf8_auth_allow_line => "line";
    utf8_auth_reject_mattermost, utf8_auth_allow_mattermost => "mattermost";
    utf8_auth_reject_ntfy, utf8_auth_allow_ntfy => "ntfy";
    utf8_auth_reject_bluebubbles, utf8_auth_allow_bluebubbles => "bluebubbles";
    utf8_auth_reject_simplex, utf8_auth_allow_simplex => "simplex";
}

// ============================================================================
// Section 3: Slack signature, timestamp overflow & replay window (32 tests)
// ============================================================================

fn slack_adapter() -> SlackAdapter {
    SlackAdapter::new("xoxb-test-token", "test-signing-secret-123", None)
}

#[test]
fn slack_timestamp_i64_min_never_panics_and_rejects() {
    let ad = slack_adapter();
    let ts = i64::MIN.to_string();
    let body = br#"{"type":"url_verification","challenge":"abc"}"#;
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_i64_max_never_panics_and_rejects() {
    let ad = slack_adapter();
    let ts = i64::MAX.to_string();
    let body = br#"{"type":"url_verification","challenge":"abc"}"#;
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_i64_min_plus_one_rejects() {
    let ad = slack_adapter();
    let ts = (i64::MIN + 1).to_string();
    let body = b"{}";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_i64_max_minus_one_rejects() {
    let ad = slack_adapter();
    let ts = (i64::MAX - 1).to_string();
    let body = b"{}";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_now_exact_accepts() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_minus_299_accepts() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() - 299).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_plus_299_accepts() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() + 299).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_minus_300_accepts() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() - 300).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_plus_300_accepts() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() + 300).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_minus_301_rejects() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() - 301).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_boundary_plus_301_rejects() {
    let ad = slack_adapter();
    let ts = (chrono::Utc::now().timestamp() + 301).to_string();
    let body = b"hello=world";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(!ad.verify_signature(&ts, &sig, body));
}

#[test]
fn slack_timestamp_zero_rejects() {
    let ad = slack_adapter();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", "0", b"{}");
    assert!(!ad.verify_signature("0", &sig, b"{}"));
}

#[test]
fn slack_timestamp_negative_rejects() {
    let ad = slack_adapter();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", "-42", b"{}");
    assert!(!ad.verify_signature("-42", &sig, b"{}"));
}

#[test]
fn slack_timestamp_non_numeric_rejects() {
    let ad = slack_adapter();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", "not-a-ts", b"{}");
    assert!(!ad.verify_signature("not-a-ts", &sig, b"{}"));
}

#[test]
fn slack_timestamp_empty_rejects() {
    let ad = slack_adapter();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", "", b"{}");
    assert!(!ad.verify_signature("", &sig, b"{}"));
}

#[test]
fn slack_timestamp_overflow_u64_max_string_rejects() {
    let ad = slack_adapter();
    let ts = u64::MAX.to_string();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, b"{}");
    assert!(!ad.verify_signature(&ts, &sig, b"{}"));
}

#[test]
fn slack_empty_signing_secret_fails_closed() {
    let ad = SlackAdapter::new("xoxb-tok", "   ", None);
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("", &ts, b"{}");
    assert!(!ad.verify_signature(&ts, &sig, b"{}"));
}

#[test]
fn slack_wrong_signing_secret_rejects() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("wrong-secret", &ts, b"{}");
    assert!(!ad.verify_signature(&ts, &sig, b"{}"));
}

#[test]
fn slack_tampered_body_rejects() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, b"{\"a\":1}");
    assert!(!ad.verify_signature(&ts, &sig, b"{\"a\":2}"));
}

#[test]
fn slack_truncated_signature_rejects() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, b"{}");
    assert!(!ad.verify_signature(&ts, &sig[..10], b"{}"));
}

#[test]
fn slack_signature_without_v0_prefix_rejects() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, b"{}");
    let stripped = sig.strip_prefix("v0=").unwrap();
    assert!(!ad.verify_signature(&ts, stripped, b"{}"));
}

#[test]
fn slack_signature_uppercase_hex_rejects() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, b"{}");
    assert!(!ad.verify_signature(&ts, &sig.to_uppercase(), b"{}"));
}

#[test]
fn slack_process_event_url_verification_challenge() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let body = br#"{"type":"url_verification","challenge":"chal-xyz"}"#;
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    match ad.process_event(&ts, &sig, body).unwrap() {
        SlackIngress::Challenge(c) => assert_eq!(c, "chal-xyz"),
        _ => panic!("expected Challenge"),
    }
}

#[test]
fn slack_process_event_message_callback() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let body = br#"{"type":"event_callback","event":{"type":"message","user":"U123","channel":"C456","text":"hi","ts":"1700000000.1"}}"#;
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    match ad.process_event(&ts, &sig, body).unwrap() {
        SlackIngress::Message(pm) => {
            assert_eq!(pm.platform, "slack");
            assert_eq!(pm.user_id, "U123");
            assert_eq!(pm.chat_id, "C456");
            assert_eq!(pm.text, "hi");
        }
        _ => panic!("expected Message"),
    }
}

#[test]
fn slack_process_event_rejects_bad_sig() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let body = br#"{"type":"url_verification","challenge":"chal"}"#;
    assert!(ad.process_event(&ts, "v0=deadbeef", body).is_err());
}

#[test]
fn slack_process_event_rejects_invalid_json() {
    let ad = slack_adapter();
    let ts = chrono::Utc::now().timestamp().to_string();
    let body = b"{not-json";
    let sig = SlackAdapter::compute_signature("test-signing-secret-123", &ts, body);
    assert!(ad.process_event(&ts, &sig, body).is_err());
}

#[test]
fn slack_normalize_event_app_mention_sets_thread_reply() {
    let ev = json!({"type":"app_mention","user":"U1","channel":"C1","text":"<@B> help","ts":"1700.5"});
    let pm = SlackAdapter::normalize_event(&ev).unwrap();
    assert_eq!(pm.reply_to_message_id.as_deref(), Some("1700.5"));
}

#[test]
fn slack_normalize_event_preserves_explicit_thread_ts() {
    let ev = json!({"type":"message","user":"U1","channel":"C1","text":"reply","ts":"1700.9","thread_ts":"1700.1"});
    let pm = SlackAdapter::normalize_event(&ev).unwrap();
    assert_eq!(pm.reply_to_message_id.as_deref(), Some("1700.1"));
}

#[test]
fn slack_normalize_event_ignores_bot_messages() {
    let ev = json!({"type":"message","user":"U1","bot_id":"B1","channel":"C1","text":"bot"});
    assert!(SlackAdapter::normalize_event(&ev).is_none());
}

#[test]
fn slack_normalize_event_ignores_subtypes() {
    let ev = json!({"type":"message","subtype":"message_changed","user":"U1","channel":"C1","text":"edit"});
    assert!(SlackAdapter::normalize_event(&ev).is_none());
}

#[test]
fn slack_normalize_event_ignores_empty_text() {
    let ev = json!({"type":"message","user":"U1","channel":"C1","text":"   "});
    assert!(SlackAdapter::normalize_event(&ev).is_none());
}

#[test]
fn slack_normalize_event_ignores_other_event_types() {
    let ev = json!({"type":"member_joined_channel","user":"U1","channel":"C1","text":"joined"});
    assert!(SlackAdapter::normalize_event(&ev).is_none());
}

// ============================================================================
// Section 4: Allowlist / DM-policy / Pairing across ALL 16 platforms (80 tests)
// ============================================================================

macro_rules! platform_policy_matrix {
    ($(
        $p:expr => (
            $fail_closed_fn:ident,
            $open_access_fn:ident,
            $pairing_fn:ident,
            $allowlist_fn:ident,
            $allowlist_override_fn:ident,
            $allow_cfg:expr,
            $good_uid:expr,
            $good_uname:expr,
            $bad_uid:expr,
            $bad_uname:expr
        );
    )*) => {
        $(
            #[test]
            fn $fail_closed_fn() {
                let db = StateDb::open_in_memory().unwrap();
                assert!(!is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                assert!(!is_platform_sender_authorized(&db, $p, "", $good_uname));
                assert!(!is_platform_sender_authorized(&db, $p, "   ", None));
            }

            #[test]
            fn $open_access_fn() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config(&format!("messaging.{}.open_access", $p), "true").unwrap();
                assert!(is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                assert!(!is_platform_sender_authorized(&db, $p, "   ", $good_uname));
            }

            #[test]
            fn $pairing_fn() {
                let db = StateDb::open_in_memory().unwrap();
                let rec = db.get_or_create_pairing_code($p, $good_uid, "chat-1", $good_uname).unwrap();
                assert!(!is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                db.approve_pairing_code_for_platform(&rec.code, Some($p)).unwrap().unwrap();
                assert!(is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                // Cross-platform isolation: pairing on $p must NOT authorize another platform.
                let other = if $p == "telegram" { "discord" } else { "telegram" };
                assert!(!is_platform_sender_authorized(&db, other, $good_uid, $good_uname));
            }

            #[test]
            fn $allowlist_fn() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config(&format!("messaging.{}.allowlist", $p), $allow_cfg).unwrap();
                assert!(is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                assert!(!is_platform_sender_authorized(&db, $p, $bad_uid, $bad_uname));
            }

            #[test]
            fn $allowlist_override_fn() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config(&format!("messaging.{}.open_access", $p), "true").unwrap();
                db.set_config(&format!("messaging.{}.allowlist", $p), $allow_cfg).unwrap();
                // Non-empty allowlist takes precedence over open_access.
                assert!(is_platform_sender_authorized(&db, $p, $good_uid, $good_uname));
                assert!(!is_platform_sender_authorized(&db, $p, $bad_uid, $bad_uname));
            }
        )*
    };
}

platform_policy_matrix! {
    "telegram" => (
        pol_fail_closed_telegram, pol_open_telegram, pol_pair_telegram, pol_allow_telegram, pol_override_telegram,
        "@AliceTG, 10042", "9999", Some("alicetg"), "8888", Some("mallory")
    );
    "discord" => (
        pol_fail_closed_discord, pol_open_discord, pol_pair_discord, pol_allow_discord, pol_override_discord,
        "@DiscordHandle, 55501", "777", Some("discordhandle"), "777", Some("spoofed")
    );
    "slack" => (
        pol_fail_closed_slack, pol_open_slack, pol_pair_slack, pol_allow_slack, pol_override_slack,
        "U01GOOD", "U01GOOD", None, "U99EVIL", Some("Bob")
    );
    "matrix" => (
        pol_fail_closed_matrix, pol_open_matrix, pol_pair_matrix, pol_allow_matrix, pol_override_matrix,
        "matrix:@Alice:Example.Org", "@alice:example.org", None, "@evil:example.org", Some("@alice:example.org")
    );
    "signal" => (
        pol_fail_closed_signal, pol_open_signal, pol_pair_signal, pol_allow_signal, pol_override_signal,
        "signal:+49 151 999888", "+49151999888", None, "+49151000000", Some("+49151999888")
    );
    "email" => (
        pol_fail_closed_email, pol_open_email, pol_pair_email, pol_allow_email, pol_override_email,
        "Alice <Alice@Example.COM>", "alice@example.com", None, "evil@attacker.tld", Some("alice@example.com")
    );
    "whatsapp" => (
        pol_fail_closed_whatsapp, pol_open_whatsapp, pol_pair_whatsapp, pol_allow_whatsapp, pol_override_whatsapp,
        "491701234567:4@s.whatsapp.net", "+491701234567", None, "+491709999999", Some("+491701234567")
    );
    "whatsapp_cloud" => (
        pol_fail_closed_wa_cloud, pol_open_wa_cloud, pol_pair_wa_cloud, pol_allow_wa_cloud, pol_override_wa_cloud,
        "whatsapp_cloud:+49 (170) 555-666", "49170555666@c.us", None, "49170000000@c.us", Some("49170555666")
    );
    "teams" => (
        pol_fail_closed_teams, pol_open_teams, pol_pair_teams, pol_allow_teams, pol_override_teams,
        "teams:AAD-1111-UUID", "aad-1111-uuid", None, "aad-evil", Some("AAD-1111-UUID")
    );
    "google_chat" => (
        pol_fail_closed_gchat, pol_open_gchat, pol_pair_gchat, pol_allow_gchat, pol_override_gchat,
        "google_chat:Users/1001", "users/1001", None, "users/9999", Some("NotAnEmail")
    );
    "irc" => (
        pol_fail_closed_irc, pol_open_irc, pol_pair_irc, pol_allow_irc, pol_override_irc,
        "irc:alice!u@trusted.org", "Alice", Some("Alice!u@trusted.org"), "Alice", Some("Alice!u@evil.org")
    );
    "line" => (
        pol_fail_closed_line, pol_open_line, pol_pair_line, pol_allow_line, pol_override_line,
        "line:Udeadbeef01", "Udeadbeef01", None, "Uevil99", Some("Udeadbeef01")
    );
    "mattermost" => (
        pol_fail_closed_mm, pol_open_mm, pol_pair_mm, pol_allow_mm, pol_override_mm,
        "mattermost:mm_uid_1", "mm_uid_1", None, "mm_evil", Some("mm_uid_1")
    );
    "ntfy" => (
        pol_fail_closed_ntfy, pol_open_ntfy, pol_pair_ntfy, pol_allow_ntfy, pol_override_ntfy,
        "u_alice", "u_alice", None, "u_mallory", Some("u_alice")
    );
    "bluebubbles" => (
        pol_fail_closed_bb, pol_open_bb, pol_pair_bb, pol_allow_bb, pol_override_bb,
        "iMessage;-;+49 170 111222", "+49170111222", None, "+49170999888", Some("+49170111222")
    );
    "simplex" => (
        pol_fail_closed_simplex, pol_open_simplex, pol_pair_simplex, pol_allow_simplex, pol_override_simplex,
        "simplex:contact:42", "42", None, "99", Some("42")
    );
}

// ============================================================================
// Section 5: ntfy anonymous topic fail-closed & topic validation (20 tests)
// ============================================================================

#[test]
fn ntfy_shared_topic_rejected_even_with_allowlist() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("ntfy.allowed_senders", "ntfy:alerts, u_alice").unwrap();
    assert!(!is_platform_sender_authorized(&db, "ntfy", "ntfy:alerts", Some("u_alice")));
}

#[test]
fn ntfy_anon_topic_rejected_with_only_open_access() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("messaging.ntfy.open_access", "true").unwrap();
    assert!(!is_platform_sender_authorized(&db, "ntfy", "ntfy-anon:alerts", None));
}

#[test]
fn ntfy_anon_topic_rejected_with_only_allow_anonymous() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("ntfy.allow_anonymous_topic", "true").unwrap();
    assert!(!is_platform_sender_authorized(&db, "ntfy", "ntfy-anon:alerts", None));
}

#[test]
fn ntfy_anon_topic_allowed_only_with_both_flags() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("ntfy.allow_anonymous_topic", "true").unwrap();
    db.set_config("messaging.ntfy.open_access", "true").unwrap();
    assert!(is_platform_sender_authorized(&db, "ntfy", "ntfy-anon:alerts", None));
    assert!(is_platform_sender_authorized(&db, "ntfy", "NTFY:alerts", None));
}

#[test]
fn ntfy_shared_topic_cannot_be_opened_via_pairing() {
    let db = StateDb::open_in_memory().unwrap();
    let rec = db.get_or_create_pairing_code("ntfy", "ntfy:alerts", "alerts", None).unwrap();
    db.approve_pairing_code(&rec.code).unwrap();
    assert!(!is_platform_sender_authorized(&db, "ntfy", "ntfy:alerts", None));
}

macro_rules! ntfy_topic_validation_tests {
    ($($name:ident => $topic:expr, $ok:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(NtfyAdapter::validate_topic($topic).is_ok(), $ok);
            }
        )*
    };
}

ntfy_topic_validation_tests! {
    ntfy_topic_valid_simple => "hermes-alerts", true;
    ntfy_topic_valid_underscore => "my_topic_123", true;
    ntfy_topic_reject_empty => "", false;
    ntfy_topic_reject_spaces_only => "   ", false;
    ntfy_topic_reject_slash => "a/b", false;
    ntfy_topic_reject_backslash => "a\\b", false;
    ntfy_topic_reject_dotdot => "..", false;
    ntfy_topic_reject_cr => "alerts\rX-Evil: 1", false;
    ntfy_topic_reject_lf => "alerts\nX-Evil: 1", false;
}

#[test]
fn ntfy_ndjson_drops_non_message_events() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None);
    assert!(ad.normalize_ndjson_line(r#"{"event":"open","topic":"alerts"}"#).is_none());
    assert!(ad.normalize_ndjson_line(r#"{"event":"keepalive","topic":"alerts"}"#).is_none());
}

#[test]
fn ntfy_ndjson_drops_self_echo_tag() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None).with_allow_anonymous_topic(true);
    let line = r#"{"event":"message","topic":"alerts","message":"reply","tags":["hermes-bot"],"sender":"u1","time":1700000000}"#;
    assert!(ad.normalize_ndjson_line(line).is_none());
}

#[test]
fn ntfy_ndjson_drops_anonymous_by_default() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None);
    let line = r#"{"event":"message","topic":"alerts","message":"hello","time":1700000000}"#;
    assert!(ad.normalize_ndjson_line(line).is_none());
}

#[test]
fn ntfy_ndjson_accepts_anonymous_when_opted_in() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None).with_allow_anonymous_topic(true);
    let line = r#"{"event":"message","topic":"alerts","message":"hello","time":1700000000}"#;
    let (ts, pm) = ad.normalize_ndjson_line(line).unwrap();
    assert_eq!(ts, 1700000000);
    assert_eq!(pm.user_id, "ntfy-anon:alerts");
}

#[test]
fn ntfy_ndjson_enforces_allowed_senders() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None)
        .with_allowed_senders(vec!["u_alice".into()]);
    let bad = r#"{"event":"message","topic":"alerts","message":"hi","sender":"u_bob","time":10}"#;
    let good = r#"{"event":"message","topic":"alerts","message":"hi","sender":"u_alice","time":11}"#;
    assert!(ad.normalize_ndjson_line(bad).is_none());
    assert_eq!(ad.normalize_ndjson_line(good).unwrap().1.user_id, "u_alice");
}

#[test]
fn ntfy_ndjson_rejects_traversal_topic_in_payload() {
    let ad = NtfyAdapter::new("https://ntfy.sh", "alerts", None).with_allow_anonymous_topic(true);
    let bad = r#"{"event":"message","topic":"../secret","message":"hi","sender":"u1","time":10}"#;
    assert!(ad.normalize_ndjson_line(bad).is_none());
}

// ============================================================================
// Section 6: Email canonical extraction, CRLF injection & config (24 tests)
// ============================================================================

macro_rules! email_extract_ok_tests {
    ($($name:ident => $raw:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(extract_canonical_email_addr($raw).unwrap(), $expected);
            }
        )*
    };
}

email_extract_ok_tests! {
    email_ok_plain => "alice@example.com", "alice@example.com";
    email_ok_uppercase_preserved_or_lower => "Alice <alice@example.com>", "alice@example.com";
    email_ok_quoted_display => "\"Alice, Jr.\" <alice@example.com>", "alice@example.com";
    email_ok_plus_tag => "user+tag@sub.example.org", "user+tag@sub.example.org";
    email_ok_whitespace_trimmed => "  bob@domain.de  ", "bob@domain.de";
    email_ok_utf8_display => "Älice Müller <alice@example.de>", "alice@example.de";
}

macro_rules! email_extract_err_tests {
    ($($name:ident => $raw:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert!(extract_canonical_email_addr($raw).is_err());
            }
        )*
    };
}

email_extract_err_tests! {
    email_err_empty => "";
    email_err_whitespace => "   ";
    email_err_no_at => "notanemail";
    email_err_double_at => "a@b@c.com";
    email_err_trailing_after_angle => "<alice@example.com> evil";
    email_err_nested_angles => "A <B <c@d.com>>";
    email_err_unclosed_angle => "Alice <alice@example.com";
    email_err_reversed_angles => "Alice >alice@example.com<";
    email_err_crlf_injection => "alice@example.com\r\nBcc: evil@attacker.com";
    email_err_lf_injection => "alice@example.com\nSubject: pwn";
    email_err_null_byte => "alice@example.com\0";
    email_err_comma_multiple => "a@b.com, c@d.com";
}

macro_rules! email_crlf_tests {
    ($($name:ident => $val:expr, $ok:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_no_header_crlf($val, "Subject").is_ok(), $ok);
            }
        )*
    };
}

email_crlf_tests! {
    email_hdr_clean => "Hello World - äöü 🚀", true;
    email_hdr_reject_cr => "Hello\rWorld", false;
    email_hdr_reject_lf => "Hello\nWorld", false;
    email_hdr_reject_crlf => "Hello\r\nBcc: evil@x.com", false;
    email_hdr_reject_nul => "Hello\0World", false;
}

#[test]
fn email_config_from_map_handles_missing_and_valid() {
    let mut m = HashMap::new();
    assert!(EmailConfig::from_map(&m).is_none());
    m.insert("email.imap_host".into(), "imap.example.com".into());
    m.insert("email.username".into(), "bot@example.com".into());
    m.insert("email.password".into(), "secret".into());
    m.insert("email.allowed_senders".into(), "alice@example.com, bob@example.com".into());
    let cfg = EmailConfig::from_map(&m).unwrap();
    assert_eq!(cfg.imap_host, "imap.example.com");
    assert_eq!(cfg.allowed_senders.len(), 2);
}

// ============================================================================
// Section 7: IRC injection, outbound sanitization, byte-chunking & PRIVMSG (24 tests)
// ============================================================================

macro_rules! irc_injection_tests {
    ($($name:ident => $val:expr, $ok:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(IrcAdapter::validate_no_irc_injection($val, "target").is_ok(), $ok);
            }
        )*
    };
}

irc_injection_tests! {
    irc_inj_valid_channel => "#hermes-dev", true;
    irc_inj_valid_nick => "alice_42", true;
    irc_inj_reject_cr => "#chan\rPRIVMSG #other :pwn", false;
    irc_inj_reject_lf => "#chan\nJOIN #evil", false;
    irc_inj_reject_crlf => "#chan\r\nQUIT :bye", false;
    irc_inj_reject_nul => "#chan\0x", false;
}

#[test]
fn irc_sanitize_outbound_splits_lines_and_strips_controls() {
    let lines = IrcAdapter::sanitize_outbound_lines("line1\r\nline2\n\nline3\0end");
    assert_eq!(lines.len(), 3);
    assert!(!lines.iter().any(|l| l.contains('\r') || l.contains('\n') || l.contains('\0')));
}

#[test]
fn irc_chunk_bytes_empty_returns_empty() {
    assert!(IrcAdapter::chunk_irc_line_bytes("", 10).is_empty());
}

#[test]
fn irc_chunk_bytes_utf8_2byte_never_splits_codepoint() {
    let chunks = IrcAdapter::chunk_irc_line_bytes("ääääää", 5);
    assert_eq!(chunks.concat(), "ääääää");
    assert!(chunks.iter().all(|c| c.len() <= 5));
}

#[test]
fn irc_chunk_bytes_utf8_4byte_emoji_max_bytes_2_progresses() {
    let chunks = IrcAdapter::chunk_irc_line_bytes("🚀🔥🎉", 2);
    assert_eq!(chunks, vec!["🚀", "🔥", "🎉"]);
}

#[test]
fn irc_chunk_bytes_cjk_exact_boundary() {
    let chunks = IrcAdapter::chunk_irc_line_bytes("你好世界测试", 6);
    assert_eq!(chunks, vec!["你好", "世界", "测试"]);
}

#[test]
fn irc_chunk_bytes_prefers_space_split() {
    let chunks = IrcAdapter::chunk_irc_line_bytes("hello world again", 12);
    assert_eq!(chunks, vec!["hello world", "again"]);
}

#[test]
fn irc_chunk_bytes_zero_cap_returns_whole() {
    let chunks = IrcAdapter::chunk_irc_line_bytes("hello", 0);
    assert_eq!(chunks, vec!["hello"]);
}

#[test]
fn irc_parse_privmsg_channel_message() {
    let (hostmask, pm) =
        IrcAdapter::parse_privmsg(":alice!u@trusted.org PRIVMSG #rust :hello team", "hermesbot")
            .unwrap();
    assert_eq!(hostmask, "alice!u@trusted.org");
    assert_eq!(pm.chat_id, "#rust");
    assert_eq!(pm.user_id, "alice");
    assert_eq!(pm.text, "hello team");
}

#[test]
fn irc_parse_privmsg_direct_message_routes_chat_to_sender() {
    let (_, pm) =
        IrcAdapter::parse_privmsg(":bob!u@host.org PRIVMSG hermesbot :secret dm", "hermesbot")
            .unwrap();
    assert_eq!(pm.chat_id, "bob");
    assert_eq!(pm.user_id, "bob");
    assert_eq!(pm.text, "secret dm");
}

#[test]
fn irc_parse_privmsg_ignores_own_nick() {
    assert!(
        IrcAdapter::parse_privmsg(":hermesbot!b@host PRIVMSG #rust :echo", "hermesbot").is_none()
    );
}

#[test]
fn irc_parse_privmsg_ignores_own_nick_case_insensitive() {
    assert!(
        IrcAdapter::parse_privmsg(":HermesBot!b@host PRIVMSG #rust :echo", "hermesbot").is_none()
    );
}

#[test]
fn irc_parse_privmsg_ignores_non_privmsg() {
    assert!(IrcAdapter::parse_privmsg(":alice!u@h JOIN #rust", "hermesbot").is_none());
    assert!(IrcAdapter::parse_privmsg("PING :irc.libera.chat", "hermesbot").is_none());
}

#[test]
fn irc_parse_privmsg_ignores_empty_text() {
    assert!(IrcAdapter::parse_privmsg(":alice!u@h PRIVMSG #rust :   ", "hermesbot").is_none());
}

#[test]
fn irc_parse_privmsg_handles_colons_inside_body() {
    let (_, pm) =
        IrcAdapter::parse_privmsg(":alice!u@h PRIVMSG #rust :a:b:c: http://x", "hermesbot")
            .unwrap();
    assert_eq!(pm.text, "a:b:c: http://x");
}

#[test]
fn irc_parse_privmsg_handles_utf8_text() {
    let (_, pm) =
        IrcAdapter::parse_privmsg(":alice!u@h PRIVMSG #rust :Grüß Gott 🚀", "hermesbot").unwrap();
    assert_eq!(pm.text, "Grüß Gott 🚀");
}

#[test]
fn irc_parse_privmsg_ignores_missing_prefix_colon() {
    assert!(IrcAdapter::parse_privmsg("alice!u@h PRIVMSG #rust :hi", "hermesbot").is_none());
}

#[test]
fn irc_parse_privmsg_ignores_missing_trailing_colon() {
    assert!(IrcAdapter::parse_privmsg(":alice!u@h PRIVMSG #rust hi", "hermesbot").is_none());
}

#[test]
fn irc_parse_privmsg_preserves_hostmask_in_username() {
    let (hm, pm) =
        IrcAdapter::parse_privmsg(":nick!usr@irc.example.net PRIVMSG #ops :ping", "bot").unwrap();
    assert_eq!(hm, "nick!usr@irc.example.net");
    assert_eq!(pm.username.as_deref(), Some("nick!usr@irc.example.net"));
}

// ============================================================================
// Section 8: Teams auth, @-mention stripping & serviceUrl SSRF (26 tests)
// ============================================================================

fn teams_adapter() -> TeamsAdapter {
    TeamsAdapter::new("app-id", "app-pass", "teams-secret-xyz", None, None)
}

#[test]
fn teams_auth_valid_secret_header() {
    let ad = teams_adapter();
    assert!(ad.verify_inbound_auth(None, Some("teams-secret-xyz")));
}

#[test]
fn teams_auth_valid_bearer_header() {
    let ad = teams_adapter();
    assert!(ad.verify_inbound_auth(Some("Bearer teams-secret-xyz"), None));
}

#[test]
fn teams_auth_valid_lowercase_bearer() {
    let ad = teams_adapter();
    assert!(ad.verify_inbound_auth(Some("bearer teams-secret-xyz"), None));
}

#[test]
fn teams_auth_rejects_wrong_secret() {
    let ad = teams_adapter();
    assert!(!ad.verify_inbound_auth(Some("Bearer wrong"), Some("wrong2")));
}

#[test]
fn teams_auth_rejects_missing_headers() {
    let ad = teams_adapter();
    assert!(!ad.verify_inbound_auth(None, None));
}

#[test]
fn teams_auth_empty_configured_secret_fails_closed() {
    let ad = TeamsAdapter::new("app-id", "app-pass", "", None, None);
    assert!(!ad.verify_inbound_auth(Some("Bearer anything"), Some("anything")));
}

macro_rules! teams_mention_tests {
    ($($name:ident => $raw:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(TeamsAdapter::strip_at_mentions($raw), $expected);
            }
        )*
    };
}

teams_mention_tests! {
    teams_mention_single => "<at>Hermes</at> status report", "status report";
    teams_mention_multiple => "<at>Bot1</at> hi <at>Bot2</at> there", "hi  there";
    teams_mention_unclosed => "<at>Hermes hello", "Hermes hello";
    teams_mention_utf8 => "Ärger <at>Bot🚀</at> gelöst!", "Ärger  gelöst!";
    teams_mention_none => "plain message", "plain message";
    teams_mention_only_tag => "<at>Hermes</at>", "";
}

macro_rules! teams_service_url_tests {
    ($($name:ident => $url:expr, $trusted:expr;)*) => {
        $(
            #[test]
            fn $name() {
                let ad = teams_adapter();
                assert_eq!(ad.is_trusted_service_url($url), $trusted, "url={}", $url);
            }
        )*
    };
}

teams_service_url_tests! {
    teams_url_valid_smba => "https://smba.trafficmanager.net/emea/", true;
    teams_url_valid_botframework => "https://api.botframework.com/v3", true;
    teams_url_valid_us_gov => "https://smba.infra.gcc.teams.microsoft.com/amer/", true;
    teams_url_reject_http => "http://smba.trafficmanager.net/emea/", false;
    teams_url_reject_loopback => "https://127.0.0.1/v3", false;
    teams_url_reject_metadata => "https://169.254.169.254/latest/meta-data/", false;
    teams_url_reject_localhost => "https://localhost/v3", false;
    teams_url_reject_rfc1918 => "https://10.0.0.1/v3", false;
    teams_url_reject_ipv6_loopback => "https://[::1]/v3", false;
    teams_url_reject_embedded_creds => "https://user:pass@smba.trafficmanager.net/emea/", false;
    teams_url_reject_lookalike_suffix => "https://smba.trafficmanager.net.evil.com/emea/", false;
    teams_url_reject_traversal => "https://smba.trafficmanager.net/../evil", false;
    teams_url_reject_backslash => "https://smba.trafficmanager.net\\@evil.com", false;
    teams_url_reject_empty => "", false;
}

// ============================================================================
// Section 9: Google Chat validation, token auth & replay dedup (20 tests)
// ============================================================================

fn gchat_adapter() -> GoogleChatAdapter {
    GoogleChatAdapter::new("gchat-verify-tok", None, None, None)
}

macro_rules! gchat_space_tests {
    ($($name:ident => $raw:expr, $ok:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(GoogleChatAdapter::validate_space_name($raw).is_ok(), $ok);
            }
        )*
    };
}

gchat_space_tests! {
    gchat_space_valid => "spaces/AAAA1234_x-y", true;
    gchat_space_reject_no_prefix => "AAAA1234", false;
    gchat_space_reject_empty_id => "spaces/", false;
    gchat_space_reject_slash_traversal => "spaces/a/../../b", false;
    gchat_space_reject_ctrl => "spaces/abc\r\n", false;
    gchat_space_reject_query => "spaces/abc?foo=1", false;
}

macro_rules! gchat_thread_tests {
    ($($name:ident => $raw:expr, $exp:expr, $ok:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(GoogleChatAdapter::validate_thread_name($raw, $exp).is_ok(), $ok);
            }
        )*
    };
}

gchat_thread_tests! {
    gchat_thread_valid => "spaces/S1/threads/T1", Some("spaces/S1"), true;
    gchat_thread_valid_no_expected => "spaces/S1/threads/T1", None, true;
    gchat_thread_reject_cross_space => "spaces/S2/threads/T1", Some("spaces/S1"), false;
    gchat_thread_reject_bad_shape => "spaces/S1/messages/M1", None, false;
    gchat_thread_reject_ctrl => "spaces/S1/threads/T1\n", None, false;
}

#[test]
fn gchat_verify_token_body_header_bearer_and_fail_closed() {
    let ad = gchat_adapter();
    assert!(ad.verify_token(&json!({"token":"gchat-verify-tok"}), None, None));
    assert!(ad.verify_token(&json!({}), None, Some("gchat-verify-tok")));
    assert!(ad.verify_token(&json!({}), Some("Bearer gchat-verify-tok"), None));
    assert!(!ad.verify_token(&json!({"token":"wrong"}), None, None));
    let empty_ad = GoogleChatAdapter::new("", None, None, None);
    assert!(!empty_ad.verify_token(&json!({"token":"anything"}), None, None));
}

#[test]
fn gchat_handle_event_ignores_bot_sender() {
    let ad = gchat_adapter();
    let ev = json!({
        "token": "gchat-verify-tok",
        "space": {"name": "spaces/S1"},
        "message": {
            "name": "spaces/S1/messages/M1",
            "text": "bot msg",
            "sender": {"type": "BOT", "name": "users/bot1"}
        }
    });
    assert!(ad.handle_event(&ev, None, None).unwrap().is_none());
}

#[test]
fn gchat_handle_event_ignores_added_to_space() {
    let ad = gchat_adapter();
    let ev = json!({"token": "gchat-verify-tok", "type": "ADDED_TO_SPACE"});
    assert!(ad.handle_event(&ev, None, None).unwrap().is_none());
}

#[test]
fn gchat_handle_event_rejects_bad_token() {
    let ad = gchat_adapter();
    let ev = json!({"token": "wrong", "message": {"text": "hi"}});
    assert!(ad.handle_event(&ev, None, None).is_err());
}

#[test]
fn gchat_handle_event_allowlist_and_dedup() {
    let ad = gchat_adapter()
        .with_allowed_senders(vec!["carol@example.com".into()])
        .with_allowed_spaces(vec!["spaces/S1".into()]);
    let ev = json!({
        "token": "gchat-verify-tok",
        "space": {"name": "spaces/S1"},
        "message": {
            "name": "spaces/S1/messages/M-uniq-1",
            "text": "hello from gchat",
            "sender": {"type": "HUMAN", "name": "users/123", "email": "Carol@Example.com"}
        }
    });
    let first = ad.handle_event(&ev, None, None).unwrap();
    assert!(first.is_some());
    // Exact replay with same message name must be deduplicated!
    let replay = ad.handle_event(&ev, None, None).unwrap();
    assert!(replay.is_none());
}

#[test]
fn gchat_handle_event_blocks_unlisted_space() {
    let ad = gchat_adapter().with_allowed_spaces(vec!["spaces/ONLY_THIS".into()]);
    let ev = json!({
        "token": "gchat-verify-tok",
        "space": {"name": "spaces/OTHER"},
        "message": {
            "name": "spaces/OTHER/messages/M1",
            "text": "hello",
            "sender": {"type": "HUMAN", "name": "users/123"}
        }
    });
    assert!(ad.handle_event(&ev, None, None).unwrap().is_none());
}

#[test]
fn gchat_handle_event_blocks_unlisted_sender() {
    let ad = gchat_adapter().with_allowed_senders(vec!["users/allowed".into()]);
    let ev = json!({
        "token": "gchat-verify-tok",
        "space": {"name": "spaces/S1"},
        "message": {
            "name": "spaces/S1/messages/M2",
            "text": "hello",
            "sender": {"type": "HUMAN", "name": "users/stranger"}
        }
    });
    assert!(ad.handle_event(&ev, None, None).unwrap().is_none());
}

#[test]
fn gchat_handle_event_workspace_addon_payload() {
    let ad = gchat_adapter();
    let ev = json!({
        "chat": {
            "user": {"type": "HUMAN", "name": "users/55", "email": "u55@example.com"},
            "messagePayload": {
                "space": {"name": "spaces/S9"},
                "message": {
                    "name": "spaces/S9/messages/M55",
                    "text": "addon text"
                }
            }
        }
    });
    let res = ad.handle_event(&ev, Some("Bearer gchat-verify-tok"), None).unwrap();
    assert_eq!(res.unwrap().text, "addon text");
}

#[test]
fn gchat_handle_event_utf8_sender_never_panics() {
    let ad = gchat_adapter().with_allowed_senders(vec!["users/ok".into()]);
    let ev = json!({
        "token": "gchat-verify-tok",
        "space": {"name": "spaces/S1"},
        "message": {
            "name": "spaces/S1/messages/M-utf8",
            "text": "hi",
            "sender": {"type": "HUMAN", "name": "ääääääää"}
        }
    });
    assert!(ad.handle_event(&ev, None, None).unwrap().is_none());
}

// ============================================================================
// Section 10: WhatsApp Cloud & WhatsApp Bridge security & dedup (22 tests)
// ============================================================================

fn wa_cloud() -> WhatsAppCloudAdapter {
    WhatsAppCloudAdapter::new("access-tok", "phone-1", "app-secret-1", "verify-tok-1", None)
}

#[test]
fn wa_cloud_challenge_valid() {
    let ad = wa_cloud();
    assert_eq!(
        ad.verify_challenge(Some("subscribe"), Some("verify-tok-1"), Some("chal-99")).unwrap(),
        "chal-99"
    );
}

#[test]
fn wa_cloud_challenge_rejects_wrong_mode() {
    let ad = wa_cloud();
    assert!(ad.verify_challenge(Some("unsubscribe"), Some("verify-tok-1"), Some("c")).is_err());
}

#[test]
fn wa_cloud_challenge_rejects_wrong_token() {
    let ad = wa_cloud();
    assert!(ad.verify_challenge(Some("subscribe"), Some("wrong"), Some("c")).is_err());
}

#[test]
fn wa_cloud_challenge_rejects_empty_challenge() {
    let ad = wa_cloud();
    assert!(ad.verify_challenge(Some("subscribe"), Some("verify-tok-1"), Some("   ")).is_err());
}

#[test]
fn wa_cloud_challenge_empty_verify_token_fails_closed() {
    let ad = WhatsAppCloudAdapter::new("t1", "p1", "sec", "", None);
    assert!(ad.verify_challenge(Some("subscribe"), Some(""), Some("c")).is_err());
}

#[test]
fn wa_cloud_signature_valid_and_tampered() {
    let ad = wa_cloud();
    let body = br#"{"entry":[]}"#;
    let sig = WhatsAppCloudAdapter::compute_signature("app-secret-1", body);
    assert!(sig.starts_with("sha256="));
    assert!(ad.verify_signature(&sig, body));
    assert!(!ad.verify_signature(&sig, br#"{"entry":[1]}"#));
    assert!(!ad.verify_signature("sha256=0000", body));
}

#[test]
fn wa_cloud_empty_app_secret_fails_closed() {
    let ad = WhatsAppCloudAdapter::new("t1", "p1", "", "v", None);
    let sig = WhatsAppCloudAdapter::compute_signature("", b"{}");
    assert!(!ad.verify_signature(&sig, b"{}"));
}

#[test]
fn wa_cloud_process_webhook_rejects_bad_sig() {
    let ad = wa_cloud();
    assert!(ad.process_webhook("sha256=bad", b"{}").is_err());
}

#[test]
fn wa_cloud_process_webhook_parses_and_deduplicates() {
    let ad = wa_cloud().with_allowed_senders(vec!["+491701234567".into()]);
    let body = br#"{
        "entry":[{"changes":[{"value":{
            "metadata":{"display_phone_number":"+491709999999"},
            "contacts":[{"wa_id":"491701234567","profile":{"name":"Alice"}}],
            "messages":[{"id":"wamid.1","from":"491701234567","timestamp":"1700000000","type":"text","text":{"body":"Hallo WA"}}]
        }}]}]
    }"#;
    let sig = WhatsAppCloudAdapter::compute_signature("app-secret-1", body);
    let first = ad.process_webhook(&sig, body).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].user_id, "+491701234567");
    assert_eq!(first[0].text, "Hallo WA");
    // Replay must be dropped by BoundedDedupCache!
    let second = ad.process_webhook(&sig, body).unwrap();
    assert!(second.is_empty());
}

#[test]
fn wa_cloud_blocks_unlisted_sender() {
    let ad = wa_cloud().with_allowed_senders(vec!["+491701111111".into()]);
    let payload = json!({
        "entry":[{"changes":[{"value":{
            "messages":[{"id":"wamid.2","from":"491702222222","type":"text","text":{"body":"hi"}}]
        }}]}]
    });
    assert!(ad.parse_webhook_payload(&payload).is_empty());
}

#[test]
fn wa_cloud_ignores_own_display_phone_echo() {
    let ad = wa_cloud();
    let payload = json!({
        "entry":[{"changes":[{"value":{
            "metadata":{"display_phone_number":"+49 170 555666"},
            "messages":[{"id":"wamid.echo","from":"49170555666","type":"text","text":{"body":"echo"}}]
        }}]}]
    });
    assert!(ad.parse_webhook_payload(&payload).is_empty());
}

#[test]
fn wa_cloud_extracts_button_and_interactive_reply() {
    let ad = wa_cloud();
    let payload = json!({
        "entry":[{"changes":[{"value":{
            "messages":[
                {"id":"wamid.b1","from":"49170111222","type":"button","button":{"text":"Approve"}},
                {"id":"wamid.i1","from":"49170111222","type":"interactive","interactive":{"button_reply":{"title":"Yes"}}}
            ]
        }}]}]
    });
    let msgs = ad.parse_webhook_payload(&payload);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].text, "Approve");
    assert_eq!(msgs[1].text, "Yes");
}

#[test]
fn wa_cloud_normalize_phone_utf8_safe() {
    assert_eq!(WhatsAppCloudAdapter::normalize_wa_phone("ääääääää"), "ääääääää");
    assert_eq!(WhatsAppCloudAdapter::normalize_wa_phone("491701234567@s.whatsapp.net"), "+491701234567");
}

#[test]
fn wa_bridge_normalize_sender_id_variants() {
    assert_eq!(WhatsAppAdapter::normalize_sender_id("491701234567@s.whatsapp.net"), "+491701234567");
    assert_eq!(WhatsAppAdapter::normalize_sender_id("491701234567:7@s.whatsapp.net"), "+491701234567");
    assert_eq!(WhatsAppAdapter::normalize_sender_id("whatsapp:+49 170 1234567"), "+491701234567");
    assert_eq!(WhatsAppAdapter::normalize_sender_id("ääääääää"), "ääääääää");
}

#[test]
fn wa_bridge_normalize_event_direct_message() {
    let item = json!({
        "id": "m1",
        "from": "491701234567@s.whatsapp.net",
        "body": "Hallo Bridge",
        "fromMe": false,
        "timestamp": 1700000000
    });
    let pm = WhatsAppAdapter::normalize_event(&item).unwrap();
    assert_eq!(pm.platform, "whatsapp");
    assert_eq!(pm.user_id, "+491701234567");
    assert_eq!(pm.text, "Hallo Bridge");
}

#[test]
fn wa_bridge_normalize_event_skips_from_me() {
    let item = json!({"from": "491701234567@s.whatsapp.net", "body": "self", "fromMe": true});
    assert!(WhatsAppAdapter::normalize_event(&item).is_none());
}

#[test]
fn wa_bridge_normalize_event_skips_empty_body() {
    let item = json!({"from": "491701234567@s.whatsapp.net", "body": "   ", "fromMe": false});
    assert!(WhatsAppAdapter::normalize_event(&item).is_none());
}

#[test]
fn wa_bridge_normalize_event_group_uses_author_as_sender() {
    let item = json!({
        "from": "120363000000@g.us",
        "author": "49170111222@s.whatsapp.net",
        "body": "group msg",
        "fromMe": false
    });
    let pm = WhatsAppAdapter::normalize_event(&item).unwrap();
    assert_eq!(pm.chat_id, "120363000000@g.us");
    assert_eq!(pm.user_id, "+49170111222");
}

#[test]
fn wa_bridge_normalize_event_missing_sender_returns_none() {
    let item = json!({"body": "orphan"});
    assert!(WhatsAppAdapter::normalize_event(&item).is_none());
}

#[test]
fn wa_bridge_normalize_event_utf8_text() {
    let item = json!({"from": "491701234567@c.us", "body": "Grüße 🚀", "fromMe": false});
    let pm = WhatsAppAdapter::normalize_event(&item).unwrap();
    assert_eq!(pm.text, "Grüße 🚀");
}

#[test]
fn wa_cloud_process_webhook_invalid_json_returns_err() {
    let ad = wa_cloud();
    let bad = b"not json";
    let sig = WhatsAppCloudAdapter::compute_signature("app-secret-1", bad);
    assert!(ad.process_webhook(&sig, bad).is_err());
}

#[test]
fn wa_cloud_parse_empty_payload_returns_empty() {
    let ad = wa_cloud();
    assert!(ad.parse_webhook_payload(&json!({})).is_empty());
}

// ============================================================================
// Section 11: LINE, BlueBubbles, SimpleX, Matrix, Mattermost, Signal, Discord, Telegram (48 tests)
// ============================================================================

#[test]
fn line_signature_valid_tampered_and_empty_secret() {
    let ad = LineAdapter::new("tok", "line-secret", None);
    let body = br#"{"events":[]}"#;
    let sig = LineAdapter::compute_signature("line-secret", body);
    assert!(ad.verify_signature(&sig, body));
    assert!(!ad.verify_signature(&sig, b"tampered"));
    let empty = LineAdapter::new("tok", "", None);
    assert!(!empty.verify_signature(&LineAdapter::compute_signature("", body), body));
}

#[test]
fn line_process_webhook_dedup_and_allowlist() {
    let ad = LineAdapter::new("tok", "line-sec", None)
        .with_allowed_senders(vec!["line:Ugood1".into()]);
    let body = br#"{"events":[
        {"type":"message","webhookEventId":"ev-1","source":{"userId":"Ugood1"},"message":{"id":"m1","type":"text","text":"Hi LINE"},"timestamp":1700000000000},
        {"type":"message","webhookEventId":"ev-2","source":{"userId":"Ubad2"},"message":{"id":"m2","type":"text","text":"Blocked"},"timestamp":1700000001000}
    ]}"#;
    let sig = LineAdapter::compute_signature("line-sec", body);
    let first = ad.process_webhook(&sig, body).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].user_id, "Ugood1");
    // Replay of exact same webhookEventId must be dropped!
    let replay = ad.process_webhook(&sig, body).unwrap();
    assert!(replay.is_empty());
}

#[test]
fn line_process_webhook_rejects_bad_sig_and_bad_json() {
    let ad = LineAdapter::new("tok", "line-sec", None);
    assert!(ad.process_webhook("bad", b"{}").is_err());
    let sig = LineAdapter::compute_signature("line-sec", b"{bad");
    assert!(ad.process_webhook(&sig, b"{bad").is_err());
}

#[test]
fn line_parse_events_ignores_stickers_and_follows() {
    let ad = LineAdapter::new("tok", "line-sec", None);
    let body = json!({"events":[
        {"type":"follow","source":{"userId":"U1"}},
        {"type":"message","source":{"userId":"U1"},"message":{"type":"sticker","id":"s1"}},
        {"type":"message","source":{"userId":"U1"},"message":{"type":"text","text":"   "}}
    ]});
    assert!(ad.parse_events(&body).is_empty());
}

#[test]
fn bluebubbles_webhook_auth_all_channels_and_fail_closed() {
    let ad = BlueBubblesAdapter::new("http://127.0.0.1:1234", "pw", Some("bb-sec"));
    assert!(ad.verify_webhook_auth(Some("Bearer bb-sec"), None, None));
    assert!(ad.verify_webhook_auth(Some("bearer bb-sec"), None, None));
    assert!(ad.verify_webhook_auth(None, Some("bb-sec"), None));
    assert!(ad.verify_webhook_auth(None, None, Some("bb-sec")));
    assert!(!ad.verify_webhook_auth(Some("Bearer wrong"), None, None));
    let empty = BlueBubblesAdapter::new("http://127.0.0.1:1234", "", None);
    assert!(!empty.verify_webhook_auth(Some("Bearer x"), Some("x"), Some("x")));
}

#[test]
fn bluebubbles_handle_webhook_dedup_tapback_echo_and_allowlist() {
    let ad = BlueBubblesAdapter::new("http://127.0.0.1:1234", "pw", Some("bb-sec"))
        .with_allowed_senders(vec!["iMessage;-;+49 170 111222".into()]);
    let payload = json!({
        "type": "new-message",
        "data": {
            "guid": "bb-guid-1",
            "text": "Hey iMessage",
            "isFromMe": false,
            "associatedMessageType": 0,
            "handle": {"address": "+49170111222"},
            "chats": [{"guid": "iMessage;-;+49170111222"}]
        }
    });
    let first = ad.handle_webhook(&payload, Some("Bearer bb-sec"), None, None).unwrap();
    assert!(first.is_some());
    assert!(ad.handle_webhook(&payload, Some("Bearer bb-sec"), None, None).unwrap().is_none());

    let echo = json!({"type":"new-message","data":{"guid":"g2","text":"me","isFromMe":true,"handle":{"address":"+49170111222"}}});
    assert!(ad.handle_webhook(&echo, None, Some("bb-sec"), None).unwrap().is_none());

    let tapback = json!({"type":"new-message","data":{"guid":"g3","text":"Liked","isFromMe":false,"associatedMessageType":2000,"handle":{"address":"+49170111222"}}});
    assert!(ad.handle_webhook(&tapback, None, Some("bb-sec"), None).unwrap().is_none());

    let unlisted = json!({"type":"new-message","data":{"guid":"g4","text":"hi","isFromMe":false,"handle":{"address":"+49170999888"}}});
    assert!(ad.handle_webhook(&unlisted, None, Some("bb-sec"), None).unwrap().is_none());
}

#[test]
fn bluebubbles_handle_webhook_rejects_unauthenticated() {
    let ad = BlueBubblesAdapter::new("http://127.0.0.1:1234", "pw", Some("bb-sec"));
    assert!(ad.handle_webhook(&json!({"type":"new-message"}), None, None, None).is_err());
}

#[test]
fn bluebubbles_normalize_address_matrix() {
    assert_eq!(BlueBubblesAdapter::normalize_address("iMessage;-;+49 170 123-456"), "+49170123456");
    assert_eq!(BlueBubblesAdapter::normalize_address("bluebubbles:Alice@iCloud.COM"), "alice@icloud.com");
    assert_eq!(BlueBubblesAdapter::normalize_address("ääääääää"), "ääääääää");
}

macro_rules! simplex_target_tests {
    ($($name:ident => $raw:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(SimplexAdapter::validate_target_ref($raw).ok().as_deref(), $expected);
            }
        )*
    };
}

simplex_target_tests! {
    simplex_target_contact_prefix => "contact:42", Some("@42");
    simplex_target_group_prefix => "group:team_1", Some("#team_1");
    simplex_target_bare_id => "alice-1", Some("@alice-1");
    simplex_target_simplex_prefix => "simplex:group:99", Some("#99");
    simplex_target_reject_empty => "", None;
    simplex_target_reject_space => "contact:1 /help", None;
    simplex_target_reject_crlf => "contact:1\r\n/delete", None;
    simplex_target_reject_slash => "contact:1/2", None;
    simplex_target_reject_nul => "contact:1\0", None;
    simplex_target_reject_group_empty => "group:", None;
    simplex_target_reject_special => "contact:1;rm", None;
}

#[test]
fn simplex_normalize_frame_direct_group_echo_and_allowlist() {
    let ad = SimplexAdapter::new("ws://127.0.0.1:5225")
        .with_allowed_senders(vec!["42".into()]);
    let frame = json!({
        "resp": {
            "chatItems": [
                {
                    "chatInfo": {"contact": {"contactId": 42}},
                    "chatItem": {"chatDir": {"type": "directRcv"}, "content": {"msgContent": {"text": "Hi SimpleX"}}}
                },
                {
                    "chatInfo": {"contact": {"contactId": 42}},
                    "chatItem": {"chatDir": {"type": "directSnd"}, "content": {"msgContent": {"text": "Own echo"}}}
                },
                {
                    "chatInfo": {"contact": {"contactId": 99}},
                    "chatItem": {"chatDir": {"type": "directRcv"}, "content": {"msgContent": {"text": "Blocked"}}}
                }
            ]
        }
    });
    let msgs = ad.normalize_frame(&frame);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].user_id, "42");
    assert_eq!(msgs[0].text, "Hi SimpleX");
}

#[test]
fn matrix_normalize_room_event_valid_own_skip_and_non_text() {
    let ev = json!({
        "type": "m.room.message",
        "sender": "@alice:example.org",
        "event_id": "$ev1",
        "origin_server_ts": 1700000000000i64,
        "content": {"msgtype": "m.text", "body": "Hello Matrix"}
    });
    let pm = MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@bot:example.org")).unwrap();
    assert_eq!(pm.platform, "matrix");
    assert_eq!(pm.chat_id, "!room:example.org");
    assert_eq!(pm.user_id, "@alice:example.org");
    assert_eq!(pm.text, "Hello Matrix");

    // Own bot message skipped
    assert!(MatrixAdapter::normalize_room_event("!room:example.org", &ev, Some("@alice:example.org")).is_none());

    // Non-text event skipped
    let img = json!({"type":"m.room.message","sender":"@alice:example.org","content":{"msgtype":"m.image","body":"pic.png"}});
    assert!(MatrixAdapter::normalize_room_event("!room:example.org", &img, None).is_none());
}

#[test]
fn mattermost_ws_url_converts_scheme() {
    let http_ad = MattermostAdapter::new("http://mm.local:8065/", "tok");
    assert!(http_ad.ws_url().starts_with("ws://mm.local:8065/api/v4/websocket"));
    let https_ad = MattermostAdapter::new("https://mm.example.com/", "tok");
    assert!(https_ad.ws_url().starts_with("wss://mm.example.com/api/v4/websocket"));
}

#[test]
fn mattermost_normalize_ws_event_filtering() {
    let ad = MattermostAdapter::new("https://mm.example.com", "tok")
        .with_allowed_senders(vec!["u_alice".into()])
        .with_allowed_channels(vec!["ch_1".into()]);
    let post_json = json!({
        "id": "p1",
        "user_id": "u_alice",
        "channel_id": "ch_1",
        "message": "Hello MM",
        "create_at": 1700000000000i64
    })
    .to_string();
    let ev = json!({"event": "posted", "data": {"post": post_json, "sender_name": "@alice"}});
    let pm = ad.normalize_ws_event(&ev, Some("u_bot")).unwrap();
    assert_eq!(pm.user_id, "u_alice");
    assert_eq!(pm.chat_id, "ch_1");
    assert_eq!(pm.text, "Hello MM");

    // Own bot echo skipped
    assert!(ad.normalize_ws_event(&ev, Some("u_alice")).is_none());
    // Non-posted event skipped
    assert!(ad.normalize_ws_event(&json!({"event":"typing","data":{}}), None).is_none());
}

#[test]
fn mattermost_normalize_ws_event_blocks_unlisted_channel_and_sender() {
    let ad = MattermostAdapter::new("https://mm.example.com", "tok")
        .with_allowed_senders(vec!["u_alice".into()])
        .with_allowed_channels(vec!["ch_1".into()]);
    let wrong_ch = json!({"event":"posted","data":{"post": json!({"id":"p2","user_id":"u_alice","channel_id":"ch_2","message":"hi"}).to_string()}});
    assert!(ad.normalize_ws_event(&wrong_ch, None).is_none());
    let wrong_u = json!({"event":"posted","data":{"post": json!({"id":"p3","user_id":"u_evil","channel_id":"ch_1","message":"hi"}).to_string()}});
    assert!(ad.normalize_ws_event(&wrong_u, None).is_none());
}

#[test]
fn signal_normalize_id_and_envelope_variants() {
    assert_eq!(SignalAdapter::normalize_signal_id("signal:+49 151 999888"), "+49151999888");
    assert_eq!(
        SignalAdapter::normalize_signal_id("A1B2C3D4-E5F6-7890-ABCD-1234567890AB"),
        "a1b2c3d4-e5f6-7890-abcd-1234567890ab"
    );
    assert_eq!(SignalAdapter::normalize_signal_id("ääääääää"), "ääääääää");

    let env = json!({
        "envelope": {
            "sourceNumber": "+49151999888",
            "sourceName": "Alice",
            "timestamp": 1700000000000i64,
            "dataMessage": {"message": "Hallo Signal"}
        }
    });
    let pm = SignalAdapter::normalize_envelope(&env).unwrap();
    assert_eq!(pm.platform, "signal");
    assert_eq!(pm.user_id, "+49151999888");
    assert_eq!(pm.text, "Hallo Signal");
}

#[test]
fn signal_normalize_envelope_ignores_empty_and_non_data() {
    assert!(SignalAdapter::normalize_envelope(&json!({"envelope":{"sourceNumber":"+49151","receiptMessage":{}}})).is_none());
    assert!(SignalAdapter::normalize_envelope(&json!({"envelope":{"sourceNumber":"+49151","dataMessage":{"message":"  "}}})).is_none());
}

#[test]
fn signal_normalize_envelope_group_message_sets_group_chat_id() {
    let env = json!({
        "envelope": {
            "sourceNumber": "+49151999888",
            "timestamp": 1700000000000i64,
            "dataMessage": {"message": "Hi group", "groupInfo": {"groupId": "grp-xyz"}}
        }
    });
    let pm = SignalAdapter::normalize_envelope(&env).unwrap();
    assert_eq!(pm.chat_id, "group.grp-xyz");
    assert_eq!(pm.user_id, "+49151999888");
}

#[test]
fn discord_normalize_message_valid_bot_empty_and_no_global_name_spoof() {
    let good = json!({
        "id": "m1",
        "channel_id": "ch1",
        "content": "Hello Discord",
        "author": {"id": "12345", "username": "real_handle", "global_name": "Admin", "bot": false}
    });
    let pm = DiscordAdapter::normalize_message(&good).unwrap();
    assert_eq!(pm.platform, "discord");
    assert_eq!(pm.user_id, "12345");
    assert_eq!(pm.username.as_deref(), Some("real_handle"));

    let bot = json!({"channel_id":"ch1","content":"hi","author":{"id":"1","username":"b","bot":true}});
    assert!(DiscordAdapter::normalize_message(&bot).is_none());

    let empty = json!({"channel_id":"ch1","content":"   ","author":{"id":"1","username":"u"}});
    assert!(DiscordAdapter::normalize_message(&empty).is_none());
}

#[test]
fn telegram_normalize_update_valid_and_empty() {
    let upd = json!({
        "update_id": 100,
        "message": {
            "message_id": 55,
            "date": 1700000000,
            "chat": {"id": 987654},
            "from": {"id": 111222, "username": "alice_tg"},
            "text": "Hello Telegram"
        }
    });
    let pm = TelegramAdapter::normalize_update(&upd).unwrap();
    assert_eq!(pm.platform, "telegram");
    assert_eq!(pm.chat_id, "987654");
    assert_eq!(pm.user_id, "111222");
    assert_eq!(pm.username.as_deref(), Some("alice_tg"));
    assert_eq!(pm.text, "Hello Telegram");

    assert!(TelegramAdapter::normalize_update(&json!({"update_id": 101})).is_none());
}

#[test]
fn telegram_approval_callback_parsing_and_auth() {
    let db = Arc::new(StateDb::open_in_memory().unwrap());
    db.set_config("messaging.telegram.allowlist", "111222").unwrap();
    let ad = TelegramAdapter::new("bot-tok", None).with_db(Arc::clone(&db));

    let upd_ok = json!({
        "callback_query": {
            "id": "cb-1",
            "from": {"id": 111222, "username": "alice"},
            "data": "approve:req-99:once"
        }
    });
    let parsed = TelegramAdapter::parse_approval_callback(&upd_ok).unwrap();
    assert_eq!(parsed, ("cb-1".into(), "req-99".into(), "approve".into()));
    let with_sender = TelegramAdapter::parse_approval_callback_with_sender(&upd_ok).unwrap();
    assert_eq!(with_sender.3, "111222");

    // Unauthorized sender must be denied by process_approval_callback (fail-closed)
    let upd_bad = json!({
        "callback_query": {
            "id": "cb-2",
            "from": {"id": 999999, "username": "mallory"},
            "data": "approve:req-99:once"
        }
    });
    let denied = ad.process_approval_callback(&upd_bad);
    if let Some((cb_id, ack)) = denied {
        assert_eq!(cb_id, "cb-2");
        assert!(
            ack.to_ascii_lowercase().contains("nicht")
                || ack.to_ascii_lowercase().contains("denied")
                || ack.to_ascii_lowercase().contains("autorisiert")
                || ack.to_ascii_lowercase().contains("unauth"),
            "unexpected ack for unauthorized sender: {ack}"
        );
    }
}

#[test]
fn telegram_approval_callback_rejects_invalid_decision() {
    let upd = json!({
        "callback_query": {
            "id": "cb-3",
            "from": {"id": 111},
            "data": "approve:req-1:invalid_action"
        }
    });
    assert!(TelegramAdapter::parse_approval_callback(&upd).is_none());
}

#[test]
fn telegram_approval_callback_rejects_missing_prefix() {
    let upd = json!({
        "callback_query": {
            "id": "cb-4",
            "from": {"id": 111},
            "data": "other:req-1:once"
        }
    });
    assert!(TelegramAdapter::parse_approval_callback(&upd).is_none());
}

#[test]
fn discord_allowlist_requires_at_prefix_for_username() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("messaging.discord.allowlist", "plain_name").unwrap();
    // Without `@` prefix, Discord allowlist only matches exact user_id, never username!
    assert!(!is_platform_sender_authorized(&db, "discord", "999", Some("plain_name")));
    assert!(is_platform_sender_authorized(&db, "discord", "plain_name", None));
}

#[test]
fn teams_allowlist_bot_framework_29_id_rules() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("teams.allowed_senders", "29:bfUser123").unwrap();
    assert!(is_platform_sender_authorized(&db, "teams", "29:bfUser123", None));
    assert!(is_platform_sender_authorized(&db, "teams", "aad-x", Some("29:bfUser123")));
    assert!(!is_platform_sender_authorized(&db, "teams", "aad-x", Some("29:other")));
    assert!(!is_platform_sender_authorized(&db, "teams", "29:BFUSER123", None));
}

#[test]
fn irc_allowlist_nick_only_vs_hostmask() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("irc.allowed_senders", "bob, carol!c@good.org").unwrap();
    assert!(is_platform_sender_authorized(&db, "irc", "Bob", Some("Bob!b@any.host")));
    assert!(is_platform_sender_authorized(&db, "irc", "Carol", Some("Carol!c@good.org")));
    assert!(!is_platform_sender_authorized(&db, "irc", "Carol", Some("Carol!c@evil.org")));
    assert!(!is_platform_sender_authorized(&db, "irc", "Carol", None));
}

#[test]
fn signal_allowlist_uuid_case_insensitive_match() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("signal.allowed_users", "A1B2C3D4-E5F6-7890-ABCD-1234567890AB").unwrap();
    assert!(is_platform_sender_authorized(&db, "signal", "a1b2c3d4-e5f6-7890-abcd-1234567890ab", None));
    assert!(!is_platform_sender_authorized(&db, "signal", "00000000-0000-0000-0000-000000000000", None));
}

#[test]
fn simplex_allowlist_strips_both_simplex_and_contact_prefixes() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("simplex.allowed_senders", "simplex:contact:108").unwrap();
    assert!(is_platform_sender_authorized(&db, "simplex", "108", None));
    assert!(is_platform_sender_authorized(&db, "simplex", "contact:108", None));
    assert!(is_platform_sender_authorized(&db, "simplex", "simplex:108", None));
    assert!(!is_platform_sender_authorized(&db, "simplex", "109", None));
}

#[test]
fn google_chat_allowlist_matches_verified_email_in_uid_or_username() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("google_chat.allowed_senders", "dave@example.com").unwrap();
    assert!(is_platform_sender_authorized(&db, "google_chat", "Dave@Example.COM", None));
    assert!(is_platform_sender_authorized(&db, "google_chat", "users/5", Some("DAVE@example.com")));
    assert!(!is_platform_sender_authorized(&db, "google_chat", "users/5", Some("evil@example.com")));
}

#[test]
fn bluebubbles_allowlist_apple_id_email_case_insensitive() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("bluebubbles.allowed_senders", "iMessage;-;Alice@iCloud.COM").unwrap();
    assert!(is_platform_sender_authorized(&db, "bluebubbles", "alice@icloud.com", None));
    assert!(is_platform_sender_authorized(&db, "bluebubbles", "imessage:ALICE@ICLOUD.COM", None));
    assert!(!is_platform_sender_authorized(&db, "bluebubbles", "bob@icloud.com", None));
}

#[test]
fn slack_allowlist_matches_at_username_and_exact_uid() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("messaging.slack.allowlist", "@alice, U01ABC").unwrap();
    assert!(is_platform_sender_authorized(&db, "slack", "U01ABC", None));
    assert!(is_platform_sender_authorized(&db, "slack", "U999", Some("alice")));
    assert!(!is_platform_sender_authorized(&db, "slack", "U999", Some("Alice")));
}

#[test]
fn line_allowlist_case_sensitive_user_id() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("line.allowed_senders", "line:Uabc123").unwrap();
    assert!(is_platform_sender_authorized(&db, "line", "Uabc123", None));
    assert!(is_platform_sender_authorized(&db, "line", "LINE:Uabc123", None));
    assert!(!is_platform_sender_authorized(&db, "line", "uabc123", None));
}

#[test]
fn mattermost_allowlist_prefix_stripping() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("mattermost.allowed_senders", "MATTERMOST:mm_42").unwrap();
    assert!(is_platform_sender_authorized(&db, "mattermost", "mm_42", None));
    assert!(is_platform_sender_authorized(&db, "mattermost", "mattermost:mm_42", None));
    assert!(!is_platform_sender_authorized(&db, "mattermost", "mm_43", None));
}

#[test]
fn unknown_platform_allowlist_exact_uid_only_no_username_spoof() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("messaging.custom_bridge.allowlist", "uid_good").unwrap();
    assert!(is_platform_sender_authorized(&db, "custom_bridge", "uid_good", None));
    assert!(!is_platform_sender_authorized(&db, "custom_bridge", "uid_evil", Some("uid_good")));
}

#[test]
fn telegram_allowlist_accepts_all_config_key_aliases() {
    let db = StateDb::open_in_memory().unwrap();
    db.set_config("telegram.allowed_users", "u1").unwrap();
    db.set_config("telegram.allowed_senders", "u2").unwrap();
    db.set_config("telegram.allow_from", "u3").unwrap();
    db.set_config("messaging.telegram.allowlist", "u4").unwrap();
    for u in ["u1", "u2", "u3", "u4"] {
        assert!(is_platform_sender_authorized(&db, "telegram", u, None));
    }
    assert!(!is_platform_sender_authorized(&db, "telegram", "u5", None));
}

// ============================================================================
// Section 12: Core helpers (chunk_message, constant_time_eq, allowlist, config_bool) (32 tests)
// ============================================================================

macro_rules! chunk_message_tests {
    ($($name:ident => $text:expr, $max:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                let got = chunk_message($text, $max);
                let exp: Vec<&str> = $expected;
                assert_eq!(got, exp);
            }
        )*
    };
}

chunk_message_tests! {
    chunk_empty => "", 10, vec![""];
    chunk_zero_cap => "hello world", 0, vec!["hello world"];
    chunk_shorter_than_cap => "hello", 10, vec!["hello"];
    chunk_exact_cap => "hello", 5, vec!["hello"];
    chunk_splits_at_newline => "abc\ndef", 5, vec!["abc", "def"];
    chunk_splits_at_space => "hello world!", 7, vec!["hello ", "world!"];
    chunk_hard_split_no_space => "abcdefghij", 4, vec!["abcd", "efgh", "ij"];
    chunk_utf8_umlauts => "äöüßäöüß", 3, vec!["äöü", "ßäö", "üß"];
    chunk_utf8_emoji => "🚀🔥💻🎉✨", 2, vec!["🚀🔥", "💻🎉", "✨"];
    chunk_utf8_cjk => "你好世界测试", 2, vec!["你好", "世界", "测试"];
    chunk_only_newlines_prefix => "\n\n\nXYZ", 4, vec!["\n\n\nX", "YZ"];
    chunk_cap_one => "ä🚀a", 1, vec!["ä", "🚀", "a"];
}

macro_rules! constant_time_eq_tests {
    ($($name:ident => $a:expr, $b:expr, $eq:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(constant_time_eq($a, $b), $eq);
            }
        )*
    };
}

constant_time_eq_tests! {
    ct_eq_empty => b"", b"", true;
    ct_eq_same => b"secret-token-123", b"secret-token-123", true;
    ct_eq_diff_last_byte => b"secret-token-123", b"secret-token-124", false;
    ct_eq_diff_first_byte => b"Secret-token-123", b"secret-token-123", false;
    ct_eq_diff_len_prefix => b"secret", b"secret1", false;
    ct_eq_diff_len_empty => b"", b"a", false;
    ct_eq_utf8 => "äöü🚀".as_bytes(), "äöü🚀".as_bytes(), true;
    ct_eq_binary => &[0u8, 255, 128, 1], &[0u8, 255, 128, 2], false;
}

macro_rules! config_bool_tests {
    ($($name:ident => $val:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                let mut m = HashMap::new();
                m.insert("flag".into(), $val.into());
                assert_eq!(config_bool(&m, "flag"), $expected);
            }
        )*
    };
}

config_bool_tests! {
    cfg_bool_true_lower => "true", true;
    cfg_bool_true_upper => "TRUE", true;
    cfg_bool_true_padded => "  True  ", true;
    cfg_bool_one => "1", true;
    cfg_bool_false => "false", false;
    cfg_bool_zero => "0", false;
    cfg_bool_yes_not_enabled => "yes", false;
    cfg_bool_empty => "", false;
}

#[test]
fn config_bool_missing_key_is_false() {
    let m = HashMap::new();
    assert!(!config_bool(&m, "missing"));
}

#[test]
fn configured_allowlist_entries_deduplicates_and_trims() {
    let mut m = HashMap::new();
    m.insert("messaging.slack.allowlist".into(), " U1 , U2 , , U1 ".into());
    m.insert("slack.allowed_users".into(), "U2, U3".into());
    let entries = configured_allowlist_entries(&m, "SLACK");
    assert_eq!(entries, vec!["U1", "U2", "U3"]);
}

#[test]
fn configured_allowlist_entries_empty_platform_returns_empty() {
    let mut m = HashMap::new();
    m.insert("messaging..allowlist".into(), "u1".into());
    assert!(configured_allowlist_entries(&m, "   ").is_empty());
}

#[test]
fn platform_message_session_id_format() {
    let pm = PlatformMessage {
        platform: "telegram".into(),
        chat_id: "chat-42".into(),
        user_id: "u1".into(),
        username: None,
        text: "hi".into(),
        reply_to_message_id: None,
        timestamp: 0.0,
    };
    assert_eq!(pm.session_id(), "telegram:chat-42");
}

// ============================================================================
// Section 13: Additional cross-adapter security edge cases (64 tests)
// ============================================================================

macro_rules! extra_platform_session_id_tests {
    ($($name:ident => $p:expr, $chat:expr, $expected:expr;)*) => {
        $(
            #[test]
            fn $name() {
                let pm = PlatformMessage {
                    platform: $p.into(),
                    chat_id: $chat.into(),
                    user_id: "u".into(),
                    username: None,
                    text: "t".into(),
                    reply_to_message_id: None,
                    timestamp: 1.0,
                };
                assert_eq!(pm.session_id(), $expected);
            }
        )*
    };
}

extra_platform_session_id_tests! {
    sess_id_telegram => "telegram", "12345", "telegram:12345";
    sess_id_discord => "discord", "98765", "discord:98765";
    sess_id_slack => "slack", "C01ABC", "slack:C01ABC";
    sess_id_matrix => "matrix", "!room:org", "matrix:!room:org";
    sess_id_signal => "signal", "+49151999", "signal:+49151999";
    sess_id_email => "email", "a@b.com", "email:a@b.com";
    sess_id_whatsapp => "whatsapp", "49170@c.us", "whatsapp:49170@c.us";
    sess_id_whatsapp_cloud => "whatsapp_cloud", "+49170", "whatsapp_cloud:+49170";
    sess_id_teams => "teams", "conv-1", "teams:conv-1";
    sess_id_google_chat => "google_chat", "spaces/S1", "google_chat:spaces/S1";
    sess_id_irc => "irc", "#rust", "irc:#rust";
    sess_id_line => "line", "U123", "line:U123";
    sess_id_mattermost => "mattermost", "ch1", "mattermost:ch1";
    sess_id_ntfy => "ntfy", "alerts", "ntfy:alerts";
    sess_id_bluebubbles => "bluebubbles", "iMessage;-;+1", "bluebubbles:iMessage;-;+1";
    sess_id_simplex => "simplex", "contact:1", "simplex:contact:1";
}

macro_rules! extra_allowlist_alias_key_tests {
    ($($name:ident => $p:expr, $key:expr;)*) => {
        $(
            #[test]
            fn $name() {
                let db = StateDb::open_in_memory().unwrap();
                db.set_config($key, "exact_uid_77").unwrap();
                assert!(is_platform_sender_authorized(&db, $p, "exact_uid_77", None));
                assert!(!is_platform_sender_authorized(&db, $p, "exact_uid_99", None));
            }
        )*
    };
}

extra_allowlist_alias_key_tests! {
    alias_allowed_users_telegram => "telegram", "telegram.allowed_users";
    alias_allowed_senders_telegram => "telegram", "telegram.allowed_senders";
    alias_allow_from_telegram => "telegram", "telegram.allow_from";
    alias_allowed_users_discord => "discord", "discord.allowed_users";
    alias_allowed_senders_discord => "discord", "discord.allowed_senders";
    alias_allow_from_discord => "discord", "discord.allow_from";
    alias_allowed_users_slack => "slack", "slack.allowed_users";
    alias_allowed_senders_slack => "slack", "slack.allowed_senders";
    alias_allow_from_slack => "slack", "slack.allow_from";
    alias_allowed_users_matrix => "matrix", "matrix.allowed_users";
    alias_allowed_senders_matrix => "matrix", "matrix.allowed_senders";
    alias_allow_from_matrix => "matrix", "matrix.allow_from";
    alias_allowed_users_signal => "signal", "signal.allowed_users";
    alias_allowed_senders_signal => "signal", "signal.allowed_senders";
    alias_allow_from_signal => "signal", "signal.allow_from";
    alias_allowed_users_email => "email", "email.allowed_users";
    alias_allowed_senders_email => "email", "email.allowed_senders";
    alias_allow_from_email => "email", "email.allow_from";
    alias_allowed_users_whatsapp => "whatsapp", "whatsapp.allowed_users";
    alias_allowed_senders_whatsapp => "whatsapp", "whatsapp.allowed_senders";
    alias_allow_from_whatsapp => "whatsapp", "whatsapp.allow_from";
    alias_allowed_users_wa_cloud => "whatsapp_cloud", "whatsapp_cloud.allowed_users";
    alias_allowed_senders_wa_cloud => "whatsapp_cloud", "whatsapp_cloud.allowed_senders";
    alias_allow_from_wa_cloud => "whatsapp_cloud", "whatsapp_cloud.allow_from";
    alias_allowed_users_teams => "teams", "teams.allowed_users";
    alias_allowed_senders_teams => "teams", "teams.allowed_senders";
    alias_allow_from_teams => "teams", "teams.allow_from";
    alias_allowed_users_gchat => "google_chat", "google_chat.allowed_users";
    alias_allowed_senders_gchat => "google_chat", "google_chat.allowed_senders";
    alias_allow_from_gchat => "google_chat", "google_chat.allow_from";
    alias_allowed_users_irc => "irc", "irc.allowed_users";
    alias_allowed_senders_irc => "irc", "irc.allowed_senders";
    alias_allow_from_irc => "irc", "irc.allow_from";
    alias_allowed_users_line => "line", "line.allowed_users";
    alias_allowed_senders_line => "line", "line.allowed_senders";
    alias_allow_from_line => "line", "line.allow_from";
    alias_allowed_users_mm => "mattermost", "mattermost.allowed_users";
    alias_allowed_senders_mm => "mattermost", "mattermost.allowed_senders";
    alias_allow_from_mm => "mattermost", "mattermost.allow_from";
    alias_allowed_users_ntfy => "ntfy", "ntfy.allowed_users";
    alias_allowed_senders_ntfy => "ntfy", "ntfy.allowed_senders";
    alias_allow_from_ntfy => "ntfy", "ntfy.allow_from";
    alias_allowed_users_bb => "bluebubbles", "bluebubbles.allowed_users";
    alias_allowed_senders_bb => "bluebubbles", "bluebubbles.allowed_senders";
    alias_allow_from_bb => "bluebubbles", "bluebubbles.allow_from";
    alias_allowed_users_simplex => "simplex", "simplex.allowed_users";
    alias_allowed_senders_simplex => "simplex", "simplex.allowed_senders";
    alias_allow_from_simplex => "simplex", "simplex.allow_from";
}
