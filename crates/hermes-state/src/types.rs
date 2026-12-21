use hermes_types::Message;
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub source: String,
    pub model: Option<String>,
    pub last_activity_at: f64,
    pub message_count: i64,
    pub title: Option<String>,
    pub pinned: bool,
    /// Phase 4: Parent-Session (Delegation/Branch) — für die Starmap.
    #[serde(default)]
    pub parent_session_id: Option<String>,
    /// v0.6.3: Letzte übernommene Nachrichten-ID in der geforkten Session (für Fork-Punkt-Trenner).
    #[serde(default)]
    pub fork_point_msg_id: Option<i64>,
    /// v0.6.3: Nachrichten-ID in der Ursprungs-Session, ab der geforkt wurde.
    #[serde(default)]
    pub parent_fork_msg_id: Option<i64>,
}

/// Stage B: Vault-Eintrag (Credential/Secret). `value` wird nur bei `include_values=true` geliefert.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VaultItem {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub updated_at: f64,
}

/// Per-message usage and model metadata stored alongside assistant messages.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MessageMeta {
    pub model: Option<String>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub tps: Option<f64>,
}

/// Paket 2: Persistenter Sicherheits-Audit-Log-Eintrag.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityAuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub session_id: Option<String>,
    pub category: String,
    pub action: String,
    pub tool_name: Option<String>,
    pub risk_level: Option<String>,
    pub detail: String,
}

/// Paket 2: Persistiertes Approval-Pattern für eine Session.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ApprovedPatternRecord {
    pub id: i64,
    pub session_id: String,
    pub pattern_key: String,
    pub tool_name: String,
    pub input_summary: String,
    pub created_at: String,
}

/// Paket 2: Status der lokalen DPAPI-Verschlüsselung für Secrets & Vault.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SecretsEncryptionStatus {
    pub supported: bool,
    pub enabled: bool,
    pub encrypted_config_keys: usize,
    pub plaintext_sensitive_keys: usize,
    pub encrypted_vault_items: usize,
    pub plaintext_vault_items: usize,
}

/// Paket 4: Diagnose- & Wartungs-Statistiken der SQLite-Datenbank.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DbMaintenanceStats {
    pub db_path: Option<String>,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub integrity: String,
    pub session_count: i64,
    pub message_count: i64,
    pub audit_count: i64,
    pub approved_pattern_count: i64,
    pub profile: String,
}

/// Phase 1: Eintrag der Todo-Liste einer Session.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TodoItem {
    pub id: i64,
    pub text: String,
    pub done: bool,
}

/// Phase 2.3: Message-History-Checkpoint (Snapshot-Stand vor einem Tool-Batch).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Checkpoint {
    pub id: i64,
    pub session_id: String,
    pub label: Option<String>,
    /// Rowid der letzten in den Snapshot einbezogenen Nachricht.
    pub last_message_rowid: i64,
    pub message_count: i64,
    pub created_at: f64,
}

/// Phase 2.7: Async-Delegation (Subagent) — Status + Ergebnis einer delegierten Aufgabe.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Delegation {
    pub id: String,
    pub parent_session_id: String,
    /// Session des Subagenten (Live-Transkript via get_messages).
    pub child_session_id: String,
    pub goal: String,
    pub context: Option<String>,
    /// running | completed | failed | stopped | timed_out
    pub status: String,
    pub result_summary: Option<String>,
    pub error: Option<String>,
    pub created_at: f64,
    pub finished_at: Option<f64>,
}

/// Phase 3: Delivery-Ledger-Eintrag für Chat-Plattformen (Telegram/Discord/Slack).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlatformDelivery {
    pub id: String,
    pub platform: String,
    pub chat_id: String,
    pub user_id: Option<String>,
    pub content: String,
    /// pending | delivered | failed
    pub status: String,
    pub error: Option<String>,
    pub created_at: f64,
    pub delivered_at: Option<f64>,
}

/// Phase 1: Treffer einer Volltextsuche über Nachrichten (session_search-Tool).
#[derive(Debug, Clone, serde::Serialize)]
pub struct FtsHit {
    pub id: i64,
    pub session_id: String,
    pub role: String,
    pub tool_name: Option<String>,
    pub timestamp: f64,
    /// Kurzer Kontext-Ausschnitt um den Treffer (FTS5-Snippet).
    pub snippet: String,
}

// ── WP-1.2: session_search support types (upstream parity) ────────────────────────────────────

/// One FTS5 discovery hit with session metadata (upstream `_DISCOVER_SEARCH_FIELDS`).
#[derive(Debug, Clone)]
pub struct DiscoverHit {
    pub id: i64,
    pub session_id: String,
    pub role: String,
    pub snippet: String,
    pub timestamp: f64,
    pub tool_name: Option<String>,
    pub source: Option<String>,
    pub model: Option<String>,
    pub session_started: Option<f64>,
}

/// Upstream `get_messages_around`: up to `window` messages either side of an anchor id (ascending).
#[derive(Debug, Clone, Default)]
pub struct MessagesAround {
    pub window: Vec<(i64, Message)>,
    pub messages_before: i64,
    pub messages_after: i64,
}

/// Upstream `get_anchored_view`: anchored window plus session bookends.
#[derive(Debug, Clone, Default)]
pub struct AnchoredView {
    pub window: Vec<(i64, Message)>,
    pub messages_before: i64,
    pub messages_after: i64,
    pub bookend_start: Vec<(i64, Message)>,
    pub bookend_end: Vec<(i64, Message)>,
}

/// One browse row (upstream `list_recent_sessions_bounded`, simplified — see method docs).
#[derive(Debug, Clone)]
pub struct RecentSession {
    pub id: String,
    pub title: Option<String>,
    pub source: String,
    pub started_at: f64,
    pub last_active: f64,
    pub message_count: i64,
    pub preview: String,
}

/// Full session metadata for the session_search tool (upstream `get_session`).
#[derive(Debug, Clone)]
pub struct SessionMeta {
    pub id: String,
    pub title: Option<String>,
    pub source: String,
    pub model: Option<String>,
    pub started_at: f64,
    pub end_reason: Option<String>,
    pub parent_session_id: Option<String>,
}

