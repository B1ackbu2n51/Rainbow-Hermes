use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Deserialize)]
pub(super) struct ClarifyAnswerRequest {
    /// Antworten als Objekt: { qid: Antwort | [Antworten] }
    pub(super) answers: serde_json::Value,
}

#[derive(Deserialize)]
pub(super) struct ApprovalAnswerRequest {
    /// approve | deny | approve_pattern
    pub(super) decision: String,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct ApprovalPendingQuery {
    #[serde(default)]
    pub session_id: Option<String>,
}

// Phase 2.7: Delegationen (Subagents) — Query & Control-Payloads
#[derive(Deserialize, Default)]
pub(super) struct DelegationsQuery {
    #[serde(default)]
    pub(super) session_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct DelegationSteerRequest {
    #[serde(default)]
    pub(super) text: String,
    #[serde(default)]
    pub(super) message: String,
    #[serde(default)]
    pub(super) interrupt: bool,
    #[serde(default)]
    pub(super) attachments: Vec<hermes_types::Attachment>,
}

// Phase 2.4: Stop-Generation & Mid-Turn-Steering
#[derive(Deserialize)]
pub(super) struct ChatAbortRequest {
    pub(super) session_id: String,
}

#[derive(Deserialize)]
pub(super) struct ChatSteerRequest {
    pub(super) session_id: String,
    pub(super) message: String,
    #[serde(default)]
    pub(super) interrupt: bool,
    #[serde(default)]
    pub(super) attachments: Vec<hermes_types::Attachment>,
}

// Phase 3: Delivery-Ledger-Query für die Plattform-Ansicht
#[derive(Deserialize)]
pub(super) struct PlatformDeliveriesQuery {
    pub(super) platform: String,
    pub(super) chat_id: Option<String>,
    pub(super) limit: Option<i64>,
}


#[derive(Deserialize)]
pub struct SetCwdRequest {
    pub cwd: String,
}

#[derive(Deserialize)]
pub struct WorkspacesUpdateRequest {
    /// "add" | "add_readonly_auto" | "check_dirs" | "remove" | "set" | "set_primary" | "set_writable" | "set_always_mount"
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    #[serde(default)]
    pub dismissed_paths: Option<Vec<String>>,
    #[serde(default)]
    pub writable: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
pub struct SandboxPromoteRequest {
    pub rel_path: String,
    #[serde(default)]
    pub target_rel_path: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Deserialize)]
pub struct SandboxFileRelRequest {
    pub rel_path: String,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Deserialize)]
pub struct SandboxFileDownloadQuery {
    pub rel_path: String,
}

#[derive(Deserialize)]
pub struct SetSessionCwdRequest {
    /// `None` oder leerer String setzt die Session zurück auf das globale Standard-Arbeitsverzeichnis.
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct PickFolderRequest {
    #[serde(default)]
    pub initial_dir: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoteTokenQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoteConnectRequest {
    pub token: String,
    pub hostname: Option<String>,
    pub os_info: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoteConsentRequest {
    pub token: String,
    pub approved: bool,
}

#[derive(Deserialize)]
pub struct RemoteAbortRequest {
    pub token: String,
    pub reason: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoteExecRequest {
    pub token: String,
    pub cmd: String,
    pub dir: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoteClientPollQuery {
    pub token: String,
}

#[derive(Deserialize)]
pub struct RemoteClientResultRequest {
    pub token: String,
    pub command_id: String,
    pub output: String,
    pub exit_code: i32,
}

#[derive(Deserialize)]
pub struct RemoteInstallerQuery {
    pub token: Option<String>,
    pub server: Option<String>,
}

#[derive(Deserialize)]
pub struct DiscoverQuery {
    pub host: Option<String>,
    pub lan: Option<bool>,
}

#[derive(Deserialize)]
pub struct ExecRequest {
    pub cmd: String,
    pub dir: Option<String>,
}

#[derive(Deserialize)]
pub struct DirQuery {
    pub path: Option<String>,
}

#[derive(Deserialize)]
pub struct FileQuery {
    pub path: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub bundle_preview: Option<String>,
}

#[derive(Deserialize)]
pub struct ConfigSetRequest {
    pub key: String,
    pub value: String,
}

#[derive(Deserialize)]
pub struct CreateSessionRequest {
    pub id: Option<String>,
    pub source: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Deserialize)]
pub struct PinSessionRequest {
    pub id: String,
    pub pinned: bool,
}

/// Phase 2.3: Rewind-Anfrage — entweder zu einem Checkpoint oder N User-Turns zurück.
#[derive(Deserialize)]
pub struct RewindRequest {
    pub checkpoint_id: Option<i64>,
    pub turns_back: Option<i64>,
}

#[derive(Deserialize)]
pub struct ChatPromptRequest {
    pub session_id: Option<String>,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub attachments: Vec<hermes_types::Attachment>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct SshTunnelRequest {
    pub host: String,
    pub port: Option<u16>,
    pub user: String,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
}

#[derive(Deserialize)]
pub struct MemoryQuery {
    pub file: Option<String>,
}

#[derive(Deserialize)]
pub struct MemorySaveRequest {
    pub file: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct MemoryHygieneApplyRequest {
    pub file: Option<String>,
    pub line_indices: Vec<usize>,
    pub expected_sha256: Option<String>,
}

#[derive(Deserialize)]
pub struct SkillImportRequest {
    pub name: String,
    pub source_path: Option<String>,
    pub content: Option<String>,
    #[serde(default)]
    pub force: Option<bool>,
}

#[derive(Deserialize)]
pub struct SkillToggleRequest {
    pub name: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct SkillGroupToggleRequest {
    pub group: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct SkillDetailsQuery {
    pub name: String,
}

#[derive(Deserialize)]
pub struct SkillSaveRequest {
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub includes: Option<Vec<String>>,
    #[serde(default)]
    pub force: Option<bool>,
}

#[derive(Deserialize)]
pub struct SkillDeleteRequest {
    pub name: String,
    #[serde(default)]
    pub archive: Option<bool>,
}

#[derive(Deserialize)]
pub struct RecordedFramePayload {
    pub data_url: String,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct SkillLearnFromRecordingRequest {
    pub frames: Vec<RecordedFramePayload>,
    #[serde(default)]
    pub transcript: Option<String>,
    #[serde(default)]
    pub goal: Option<String>,
    #[serde(default)]
    pub suggested_name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Deserialize)]
pub struct FileWriteRequest {
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub expected_mtime_ms: Option<u64>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
pub struct PluginActionRequest {
    pub id: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct PluginConfigSaveRequest {
    pub id: String,
    pub settings: Value,
}

#[derive(Deserialize)]
pub struct McpIdPayload {
    pub id: String,
}

#[derive(Deserialize)]
pub struct McpTogglePayload {
    pub id: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct McpAddPayload {
    pub id: String,
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub env: Option<HashMap<String, String>>,
    pub url: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub tools: Option<crate::mcp::ToolsFilter>,
}

#[derive(Deserialize)]
pub struct McpToolsFilterPayload {
    pub id: String,
    #[serde(default)]
    pub tools: Option<crate::mcp::ToolsFilter>,
}

#[derive(Deserialize)]
pub struct ContentPayload {
    pub content: String,
}

#[derive(Deserialize)]
pub struct SaveArtifactPayload {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub ext: Option<String>,
    pub content: String,
}

pub(super) fn emit_bus_json(
    bus: &tokio::sync::broadcast::Sender<String>,
    event_type: &str,
    extra: serde_json::Value,
) {
    let mut obj = match extra {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    obj.insert(
        "type".to_string(),
        serde_json::Value::String(event_type.to_string()),
    );
    obj.insert(
        "timestamp".to_string(),
        serde_json::Value::String(chrono::Utc::now().to_rfc3339()),
    );
    let _ = bus.send(serde_json::Value::Object(obj).to_string());
}

/// WP-4.2: POST /api/mcp/catalog/install — name + optional declared env values.
#[derive(Deserialize)]
pub struct McpCatalogInstallPayload {
    pub name: String,
    /// Env values for the entry's declared `auth.env` vars (closed schema).
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,
    #[serde(default = "mcp_install_default_true")]
    pub enable: bool,
}

fn mcp_install_default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct ToolsetTogglePayload {
    pub id: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct ToolsetPresetPayload {
    pub preset: String,
}

#[derive(Deserialize)]
pub struct ConnectorSavePayload {
    pub id: String,
    pub key: Option<String>,
    pub endpoint: Option<String>,
}

#[derive(Deserialize)]
pub struct MessagingSavePayload {
    pub id: String,
    pub token: Option<String>,
    pub allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct MessagingTogglePayload {
    pub id: String,
    pub running: bool,
}

#[derive(Deserialize)]
pub struct PathPayload {
    pub path: String,
}

#[derive(Deserialize)]
pub struct CronTogglePayload {
    pub id: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct CronIdPayload {
    pub id: String,
}

