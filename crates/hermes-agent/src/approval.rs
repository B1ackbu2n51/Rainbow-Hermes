//! Phase 2.6: Approval-Tiefe — Pattern-Klassifikation + Yolo-Mode + Approval-Wait via Event-Bus.
//!
//! Port der Kernlogik aus dem Original (`tools/approval*.py`):
//! - **Pattern-Klassifikation**: Tool-Calls werden in `Safe` / `Mutating` / `Dangerous` eingeordnet;
//!   destruktive Terminal-Patterns (rm -rf /, DROP TABLE, git push --force, …) sind immer `Dangerous`.
//! - **Approval-Wait**: Bei Bedarf blockiert der Agent auf eine menschliche Entscheidung
//!   (`approve` / `deny` / `approve_pattern`) über den Event-Bus — analog zum Clarify-Muster.
//! - **Yolo-Mode**: Session-/Config-basierter Bypass, der alle Approval-Checks überspringt.

use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// Default-Wartezeit auf die Nutzerentscheidung in Sekunden (config: `security.approval_timeout`).
pub const APPROVAL_TIMEOUT_SECS: u64 = 300;

/// Fail-closed Freigabemodus-Parsing (`Manual` für unbekannte/Tippfehler-Werte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMode {
    Manual,
    Smart,
    Auto,
}

impl ApprovalMode {
    pub fn parse(raw: &str) -> Self {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty()
            || matches!(norm.as_str(), "smart" | "intelligent" | "smart approval")
            || (norm.contains("smart") && !norm.contains("immer") && !norm.contains("manual"))
        {
            Self::Smart
        } else if matches!(norm.as_str(), "always" | "manual" | "strict" | "manuell")
            || norm.contains("immer")
        {
            Self::Manual
        } else if matches!(
            norm.as_str(),
            "auto" | "off" | "trust" | "trusted" | "vertrauenswürdig" | "vertrauenswuerdig"
        ) || norm.starts_with("vertrauenswürdig")
            || norm.starts_with("vertrauenswuerdig")
        {
            Self::Auto
        } else {
            // Fail-closed: unbekannte oder vertippte Modi fallen auf Manual zurück.
            Self::Manual
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Nur lesen — keine Freigabe nötig.
    Safe,
    /// Ändert Dateien/Prozesse/Konfiguration — im Modus „immer" blockiert.
    Mutating,
    /// Destruktives Pattern — interaktive Freigabe erforderlich (Modus „smart").
    Dangerous,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Mutating => "mutating",
            RiskLevel::Dangerous => "dangerous",
        }
    }
}

/// true, wenn der Terminal-Befehl ein destruktives Pattern enthält.
/// WP-0.1: Single Source of Truth ist `hermes_tools::guardrails::is_destructive_command`.
pub fn is_dangerous_command(cmd: &str) -> bool {
    hermes_tools::guardrails::is_destructive_command(cmd)
}

/// Ordnet einen Tool-Call in eine Risikostufe ein (Pattern-Klassifikation).
pub fn classify_risk(
    tool_name: &str,
    args: &Value,
    is_read_only_cmd: impl Fn(&str) -> bool,
) -> RiskLevel {
    match tool_name {
        // Reine Lese-/Such-Tools
        "fs_read" | "search_files" | "session_search" | "web_search" | "web_extract" => {
            RiskLevel::Safe
        }
        // Datei-Mutationen & Computer/UI/Messenger/Browser/Inter-Agent-Eingriffe
        "fs_write"
        | "patch"
        | "computer_use"
        | "send_message"
        | "send_session_message"
        | "react_to_message"
        | "browser_exec"
        | "browser_cdp"
        | "browser_dialog"
        | "browser_vault"
        | "delegate_task"
        | "desktop_project"
        | "manage_connections"
        | "discord"
        | "discord_admin"
        | "feishu_drive_reply_comment"
        | "feishu_drive_add_comment"
        | "yb_send_dm"
        | "yb_send_sticker"
        | "image_generate"
        | "video_generate"
        | "xai_video_edit"
        | "xai_video_extend"
        | "kanban_create"
        | "kanban_update"
        | "kanban_move"
        | "kanban_complete"
        | "kanban_block"
        | "kanban_unblock"
        | "kanban_delete"
        | "kanban_attach"
        | "kanban_attach_url"
        | "kanban_handoff"
        | "kanban_reconcile"
        | "kanban_comment"
        | "kanban_claim"
        | "kanban_request_review"
        | "kanban_request_changes"
        | "kanban_link"
        | "kanban_schedule" => RiskLevel::Mutating,
        // Persistentes Gedächtnis: nur Lesen ist Safe, Schreiben ist Mutating
        "memory" => {
            let action = args["action"].as_str().unwrap_or("read").to_ascii_lowercase();
            match action.as_str() {
                "read" | "list" | "get" => RiskLevel::Safe,
                _ => RiskLevel::Mutating,
            }
        }
        // Autonome Goals: list/get sind Safe, Mutationen sind Mutating
        "goal_manage" => {
            let action = args["action"].as_str().unwrap_or("list").to_ascii_lowercase();
            match action.as_str() {
                "list" | "get" => RiskLevel::Safe,
                _ => RiskLevel::Mutating,
            }
        }
        // Skill-Verwaltung: scan ist Safe, Erstellen/Ändern/Löschen sind Mutating
        "skill_manage" => {
            let action = args["action"].as_str().unwrap_or("scan").to_ascii_lowercase();
            match action.as_str() {
                "scan" | "list" => RiskLevel::Safe,
                _ => RiskLevel::Mutating,
            }
        }
        // E-Mail / SMS: Lesen Safe, externes Senden Dangerous (irreversibler Außenkontakt)
        "email_read" => RiskLevel::Safe,
        "email_send" | "sms_send" => RiskLevel::Dangerous,
        // Externe MCP-Tools können beliebige Seiteneffekte haben
        name if name.starts_with("mcp__") => RiskLevel::Mutating,
        // Code-Ausführung kann das Dateisystem ändern
        "execute_code" => RiskLevel::Mutating,
        // Prozess-Steuerung (kill/close verändert Zustand)
        "process_manage" => {
            let action = args["action"].as_str().unwrap_or("list");
            match action {
                "poll" | "log" | "wait" | "list" => RiskLevel::Safe,
                _ => RiskLevel::Mutating,
            }
        }
        // Terminal: read-only-Check + Dangerous-Patterns
        "terminal_exec" => {
            let cmd = args["cmd"]
                .as_str()
                .or_else(|| args["command"].as_str())
                .unwrap_or("");
            if is_dangerous_command(cmd) {
                RiskLevel::Dangerous
            } else if is_read_only_cmd(cmd) {
                RiskLevel::Safe
            } else {
                RiskLevel::Mutating
            }
        }
        // Alles andere (todo_list, clarify, …): keine Dateisystem-Mutation
        _ => RiskLevel::Safe,
    }
}

// ── Approval-Wait-Registry (Muster wie Clarify) ────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
    /// Freigibt dieses Pattern für die Session (Auto-Approve bei Wiederholung).
    ApprovePattern,
}

impl ApprovalDecision {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "approve" | "once" => Some(ApprovalDecision::Approve),
            "deny" | "reject" => Some(ApprovalDecision::Deny),
            "approve_pattern" | "session" | "always" => Some(ApprovalDecision::ApprovePattern),
            _ => None,
        }
    }
}

struct PendingApproval {
    session_id: String,
    tool_name: String,
    input_summary: String,
    risk: RiskLevel,
    details: Option<Value>,
    tx: tokio::sync::oneshot::Sender<ApprovalDecision>,
}

static APPROVAL_PENDING: std::sync::LazyLock<std::sync::Mutex<HashMap<String, PendingApproval>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Pro Profil+Session freigegebene Patterns (`"<profile>::<session_id>"`, isoliert zwischen Profilen).
static APPROVED_PATTERNS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, HashSet<String>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn approval_lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn current_profile_scope_id() -> String {
    hermes_state::current_scoped_profile_db()
        .map(|db| db.profile_name())
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn scoped_session_key(session_id: &str) -> String {
    format!("{}::{}", current_profile_scope_id(), session_id)
}

/// Pattern-Key für die Auto-Approve-Memory (Tool + normalisierter Eingabe-Prefix).
pub fn pattern_key(tool_name: &str, input_summary: &str) -> String {
    let prefix: String = input_summary.chars().take(80).collect();
    format!("{}::{}", tool_name, prefix)
}

/// true, wenn das Pattern für das aktive Profil + die Session bereits freigegeben wurde.
pub fn is_pattern_approved(session_id: &str, key: &str) -> bool {
    let scoped = scoped_session_key(session_id);
    approval_lock(&APPROVED_PATTERNS)
        .get(&scoped)
        .map(|s| s.contains(key))
        .unwrap_or(false)
}

/// Merkt sich ein freigegebenes Pattern für das aktive Profil + die Session.
pub fn remember_pattern(session_id: &str, key: String) {
    let scoped = scoped_session_key(session_id);
    approval_lock(&APPROVED_PATTERNS)
        .entry(scoped)
        .or_default()
        .insert(key);
}

/// Entfernt ein einzelnes freigegebenes Pattern aus dem Profil+Session-Cache (z. B. nach Widerruf in der UI).
pub fn forget_pattern(session_id: &str, key: &str) {
    let scoped = scoped_session_key(session_id);
    let mut guard = approval_lock(&APPROVED_PATTERNS);
    if let Some(set) = guard.get_mut(&scoped) {
        set.remove(key);
        if set.is_empty() {
            guard.remove(&scoped);
        }
    }
}

/// Löscht gecachte Patterns einer Session oder aller Sessions im aktuell gescopten Profil.
pub fn clear_session_patterns(session_id: Option<&str>) {
    let mut guard = approval_lock(&APPROVED_PATTERNS);
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        let scoped = scoped_session_key(sid);
        guard.remove(&scoped);
    } else {
        let prefix = format!("{}::", current_profile_scope_id());
        guard.retain(|k, _| !k.starts_with(&prefix));
    }
}

/// Lädt persistierte `(session_id, pattern_key)`-Einträge aus SQLite in den Profil-gescopten In-Memory-Cache.
pub fn hydrate_patterns(entries: &[(String, String)]) {
    if entries.is_empty() {
        return;
    }
    let scope = current_profile_scope_id();
    let mut guard = approval_lock(&APPROVED_PATTERNS);
    for (sid, key) in entries {
        guard
            .entry(format!("{scope}::{sid}"))
            .or_default()
            .insert(key.clone());
    }
}

/// Alle ausstehenden Approval-Anfragen (für `GET /api/approvals/pending`).
pub fn pending_approvals() -> Vec<Value> {
    let guard = approval_lock(&APPROVAL_PENDING);
    guard
        .iter()
        .map(|(id, p)| {
            json!({
                "id": id,
                "session_id": p.session_id,
                "tool_name": p.tool_name,
                "input_summary": p.input_summary,
                "risk_level": p.risk.as_str(),
                "details": p.details,
            })
        })
        .collect()
}

/// Callback-Signatur für externe Approval-Notifier (z. B. Telegram Inline-Buttons).
pub type ApprovalNotifier = std::sync::Arc<
    dyn Fn(String, String, String, String, RiskLevel) + Send + Sync,
>;

static APPROVAL_NOTIFIER: std::sync::LazyLock<std::sync::Mutex<Option<ApprovalNotifier>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Registriert einen globalen Notifier, der bei neuen Approval-Anfragen (z. B. für `telegram:<chat_id>`)
/// aufgerufen wird.
pub fn register_approval_notifier(notifier: ApprovalNotifier) {
    *approval_lock(&APPROVAL_NOTIFIER) = Some(notifier);
}

/// Beantwortet eine ausstehende Approval-Anfrage. `false` = unbekannt/abgelaufen.
pub fn answer_approval(id: &str, decision: ApprovalDecision) -> bool {
    let entry = approval_lock(&APPROVAL_PENDING).remove(id);
    match entry {
        Some(e) => e.tx.send(decision).is_ok(),
        None => false,
    }
}

/// Beantwortet eine ausstehende Approval-Anfrage nur dann, wenn sie genau zur `expected_session_id`
/// gehört (verhindert Cross-Chat-/Cross-Session-Approval-Hijacking z. B. über Telegram-Callbacks).
pub fn answer_approval_for_session(
    id: &str,
    expected_session_id: &str,
    decision: ApprovalDecision,
) -> bool {
    let mut guard = approval_lock(&APPROVAL_PENDING);
    let matches_session = guard
        .get(id)
        .is_some_and(|p| p.session_id == expected_session_id);
    if !matches_session {
        return false;
    }
    match guard.remove(id) {
        Some(e) => e.tx.send(decision).is_ok(),
        None => false,
    }
}

/// Session-gefilterte ausstehende Approval-Anfragen (für OpenRPC `approval.pending` & `open_requests`).
pub fn pending_approvals_for_session(session_id: &str) -> Vec<Value> {
    let guard = approval_lock(&APPROVAL_PENDING);
    guard
        .iter()
        .filter(|(_, p)| session_id.is_empty() || p.session_id == session_id)
        .map(|(id, p)| {
            json!({
                "id": id,
                "request_id": id,
                "session_id": p.session_id,
                "tool_name": p.tool_name,
                "input_summary": p.input_summary,
                "risk_level": p.risk.as_str(),
                "details": p.details,
            })
        })
        .collect()
}

/// Beantwortet gezielt eine oder alle Approvals (OpenRPC `approval.respond`-Semantik).
pub fn respond_approvals(
    session_id: Option<&str>,
    request_id: Option<&str>,
    decision: ApprovalDecision,
    all: bool,
) -> usize {
    if let Some(req_id) = request_id.filter(|s| !s.trim().is_empty()) {
        return usize::from(answer_approval(req_id, decision));
    }
    let sid = session_id.unwrap_or("").trim();
    let mut guard = approval_lock(&APPROVAL_PENDING);
    let ids: Vec<String> = guard
        .iter()
        .filter(|(_, p)| sid.is_empty() || p.session_id == sid)
        .map(|(id, _)| id.clone())
        .collect();
    let targets: Vec<String> = if all {
        ids
    } else {
        ids.into_iter().take(1).collect()
    };
    let mut resolved = 0usize;
    for id in targets {
        if let Some(entry) = guard.remove(&id)
            && entry.tx.send(decision).is_ok()
        {
            resolved += 1;
        }
    }
    resolved
}

/// Storniert eine ausstehende Approval-Anfrage (→ Deny).
pub fn cancel_approval(id: &str) -> bool {
    answer_approval(id, ApprovalDecision::Deny)
}

/// Wartet auf die menschliche Entscheidung und emittiert `approval_pending` über den
/// Agent-Event-Hook. `None` = Timeout (wird vom Caller als Ablehnung behandelt).
pub async fn request_approval(
    session_id: &str,
    tool_name: &str,
    input_summary: &str,
    risk: RiskLevel,
    timeout_secs: u64,
) -> Option<ApprovalDecision> {
    request_approval_with_details(
        session_id,
        tool_name,
        input_summary,
        risk,
        timeout_secs,
        None,
    )
    .await
}

/// Erweiterte Approval-Anfrage mit strukturierten UI-Details (z. B. Diff-/Datei-/Befehlsvorschau).
pub async fn request_approval_with_details(
    session_id: &str,
    tool_name: &str,
    input_summary: &str,
    risk: RiskLevel,
    timeout_secs: u64,
    details: Option<Value>,
) -> Option<ApprovalDecision> {
    let id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = tokio::sync::oneshot::channel::<ApprovalDecision>();

    {
        let mut guard = approval_lock(&APPROVAL_PENDING);
        guard.insert(
            id.clone(),
            PendingApproval {
                session_id: session_id.to_string(),
                tool_name: tool_name.to_string(),
                input_summary: input_summary.to_string(),
                risk,
                details: details.clone(),
                tx,
            },
        );
    }

    // Event an Gateway/UI (Hook wird im Gateway an den WS-Broadcast verdrahtet)
    super::emit_agent_event(json!({
        "type": "approval_pending",
        "id": id,
        "session_id": session_id,
        "tool_name": tool_name,
        "input_summary": input_summary,
        "risk_level": risk.as_str(),
        "details": details,
        "timestamp": chrono::Utc::now().to_rfc3339()
    }));

    // Optionaler Plattform-Notifier (z. B. Telegram Inline-Keyboard für `telegram:<chat_id>`).
    if let Some(notifier) = approval_lock(&APPROVAL_NOTIFIER).clone() {
        notifier(
            id.clone(),
            session_id.to_string(),
            tool_name.to_string(),
            input_summary.to_string(),
            risk,
        );
    }

    tokio::select! {
        // Sender dropped (z. B. Turn-Abort) → res.ok() = None → als Deny behandeln
        res = rx => res.ok(),
        _ = tokio::time::sleep(std::time::Duration::from_secs(timeout_secs)) => {
            approval_lock(&APPROVAL_PENDING).remove(&id);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ro(_cmd: &str) -> bool {
        false // Tests nutzen explizite read-only=false, außer wo geprüft
    }

    #[test]
    fn test_classify_safe_tools() {
        assert_eq!(classify_risk("fs_read", &json!({}), ro), RiskLevel::Safe);
        assert_eq!(
            classify_risk("search_files", &json!({}), ro),
            RiskLevel::Safe
        );
        assert_eq!(classify_risk("web_search", &json!({}), ro), RiskLevel::Safe);
    }

    #[test]
    fn test_classify_mutating_tools() {
        assert_eq!(
            classify_risk("fs_write", &json!({"path": "a.txt"}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(classify_risk("patch", &json!({}), ro), RiskLevel::Mutating);
        assert_eq!(
            classify_risk("execute_code", &json!({}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(
            classify_risk("process_manage", &json!({"action": "kill"}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(
            classify_risk("process_manage", &json!({"action": "poll"}), ro),
            RiskLevel::Safe
        );
        assert_eq!(
            classify_risk("computer_use", &json!({"action": "click"}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(
            classify_risk("send_message", &json!({"platform": "telegram"}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(
            classify_risk("browser_vault", &json!({"action": "fill"}), ro),
            RiskLevel::Mutating
        );
        assert_eq!(
            classify_risk("discord_admin", &json!({"action": "ban"}), ro),
            RiskLevel::Mutating
        );
    }

    #[test]
    fn test_classify_terminal_read_only() {
        let is_ro = |cmd: &str| cmd.starts_with("ls ") || cmd.starts_with("git status");
        assert_eq!(
            classify_risk("terminal_exec", &json!({"cmd": "ls -la"}), is_ro),
            RiskLevel::Safe
        );
        assert_eq!(
            classify_risk("terminal_exec", &json!({"cmd": "cargo build"}), is_ro),
            RiskLevel::Mutating
        );
    }

    #[test]
    fn test_dangerous_patterns() {
        let cases = [
            ("rm -rf /", true),
            ("rm -rf ~", true),
            ("DROP TABLE users;", true),
            ("git push --force origin main", true),
            ("git reset --hard HEAD~1", true),
            ("mkfs.ext4 /dev/sda1", true),
            ("dd if=/dev/zero of=/dev/sda", true),
            (":(){ :|:& };:", true),
            ("shutdown now", true),
            ("cargo build --release", false),
            ("git push origin main", false),
            ("rm file.txt", false),
        ];
        for (cmd, expected) in cases {
            assert_eq!(
                is_dangerous_command(cmd),
                expected,
                "Pattern-Fehler für: {}",
                cmd
            );
        }
    }

    #[test]
    fn test_pattern_key_and_memory() {
        let key = pattern_key("terminal_exec", "rm -rf /tmp/test");
        assert!(!is_pattern_approved("sess1", &key));
        remember_pattern("sess1", key.clone());
        assert!(is_pattern_approved("sess1", &key));
        assert!(
            !is_pattern_approved("sess2", &key),
            "Memory ist pro Session getrennt"
        );
    }

    #[test]
    fn test_approval_mode_parse_fail_closed() {
        assert_eq!(ApprovalMode::parse(""), ApprovalMode::Smart);
        assert_eq!(ApprovalMode::parse("smart"), ApprovalMode::Smart);
        assert_eq!(ApprovalMode::parse("Smart Approval"), ApprovalMode::Smart);
        assert_eq!(ApprovalMode::parse("manual"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("always"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("strict"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("Immer nachfragen"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("auto"), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse("off"), ApprovalMode::Auto);
        assert_eq!(ApprovalMode::parse("Vertrauenswürdig (Auto)"), ApprovalMode::Auto);
        // Unbekannte / Tippfehler / "untrusted" müssen fail-closed auf Manual landen:
        assert_eq!(ApprovalMode::parse("untrusted"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("strcit"), ApprovalMode::Manual);
        assert_eq!(ApprovalMode::parse("unknown_mode"), ApprovalMode::Manual);
    }

    #[test]
    fn test_answer_unknown_approval() {
        assert!(!answer_approval("unknown-id", ApprovalDecision::Approve));
    }

    #[test]
    fn test_openrpc_choice_aliases_and_batch_respond() {
        assert_eq!(ApprovalDecision::parse("once"), Some(ApprovalDecision::Approve));
        assert_eq!(ApprovalDecision::parse("session"), Some(ApprovalDecision::ApprovePattern));
        assert_eq!(ApprovalDecision::parse("ALWAYS"), Some(ApprovalDecision::ApprovePattern));
        assert_eq!(ApprovalDecision::parse("deny"), Some(ApprovalDecision::Deny));
        assert_eq!(ApprovalDecision::parse("invalid"), None);
    }

    #[tokio::test]
    async fn test_pending_approval_serializes_details() {
        let task = tokio::spawn(request_approval_with_details(
            "sess-det",
            "patch",
            "patch src/main.rs",
            RiskLevel::Mutating,
            5,
            Some(json!({
                "kind": "diff",
                "path": "src/main.rs",
                "diff": "--- src/main.rs\n-old\n+new"
            })),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let list = pending_approvals_for_session("sess-det");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["details"]["kind"], "diff");
        assert_eq!(list[0]["details"]["path"], "src/main.rs");
        let id = list[0]["id"].as_str().unwrap().to_string();
        assert!(answer_approval(&id, ApprovalDecision::Approve));
        assert_eq!(task.await.unwrap(), Some(ApprovalDecision::Approve));
    }

    #[test]
    fn test_forget_and_clear_approved_patterns() {
        hydrate_patterns(&[
            ("s_fg1".to_string(), "terminal_exec::cargo test".to_string()),
            ("s_fg2".to_string(), "patch::src/lib.rs".to_string()),
        ]);
        assert!(is_pattern_approved("s_fg1", "terminal_exec::cargo test"));
        assert!(is_pattern_approved("s_fg2", "patch::src/lib.rs"));

        forget_pattern("s_fg1", "terminal_exec::cargo test");
        assert!(!is_pattern_approved("s_fg1", "terminal_exec::cargo test"));
        assert!(is_pattern_approved("s_fg2", "patch::src/lib.rs"));

        clear_session_patterns(Some("s_fg2"));
        assert!(!is_pattern_approved("s_fg2", "patch::src/lib.rs"));
    }

    #[test]
    fn test_approved_patterns_are_isolated_across_profiles() {
        let tmp = std::env::temp_dir().join(format!("hermes_appr_prof_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(tmp.clone());

        let db_a = std::sync::Arc::new(
            hermes_state::StateDb::open_for_profile("prof_alpha_iso", tmp.join("a.db")).unwrap(),
        );
        let db_b = std::sync::Arc::new(
            hermes_state::StateDb::open_for_profile("prof_beta_iso", tmp.join("b.db")).unwrap(),
        );
        let sid = "shared-session-id";
        let key = pattern_key("terminal_exec", "cargo test --workspace");

        hermes_state::sync_scope_profile_db(std::sync::Arc::clone(&db_a), || {
            assert!(!is_pattern_approved(sid, &key));
            remember_pattern(sid, key.clone());
            assert!(is_pattern_approved(sid, &key));
        });

        hermes_state::sync_scope_profile_db(std::sync::Arc::clone(&db_b), || {
            assert!(
                !is_pattern_approved(sid, &key),
                "Pattern approved in Profile A must NEVER auto-approve in Profile B"
            );
            // Clearing all patterns in Profile B must NOT affect Profile A
            clear_session_patterns(None);
        });

        assert!(
            !is_pattern_approved(sid, &key),
            "Pattern approved in Profile A must not bleed into default profile"
        );

        hermes_state::sync_scope_profile_db(db_a, || {
            assert!(is_pattern_approved(sid, &key));
            clear_session_patterns(Some(sid));
            assert!(!is_pattern_approved(sid, &key));
        });
    }
}
