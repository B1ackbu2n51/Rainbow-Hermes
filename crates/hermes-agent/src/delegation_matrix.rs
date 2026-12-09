use hermes_state::StateDb;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DelegationMatrixRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub task: String,
    #[serde(default)]
    pub keywords: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub toolset: String,
    #[serde(default)]
    pub instructions: String,
    /// Workspace-Vererbung: `""`/`"inherit"`, `"parent_cwd_only"`, `"readonly_parent"`.
    #[serde(default)]
    pub workspace_scope: String,
    /// Sandbox- & Live-Lease-Policy: `""`/`"ask"`, `"inherit"`, `"strict_sandbox"`, `"inherit_live_lease"`.
    #[serde(default)]
    pub sandbox_policy: String,
    /// Freigabe-Policy: `""`/`"inherit"`, `"ask_always"`, `"deny_mutating"`.
    #[serde(default)]
    pub approval_policy: String,
}

pub fn normalize_workspace_scope(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "inherit" => "inherit",
        "parent_cwd_only" => "parent_cwd_only",
        "readonly_parent" => "readonly_parent",
        _ => "parent_cwd_only",
    }
}

pub fn normalize_sandbox_policy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "ask" => "ask",
        "inherit" => "inherit",
        "strict_sandbox" => "strict_sandbox",
        "inherit_live_lease" => "inherit_live_lease",
        _ => "strict_sandbox",
    }
}

pub fn normalize_approval_policy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "inherit" => "inherit",
        "ask_always" => "ask_always",
        "deny_mutating" => "deny_mutating",
        _ => "ask_always",
    }
}

/// Wendet die aufgelöste Subagent-Vererbungs-Policy (Workspace, Sandbox/Live-Lease, Freigabe)
/// monoton auf die Child-`overrides` an (ein Subagent kann niemals über die Eltern-Grenzen eskalieren).
pub fn apply_subagent_policy_overrides(
    overrides: &mut HashMap<String, String>,
    workspace_scope: &str,
    sandbox_policy: &str,
    approval_policy: &str,
    parent_is_external: bool,
    root_session_id: &str,
) {
    let norm_ws = normalize_workspace_scope(workspace_scope);
    match norm_ws {
        "parent_cwd_only" => {
            overrides.insert("terminal.workspace_dirs".to_string(), "[]".to_string());
        }
        "readonly_parent" => {
            overrides.insert("terminal.workspace_dirs".to_string(), "[]".to_string());
            overrides.insert("toolset.edit".to_string(), "false".to_string());
            overrides.insert("toolset.terminal".to_string(), "false".to_string());
            overrides.insert("toolset.code".to_string(), "false".to_string());
            overrides.insert("tool.disabled.fs_write".to_string(), "true".to_string());
        }
        _ => {}
    }

    let ws_forbids_live_lease = matches!(norm_ws, "parent_cwd_only" | "readonly_parent");
    match normalize_sandbox_policy(sandbox_policy) {
        "strict_sandbox" => {
            overrides.insert("permissions.sandbox_mode".to_string(), "project".to_string());
            overrides.insert(
                "security.inherit_parent_live_lease_session".to_string(),
                String::new(),
            );
        }
        "inherit_live_lease"
            if !parent_is_external
                && !ws_forbids_live_lease
                && !root_session_id.trim().is_empty() =>
        {
            overrides.insert(
                "security.inherit_parent_live_lease_session".to_string(),
                root_session_id.trim().to_string(),
            );
        }
        _ => {
            overrides.insert(
                "security.inherit_parent_live_lease_session".to_string(),
                String::new(),
            );
        }
    }

    match normalize_approval_policy(approval_policy) {
        "ask_always" => {
            overrides.insert("security.approval_mode".to_string(), "manual".to_string());
            overrides.insert("permissions.approval_mode".to_string(), "manual".to_string());
            overrides.insert("approvals.mode".to_string(), "manual".to_string());
            overrides.insert("security.yolo_mode".to_string(), "false".to_string());
            overrides.insert("security.yolo".to_string(), "false".to_string());
        }
        "deny_mutating" => {
            overrides.insert("toolset.edit".to_string(), "false".to_string());
            overrides.insert("toolset.terminal".to_string(), "false".to_string());
            overrides.insert("toolset.code".to_string(), "false".to_string());
            overrides.insert("tool.disabled.fs_write".to_string(), "true".to_string());
            overrides.insert(
                "security.subagent_deny_mutating".to_string(),
                "true".to_string(),
            );
        }
        _ => {}
    }
}

pub fn parse_delegation_matrix(configs: &HashMap<String, String>) -> Vec<DelegationMatrixRule> {
    let Some(raw) = configs.get("delegation.matrix") else {
        return Vec::new();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<DelegationMatrixRule>>(trimmed)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !r.task.trim().is_empty() || !r.id.trim().is_empty())
        .collect()
}

pub fn resolve_delegation_matrix_rule(
    rules: &[DelegationMatrixRule],
    role_opt: Option<&str>,
    goal: &str,
) -> Option<DelegationMatrixRule> {
    if rules.is_empty() {
        return None;
    }
    if let Some(role_raw) = role_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let role_low = role_raw.to_ascii_lowercase();
        if let Some(found) = rules.iter().find(|r| {
            r.id.trim().eq_ignore_ascii_case(role_raw)
                || r.task.trim().eq_ignore_ascii_case(role_raw)
                || r.keywords
                    .split(',')
                    .any(|kw| kw.trim().eq_ignore_ascii_case(role_raw))
                || r.task.to_ascii_lowercase().contains(&role_low)
        }) {
            return Some(found.clone());
        }
    }
    let goal_low = goal.to_ascii_lowercase();
    for rule in rules {
        let kw_match = rule.keywords.split(',').any(|kw| {
            let k = kw.trim().to_ascii_lowercase();
            k.chars().count() >= 3 && goal_low.contains(&k)
        });
        let task_match = {
            let t = rule.task.trim().to_ascii_lowercase();
            t.chars().count() >= 4 && goal_low.contains(&t)
        };
        if kw_match || task_match {
            return Some(rule.clone());
        }
    }
    None
}

pub fn load_profile_delegation_overrides(target_profile: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let clean = target_profile.trim();
    if clean.is_empty() {
        return out;
    }
    out.insert("_delegation.profile".to_string(), clean.to_string());
    let db_path = if clean.eq_ignore_ascii_case("default") {
        StateDb::default_db_path()
    } else {
        StateDb::profile_db_path(clean)
    };
    if !db_path.is_file() {
        return out;
    }
    if let Ok(pdb) = StateDb::open_for_profile(clean, &db_path)
        && let Ok(cfgs) = pdb.get_all_configs()
    {
        for (k, v) in cfgs {
            let copy = matches!(
                k.as_str(),
                "model"
                    | "model.default"
                    | "model.provider"
                    | "custom.endpoint.url"
                    | "custom.endpoint.name"
                    | "display.personality"
                    | "display.personality_presets"
                    | "agent.reasoning_effort"
                    | "OLLAMA_BASE_URL"
                    | "LMSTUDIO_BASE_URL"
            ) || k.ends_with("_API_KEY")
                || k.starts_with("providers.");
            if copy && !v.trim().is_empty() {
                out.insert(k, v);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v059_delegation_matrix_backward_compatible_deserialization() {
        let mut legacy_cfgs = HashMap::new();
        legacy_cfgs.insert(
            "delegation.matrix".to_string(),
            r#"[{"id":"research","task":"Recherche","keywords":"docs,audit","profile":"default","model":"qwen-fast","toolset":"readonly","instructions":"Nur lesen."}]"#
                .to_string(),
        );
        let legacy_rules = parse_delegation_matrix(&legacy_cfgs);
        assert_eq!(legacy_rules.len(), 1);
        assert_eq!(legacy_rules[0].id, "research");
        assert!(legacy_rules[0].workspace_scope.is_empty());
        assert!(legacy_rules[0].sandbox_policy.is_empty());
        assert!(legacy_rules[0].approval_policy.is_empty());
        assert_eq!(normalize_workspace_scope(&legacy_rules[0].workspace_scope), "inherit");
        assert_eq!(normalize_sandbox_policy(&legacy_rules[0].sandbox_policy), "ask");
        assert_eq!(normalize_approval_policy(&legacy_rules[0].approval_policy), "inherit");

        let mut v059_cfgs = HashMap::new();
        v059_cfgs.insert(
            "delegation.matrix".to_string(),
            r#"[{"id":"strict_worker","task":"Sicherheitsaudit","keywords":"security","workspace_scope":"parent_cwd_only","sandbox_policy":"strict_sandbox","approval_policy":"ask_always"}]"#
                .to_string(),
        );
        let rules = parse_delegation_matrix(&v059_cfgs);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].workspace_scope, "parent_cwd_only");
        assert_eq!(rules[0].sandbox_policy, "strict_sandbox");
        assert_eq!(rules[0].approval_policy, "ask_always");
    }

    #[test]
    fn v059_subagent_policy_overrides_enforce_workspace_sandbox_and_approval_policies() {
        // 1. parent_cwd_only + strict_sandbox + ask_always
        let mut ov = HashMap::new();
        apply_subagent_policy_overrides(
            &mut ov,
            "parent_cwd_only",
            "strict_sandbox",
            "ask_always",
            false,
            "root-chat-1",
        );
        assert_eq!(ov.get("terminal.workspace_dirs").map(String::as_str), Some("[]"));
        assert_eq!(ov.get("permissions.sandbox_mode").map(String::as_str), Some("project"));
        assert_eq!(
            ov.get("security.inherit_parent_live_lease_session").map(String::as_str),
            Some("")
        );
        assert_eq!(ov.get("security.approval_mode").map(String::as_str), Some("manual"));
        assert_eq!(ov.get("permissions.approval_mode").map(String::as_str), Some("manual"));
        assert_eq!(ov.get("security.yolo_mode").map(String::as_str), Some("false"));

        // 2. readonly_parent + deny_mutating disables mutating toolsets + fs_write + workspace_dirs
        let mut ov_ro = HashMap::new();
        apply_subagent_policy_overrides(
            &mut ov_ro,
            "readonly_parent",
            "inherit_live_lease",
            "deny_mutating",
            false,
            "root-chat-1",
        );
        assert_eq!(ov_ro.get("terminal.workspace_dirs").map(String::as_str), Some("[]"));
        assert_eq!(ov_ro.get("toolset.edit").map(String::as_str), Some("false"));
        assert_eq!(ov_ro.get("toolset.terminal").map(String::as_str), Some("false"));
        assert_eq!(ov_ro.get("toolset.code").map(String::as_str), Some("false"));
        assert_eq!(ov_ro.get("tool.disabled.fs_write").map(String::as_str), Some("true"));
        assert_eq!(
            ov_ro.get("security.subagent_deny_mutating").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ov_ro.get("security.inherit_parent_live_lease_session").map(String::as_str),
            Some("")
        );

        // 3. inherit_live_lease allowed only for local sessions, blocked for external sessions
        let mut ov_live = HashMap::new();
        apply_subagent_policy_overrides(
            &mut ov_live,
            "inherit",
            "inherit_live_lease",
            "inherit",
            false,
            "root-chat-1",
        );
        assert_eq!(
            ov_live.get("security.inherit_parent_live_lease_session").map(String::as_str),
            Some("root-chat-1")
        );

        let mut ov_ext = HashMap::new();
        apply_subagent_policy_overrides(
            &mut ov_ext,
            "inherit",
            "inherit_live_lease",
            "inherit",
            true,
            "telegram:12345",
        );
        assert_eq!(
            ov_ext.get("security.inherit_parent_live_lease_session").map(String::as_str),
            Some("")
        );

        // 4. Unknown values fail-closed
        assert_eq!(normalize_workspace_scope("bogus"), "parent_cwd_only");
        assert_eq!(normalize_sandbox_policy("unrestricted"), "strict_sandbox");
        assert_eq!(normalize_approval_policy("yolo"), "ask_always");
    }
}
