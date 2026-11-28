use hermes_state::StateDb;
use std::collections::HashMap;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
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
