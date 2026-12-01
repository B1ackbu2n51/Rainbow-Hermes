//! A-15e: Dynamic Slash-Command Registry for Rainbow Hermes.
//!
//! Centralizes all built-in slash commands, plugin-discovered commands (`plugin.yaml` +
//! Python `register_command(...)` scanning), custom config-defined commands (`commands.custom`),
//! and native Rust plugin slash-command execution (`disk-cleanup`, `security-guidance`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hermes_state::StateDb;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Functional category of a registered slash command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandCategory {
    Core,
    Session,
    Tools,
    Memory,
    Plugin,
    Admin,
    Testing,
    Custom,
}

impl CommandCategory {
    fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Self::Core,
            "session" => Self::Session,
            "tools" | "tool" => Self::Tools,
            "memory" => Self::Memory,
            "plugin" | "plugins" => Self::Plugin,
            "admin" | "security" => Self::Admin,
            "testing" | "test" | "eval" => Self::Testing,
            _ => Self::Custom,
        }
    }
}

/// Origin of a registered slash command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "origin", rename_all = "snake_case")]
pub enum CommandSource {
    Builtin,
    Plugin(String),
    Skill(String),
    CustomConfig,
}

/// Declarative specification of one slash command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    pub description: String,
    pub usage: String,
    pub category: CommandCategory,
    pub source: CommandSource,
    pub read_only: bool,
    pub slack_native: bool,
}

/// Dynamic runtime registry of slash commands.
#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    commands: BTreeMap<String, CommandSpec>,
}

fn normalize_command_name(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('/')
        .trim()
        .to_ascii_lowercase()
}

impl CommandRegistry {
    /// Creates an empty command registry.
    pub fn new() -> Self {
        Self {
            commands: BTreeMap::new(),
        }
    }

    /// Creates a registry populated with all 22 core commands plus the 2 native plugin commands
    /// (`disk-cleanup` and `security-guidance`).
    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        let builtins: Vec<(&str, &str, &str, CommandCategory, CommandSource, bool, bool)> = vec![
            (
                "hermes",
                "Send a prompt or inspect Rainbow Hermes status",
                "/hermes <prompt>",
                CommandCategory::Core,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "btw",
                "Ask a side question without mutating the primary task focus",
                "/btw <question>",
                CommandCategory::Core,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "stop",
                "Abort the currently running agent turn",
                "/stop",
                CommandCategory::Core,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "model",
                "Show or switch the active LLM model",
                "/model [provider:model]",
                CommandCategory::Core,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "new",
                "Start a fresh conversation session",
                "/new [title]",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "help",
                "List available commands and usage instructions",
                "/help [command]",
                CommandCategory::Core,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "status",
                "Show active session, model, token budget, and provider health",
                "/status",
                CommandCategory::Core,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "clear",
                "Clear visible transcript buffer for the current session",
                "/clear",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                false,
            ),
            (
                "compact",
                "Trigger context compression / summarization for the active session",
                "/compact",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "fork",
                "Fork the active session into a new independent branch session",
                "/fork [title]",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                false,
            ),
            (
                "export",
                "Export the active session as Markdown, HTML, or JSON",
                "/export [md|html|json]",
                CommandCategory::Session,
                CommandSource::Builtin,
                true,
                false,
            ),
            (
                "memory",
                "Inspect or update persistent MEMORY.md / USER.md entries",
                "/memory [list|add|remove ...]",
                CommandCategory::Memory,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "skills",
                "List, inspect, or reload installed agent skills",
                "/skills [list|view <name>]",
                CommandCategory::Tools,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "tools",
                "Display active toolsets and enabled tool schemas",
                "/tools [toolset]",
                CommandCategory::Tools,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "whoami",
                "Show current active profile, platform, and user identity",
                "/whoami",
                CommandCategory::Core,
                CommandSource::Builtin,
                true,
                true,
            ),
            (
                "log",
                "Inspect recent runtime and audit log entries",
                "/log [count]",
                CommandCategory::Admin,
                CommandSource::Builtin,
                true,
                false,
            ),
            (
                "verbose",
                "Toggle verbose tool call and reasoning output",
                "/verbose [on|off]",
                CommandCategory::Core,
                CommandSource::Builtin,
                false,
                false,
            ),
            (
                "yolo",
                "Toggle automatic approval mode (YOLO) for the current session",
                "/yolo [on|off]",
                CommandCategory::Admin,
                CommandSource::Builtin,
                false,
                false,
            ),
            (
                "resume",
                "Resume a previously saved or paused session",
                "/resume <session_id>",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                true,
            ),
            (
                "checkpoint",
                "Create, list, or restore session checkpoints",
                "/checkpoint [create|list|restore <id>]",
                CommandCategory::Session,
                CommandSource::Builtin,
                false,
                false,
            ),
            (
                "alignment",
                "Run the 7-pillar Rainbow Hermes Alignment Gate verification suite",
                "/alignment [pillar]",
                CommandCategory::Testing,
                CommandSource::Builtin,
                true,
                false,
            ),
            (
                "test-controller",
                "Run the deterministic Rainbow Hermes Test Controller & Evaluation Engine",
                "/test-controller [domain] [--seed <u64>]",
                CommandCategory::Testing,
                CommandSource::Builtin,
                true,
                false,
            ),
            (
                "dashboard",
                "Open or inspect the Rainbow Hermes web/desktop dashboard URL",
                "/dashboard",
                CommandCategory::Admin,
                CommandSource::Builtin,
                true,
                false,
            ),
            (
                "ask",
                "Run a single read-only query without mutating workspace files",
                "/ask <question>",
                CommandCategory::Core,
                CommandSource::Builtin,
                true,
                true,
            ),
            // Native built-in Rust plugins (A-15g)
            (
                "disk-cleanup",
                "Inspect and clean tracked ephemeral files safely (fail-closed)",
                "/disk-cleanup [status|dry-run|quick|deep|track <path> [cat]|forget <path>]",
                CommandCategory::Plugin,
                CommandSource::Plugin("disk-cleanup".to_string()),
                false,
                false,
            ),
            (
                "security-guidance",
                "Run native static security advisory checks or list rules",
                "/security-guidance [status|rules|scan <snippet>]",
                CommandCategory::Plugin,
                CommandSource::Plugin("security-guidance".to_string()),
                true,
                true,
            ),
        ];

        for (name, description, usage, category, source, read_only, slack_native) in builtins {
            reg.register(CommandSpec {
                name: name.to_string(),
                description: description.to_string(),
                usage: usage.to_string(),
                category,
                source,
                read_only,
                slack_native,
            });
        }
        reg
    }

    /// Registers or replaces a command specification (name normalized to lowercase without leading `/`).
    pub fn register(&mut self, mut spec: CommandSpec) {
        let norm = normalize_command_name(&spec.name);
        if norm.is_empty() {
            return;
        }
        spec.name = norm.clone();
        if spec.usage.trim().is_empty() {
            spec.usage = format!("/{norm}");
        }
        self.commands.insert(norm, spec);
    }

    /// Looks up a command by name (case-insensitive, optional leading `/`).
    pub fn get(&self, name: &str) -> Option<&CommandSpec> {
        let norm = normalize_command_name(name);
        self.commands.get(&norm)
    }

    /// Returns all registered commands in deterministic alphabetical order.
    pub fn list(&self) -> Vec<&CommandSpec> {
        self.commands.values().collect()
    }

    /// Returns commands flagged as Slack-native slash commands.
    pub fn slack_native_slashes(&self) -> Vec<&CommandSpec> {
        self.commands.values().filter(|c| c.slack_native).collect()
    }

    /// Returns all commands available in interactive CLI/TUI/desktop console.
    pub fn console_commands(&self) -> Vec<&CommandSpec> {
        self.list()
    }

    /// Serializes the full command catalog as a JSON object.
    pub fn to_json(&self) -> Value {
        let list: Vec<&CommandSpec> = self.list();
        json!({
            "count": list.len(),
            "commands": list,
        })
    }

    /// Discovers plugin-provided slash commands from `plugin.yaml` manifests (`commands:`)
    /// and Python `register_command("...")` calls inside `__init__.py` (or `plugin.py`).
    pub fn discover_from_plugin_dirs(&mut self, dirs: &[PathBuf]) {
        for root in dirs {
            if !root.is_dir() {
                continue;
            }
            // Check if `root` itself is a single plugin directory.
            if root.join("plugin.yaml").is_file()
                || root.join("plugin.yml").is_file()
                || root.join("__init__.py").is_file()
            {
                self.scan_single_plugin_dir(root);
            }
            // Also scan child plugin directories.
            if let Ok(entries) = fs::read_dir(root) {
                let mut child_dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                child_dirs.sort();
                for child in child_dirs {
                    self.scan_single_plugin_dir(&child);
                }
            }
        }
    }

    fn scan_single_plugin_dir(&mut self, plugin_dir: &Path) {
        let fallback_plugin_name = plugin_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("plugin")
            .to_string();

        let mut plugin_name = fallback_plugin_name.clone();

        // 1. Parse plugin.yaml / plugin.yml
        for manifest_name in ["plugin.yaml", "plugin.yml"] {
            let manifest_path = plugin_dir.join(manifest_name);
            if manifest_path.is_file()
                && let Ok(raw) = fs::read_to_string(&manifest_path)
            {
                if let Some(parsed_name) = parse_yaml_top_level_name(&raw) {
                    plugin_name = parsed_name;
                }
                for spec in parse_yaml_commands_section(&raw, &plugin_name) {
                    self.register(spec);
                }
                break;
            }
        }

        // 2. Scan __init__.py and plugin.py for register_command("...")
        for py_file in ["__init__.py", "plugin.py"] {
            let py_path = plugin_dir.join(py_file);
            if py_path.is_file()
                && let Ok(src) = fs::read_to_string(&py_path)
            {
                for cmd_name in extract_python_register_commands(&src) {
                    let norm = normalize_command_name(&cmd_name);
                    if !norm.is_empty() && !self.commands.contains_key(&norm) {
                        self.register(CommandSpec {
                            name: norm.clone(),
                            description: format!("Plugin command from '{plugin_name}'"),
                            usage: format!("/{norm}"),
                            category: CommandCategory::Plugin,
                            source: CommandSource::Plugin(plugin_name.clone()),
                            read_only: false,
                            slack_native: false,
                        });
                    }
                }
            }
        }
    }

    /// Loads custom commands from `configs["commands.custom"]` (supports JSON array or JSON object).
    pub fn load_custom_from_configs(&mut self, configs: &HashMap<String, String>) {
        let Some(raw) = configs.get("commands.custom").map(String::as_str) else {
            return;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };

        match val {
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(name) => {
                            let norm = normalize_command_name(&name);
                            if !norm.is_empty() {
                                self.register(CommandSpec {
                                    name: norm.clone(),
                                    description: format!("Custom command /{norm}"),
                                    usage: format!("/{norm}"),
                                    category: CommandCategory::Custom,
                                    source: CommandSource::CustomConfig,
                                    read_only: false,
                                    slack_native: false,
                                });
                            }
                        }
                        Value::Object(map) => {
                            if let Some(name) = map.get("name").and_then(Value::as_str) {
                                let norm = normalize_command_name(name);
                                if !norm.is_empty() {
                                    let description = map
                                        .get("description")
                                        .and_then(Value::as_str)
                                        .unwrap_or("Custom command")
                                        .to_string();
                                    let usage = map
                                        .get("usage")
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                        .unwrap_or_else(|| format!("/{norm}"));
                                    let category = map
                                        .get("category")
                                        .and_then(Value::as_str)
                                        .map(CommandCategory::from_str_lossy)
                                        .unwrap_or(CommandCategory::Custom);
                                    let read_only = map
                                        .get("read_only")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    let slack_native = map
                                        .get("slack_native")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    self.register(CommandSpec {
                                        name: norm,
                                        description,
                                        usage,
                                        category,
                                        source: CommandSource::CustomConfig,
                                        read_only,
                                        slack_native,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Value::Object(map) => {
                for (key, entry) in map {
                    let norm = normalize_command_name(&key);
                    if norm.is_empty() {
                        continue;
                    }
                    match entry {
                        Value::String(desc) => {
                            self.register(CommandSpec {
                                name: norm.clone(),
                                description: desc,
                                usage: format!("/{norm}"),
                                category: CommandCategory::Custom,
                                source: CommandSource::CustomConfig,
                                read_only: false,
                                slack_native: false,
                            });
                        }
                        Value::Object(sub) => {
                            let description = sub
                                .get("description")
                                .and_then(Value::as_str)
                                .unwrap_or("Custom command")
                                .to_string();
                            let usage = sub
                                .get("usage")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("/{norm}"));
                            let category = sub
                                .get("category")
                                .and_then(Value::as_str)
                                .map(CommandCategory::from_str_lossy)
                                .unwrap_or(CommandCategory::Custom);
                            let read_only = sub
                                .get("read_only")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let slack_native = sub
                                .get("slack_native")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            self.register(CommandSpec {
                                name: norm,
                                description,
                                usage,
                                category,
                                source: CommandSource::CustomConfig,
                                read_only,
                                slack_native,
                            });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// Builds a full runtime registry from builtins, discovered plugin directories, and optional `StateDb` configs.
    pub fn for_runtime(db: Option<&StateDb>, plugin_dirs: &[PathBuf]) -> Self {
        let mut reg = Self::with_builtins();
        reg.discover_from_plugin_dirs(plugin_dirs);
        if let Some(state_db) = db
            && let Ok(configs) = state_db.get_all_configs()
        {
            reg.load_custom_from_configs(&configs);
        }
        reg
    }

    /// Executes native Rust plugin slash commands (`disk-cleanup`, `security-guidance`).
    /// Returns `None` if `name` is not handled natively here.
    pub fn execute_native_command(name: &str, args: &[&str], hermes_home: &Path) -> Option<String> {
        match normalize_command_name(name).as_str() {
            "disk-cleanup" | "disk_cleanup" => Some(
                crate::native_plugins::disk_cleanup::execute_slash_command(args, hermes_home),
            ),
            "security-guidance" | "security_guidance" => {
                Some(crate::native_plugins::security_guidance::execute_slash_command(args))
            }
            _ => None,
        }
    }
}

fn unquote_yaml(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_yaml_top_level_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if line.starts_with(' ') || line.starts_with('\t') || line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name:") {
            let cleaned = unquote_yaml(rest);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn parse_yaml_commands_section(raw: &str, plugin_name: &str) -> Vec<CommandSpec> {
    let mut specs = Vec::new();
    let mut in_commands = false;
    let mut current: Option<CommandSpec> = None;

    let flush_current = |cur: &mut Option<CommandSpec>, out: &mut Vec<CommandSpec>| {
        if let Some(mut spec) = cur.take() {
            let norm = normalize_command_name(&spec.name);
            if !norm.is_empty() {
                spec.name = norm.clone();
                if spec.usage.trim().is_empty() {
                    spec.usage = format!("/{norm}");
                }
                out.push(spec);
            }
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            if in_commands {
                flush_current(&mut current, &mut specs);
                in_commands = false;
            }
            if trimmed == "commands:" {
                in_commands = true;
            } else if let Some(inline) = trimmed.strip_prefix("commands:") {
                let inline = inline.trim();
                if inline.starts_with('[') && inline.ends_with(']') {
                    for part in inline[1..inline.len() - 1].split(',') {
                        let norm = normalize_command_name(&unquote_yaml(part));
                        if !norm.is_empty() {
                            specs.push(CommandSpec {
                                name: norm.clone(),
                                description: format!("Plugin command from '{plugin_name}'"),
                                usage: format!("/{norm}"),
                                category: CommandCategory::Plugin,
                                source: CommandSource::Plugin(plugin_name.to_string()),
                                read_only: false,
                                slack_native: false,
                            });
                        }
                    }
                }
            }
            continue;
        }

        if !in_commands {
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            flush_current(&mut current, &mut specs);
            let item = after_dash.trim();
            if let Some((k, v)) = item.split_once(':') {
                let mut spec = CommandSpec {
                    name: String::new(),
                    description: format!("Plugin command from '{plugin_name}'"),
                    usage: String::new(),
                    category: CommandCategory::Plugin,
                    source: CommandSource::Plugin(plugin_name.to_string()),
                    read_only: false,
                    slack_native: false,
                };
                apply_yaml_cmd_field(&mut spec, k, v);
                current = Some(spec);
            } else {
                let norm = normalize_command_name(&unquote_yaml(item));
                if !norm.is_empty() {
                    specs.push(CommandSpec {
                        name: norm.clone(),
                        description: format!("Plugin command from '{plugin_name}'"),
                        usage: format!("/{norm}"),
                        category: CommandCategory::Plugin,
                        source: CommandSource::Plugin(plugin_name.to_string()),
                        read_only: false,
                        slack_native: false,
                    });
                }
            }
        } else if let Some(ref mut spec) = current {
            if let Some((k, v)) = trimmed.split_once(':') {
                apply_yaml_cmd_field(spec, k, v);
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            // Map style under `commands:`: `my-cmd: Description text`
            let norm = normalize_command_name(&unquote_yaml(k));
            let desc = unquote_yaml(v);
            if !norm.is_empty() {
                specs.push(CommandSpec {
                    name: norm.clone(),
                    description: if desc.is_empty() {
                        format!("Plugin command from '{plugin_name}'")
                    } else {
                        desc
                    },
                    usage: format!("/{norm}"),
                    category: CommandCategory::Plugin,
                    source: CommandSource::Plugin(plugin_name.to_string()),
                    read_only: false,
                    slack_native: false,
                });
            }
        }
    }

    flush_current(&mut current, &mut specs);
    specs
}

fn apply_yaml_cmd_field(spec: &mut CommandSpec, key: &str, raw_val: &str) {
    let val = unquote_yaml(raw_val);
    match key.trim().to_ascii_lowercase().as_str() {
        "name" | "command" => spec.name = val,
        "description" | "desc" => {
            if !val.is_empty() {
                spec.description = val;
            }
        }
        "usage" => spec.usage = val,
        "category" => spec.category = CommandCategory::from_str_lossy(&val),
        "read_only" | "readonly" => {
            spec.read_only = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        }
        "slack_native" => {
            spec.slack_native = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        }
        _ => {}
    }
}

fn extract_python_register_commands(src: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"register_command\s*\(\s*(?:name\s*=\s*)?["']([^"']+)["']"#).unwrap()
    });
    re.captures_iter(src)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
        .collect()
}
