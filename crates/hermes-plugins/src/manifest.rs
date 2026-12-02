//! Plugin manifest parser + kind dispatch (WP-2.1).
//!
//! Rust port of the upstream manifest semantics from `hermes_cli/plugins_manifest.py` and
//! `hermes_cli/plugins_discovery.py` in the Hermes agent repository:
//!
//! - [`parse_manifest_text`] parses one `plugin.yaml` into a tolerant [`PluginManifest`]
//!   (unknown fields are collected, never fatal — upstream forward-compat contract).
//! - [`discover_plugins`] scans a plugins root directory for all `plugin.yaml` files and
//!   collects per-file parse errors without aborting.
//! - [`classify_kind`] / [`detect_upstream_kind_from_source`] derive the plugin kind exactly
//!   like upstream: category directory first (dedicated provider discovery), then the explicit
//!   `kind:` field, then source-marker auto-detection from `__init__.py`.
//!
//! ## Field inventory (empirical)
//!
//! Derived by scanning all 107 real manifests under
//! `<upstream-hermes-agent>/plugins` (copied to
//! `tests/fixtures/manifests`, see its README). **16 distinct top-level keys** occur:
//!
//! | Field                      | Observed type(s)                    | In N of 107 | Notes                                                        |
//! |----------------------------|-------------------------------------|-------------|--------------------------------------------------------------|
//! | `name`                     | str                                 | 107         | Registry name; upstream falls back to the directory name.    |
//! | `version`                  | str                                 | 107         | Upstream coerces any scalar via `str(...)` — see lenient.   |
//! | `description`              | str (incl. folded `>` scalars)      | 107         |                                                              |
//! | `author`                   | str                                 | 105         | Upstream also accepts a `{name, email, url}` mapping.        |
//! | `kind`                     | str: backend/model-provider/platform/standalone | 100 | Valid set per upstream `_VALID_PLUGIN_KINDS`. |
//! | `label`                    | str                                 | 27          | Display name (platform adapters).                            |
//! | `requires_env`             | list of str or env-spec mapping     | 44          | Env-spec keys observed: name, description, prompt, password, url, category. |
//! | `optional_env`             | list of str or env-spec mapping     | 26          | Same shape as `requires_env`.                                |
//! | `provides_web_providers`   | list of str                         | 11          |                                                              |
//! | `platforms`                | list of str (linux/macos/windows)   | 2           | OS gate for general plugins.                                 |
//! | `provides_browser_providers` | list of str                       | 3           |                                                              |
//! | `provides_hooks`           | list of str                         | 3           | Upstream also reads the legacy `hooks:` spelling as fallback.|
//! | `provides_tools`           | list of str                         | 2           |                                                              |
//! | `config_keys`              | list of dotted config paths         | 2           | e.g. `memory.byterover`.                                     |
//! | `external_dependencies`    | list of `{name, install, check}`    | 1           | memory/byterover (`brv` CLI).                                |
//! | `homepage`                 | str                                 | 1           |                                                              |
//!
//! Additionally parsed for forward compatibility (upstream `_KNOWN_MANIFEST_FIELDS`, none of
//! which occurs in the 107 fixtures): `hooks`, `pip_dependencies`, `manifest_version`,
//! `api_version`, `requires_plugins`, `python_dependencies`, `config_schema`, `license`,
//! `tags`, `capabilities`, `emits`, `listens`, `hermes`, `depends`, `requires_hermes`,
//! `python_runtime`, `provides_locales`, `requires_auth`, `oauth`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Highest manifest schema version this build understands (upstream `SUPPORTED_MANIFEST_VERSION`).
pub const SUPPORTED_MANIFEST_VERSION: u32 = 2;

/// Upstream `_KNOWN_MANIFEST_FIELDS` — the forward-compat surface. Any other top-level key is
/// tolerated, collected in [`ManifestParse::unknown_fields`] and logged (never fatal).
const KNOWN_MANIFEST_FIELDS: &[&str] = &[
    "name",
    "version",
    "description",
    "author",
    "requires_env",
    "provides_tools",
    "provides_hooks",
    "kind",
    "hooks",
    "label",
    "optional_env",
    "platforms",
    "external_dependencies",
    "pip_dependencies",
    "provides_browser_providers",
    "provides_web_providers",
    "manifest_version",
    "api_version",
    "requires_plugins",
    "python_dependencies",
    "config_schema",
    "license",
    "homepage",
    "tags",
    "capabilities",
    "emits",
    "listens",
    "hermes",
    "depends",
    "requires_hermes",
    "python_runtime",
    "provides_locales",
    "requires_auth",
    "oauth",
    "config_keys",
];

/// Upstream `is_skipped_plugin_dir`: dunder dirs (`__pycache__`, …) and foreign-harness
/// manifest dirs are never treated as plugins.
const FOREIGN_HARNESS_MANIFEST_DIRS: &[&str] = &[
    ".claude-plugin",
    ".codex-plugin",
    ".cursor-plugin",
    ".devin-plugin",
    ".kimi-plugin",
];

fn is_skipped_plugin_dir(name: &str) -> bool {
    (name.starts_with("__") && name.ends_with("__"))
        || FOREIGN_HARNESS_MANIFEST_DIRS.contains(&name)
}

// ── Lenient deserializers (upstream coerces, never fails a load) ────────────────

/// Upstream `str(value)` coercion: any scalar becomes its string form; null → "".
fn scalar_to_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(), // numbers/bools → "1"/"true"; objects/arrays → compact JSON
    }
}

/// Deserialize a field upstream reads with `str(data.get(...))` (e.g. `version`).
fn lenient_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(scalar_to_string(&value))
}

/// Deserialize a list field whose items upstream stores as-is (all fixture manifests use
/// plain strings): scalars are stringified, non-array values degrade to an empty list
/// instead of failing the whole manifest.
fn lenient_string_list<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::Array(items) => items.iter().map(scalar_to_string).collect(),
        _ => Vec::new(),
    })
}

/// Deserialize `requires_env`/`optional_env`: a list of plain names or env-spec mappings.
fn lenient_env_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<EnvEntry>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::Array(items) => items.iter().map(EnvEntry::from_value).collect(),
        _ => Vec::new(),
    })
}

/// Deserialize `requires_plugins`: string shorthand or `{id, version_range}` mappings.
fn lenient_dependency_list<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<PluginDependency>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(match value {
        Value::Array(items) => items.iter().map(PluginDependency::from_value).collect(),
        _ => Vec::new(),
    })
}

/// Coerce a manifest integer field: JSON numbers and numeric strings are accepted
/// (upstream uses `int(raw)`, which parses both); anything else yields the fallback.
fn lenient_u64(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    value.as_str().and_then(|s| s.trim().parse::<u64>().ok())
}

/// `manifest_version`: non-integer values are treated as 1 (upstream warns, never fails).
fn lenient_manifest_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(lenient_u64(&value)
        .map(|n| n.min(u32::MAX as u64) as u32)
        .unwrap_or(1))
}

/// `api_version`: non-integer values are ignored (upstream warns, never fails).
fn lenient_opt_u32<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(lenient_u64(&value).map(|n| n.min(u32::MAX as u64) as u32))
}

/// Upstream `_display_author`: a `{name, email, url}` mapping is joined with ", " (non-empty
/// entries only); null/absent → ""; any other scalar is stringified.
fn display_author<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(match &value {
        Value::Object(map) => ["name", "email", "url"]
            .iter()
            .filter_map(|key| map.get(*key).map(scalar_to_string))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null => String::new(),
        other => scalar_to_string(other),
    })
}

// ── Value types ─────────────────────────────────────────────────────────────────

/// One `requires_env`/`optional_env` entry: a plain env-var name or a spec mapping.
/// Untagged serialization keeps the wire form identical to the YAML source shape.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum EnvEntry {
    /// Plain form: `- TELEGRAM_BOT_TOKEN`.
    Name(String),
    /// Mapping form with prompt/url/password metadata (platform adapters).
    Spec(EnvSpec),
    /// Anything else upstream would store verbatim (tolerance, never a parse failure).
    Other(Value),
}

impl EnvEntry {
    fn from_value(value: &Value) -> Self {
        if let Some(name) = value.as_str() {
            return Self::Name(name.to_string());
        }
        if value.is_object() {
            // Lossless: keep the raw mapping, project known keys into EnvSpec.
            let spec: EnvSpec = serde_json::from_value(value.clone()).unwrap_or_default();
            if spec.name.is_empty() && !value.get("name").is_some_and(Value::is_string) {
                return Self::Other(value.clone());
            }
            return if value.as_object().is_some_and(|m| m.len() > 6) {
                Self::Other(value.clone()) // unknown extra keys: keep verbatim
            } else {
                Self::Spec(spec)
            };
        }
        Self::Other(value.clone())
    }

    /// The env-var name, if this entry declares one.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Name(name) => Some(name),
            Self::Spec(spec) => (!spec.name.is_empty()).then_some(spec.name.as_str()),
            Self::Other(value) => value.get("name").and_then(Value::as_str),
        }
    }
}

impl<'de> Deserialize<'de> for EnvEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(Self::from_value(&value))
    }
}

/// Mapping form of an env entry (keys observed in the 107 upstream manifests).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EnvSpec {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub password: Option<bool>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

/// One `external_dependencies` entry (observed keys: name, install, check).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExternalDependency {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub install: Option<String>,
    #[serde(default)]
    pub check: Option<String>,
}

/// One `requires_plugins` entry: string shorthand or `{id, version_range}` mapping.
/// Untagged serialization keeps the wire form identical to the YAML source shape.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum PluginDependency {
    /// Plain form: `- other-plugin`.
    Id(String),
    /// Mapping form with an optional version range.
    Spec {
        id: String,
        #[serde(default)]
        version_range: Option<String>,
    },
    /// Anything else upstream would warn about and skip (kept verbatim for tolerance).
    Other(Value),
}

impl PluginDependency {
    fn from_value(value: &Value) -> Self {
        if let Some(id) = value.as_str() {
            return Self::Id(id.to_string());
        }
        if let Some(map) = value.as_object()
            && let Some(id) = map
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            let version_range = map
                .get("version_range")
                .map(scalar_to_string)
                .filter(|s| !s.is_empty() && s != "null");
            return Self::Spec {
                id: id.to_string(),
                version_range,
            };
        }
        Self::Other(value.clone())
    }

    /// The plugin id this dependency refers to.
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Id(id) => Some(id),
            Self::Spec { id, .. } => Some(id),
            Self::Other(value) => value.get("id").and_then(Value::as_str),
        }
    }
}

impl<'de> Deserialize<'de> for PluginDependency {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(Self::from_value(&value))
    }
}

// ── Manifest ────────────────────────────────────────────────────────────────────

/// Parsed representation of one `plugin.yaml` (upstream `PluginManifest`, tolerant port).
///
/// All fields are optional with defaults — upstream validation warns and never fails a load,
/// so unknown/extra top-level keys are simply ignored by serde (no `deny_unknown_fields`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Registry name; empty until the parse layer fills in the directory-name fallback.
    #[serde(default)]
    pub name: String,
    /// Upstream coerces any scalar to a string (`str(data.get("version", ""))`).
    #[serde(default, deserialize_with = "lenient_string")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// Normalized display form (a `{name, email, url}` mapping is joined with ", ").
    #[serde(default, deserialize_with = "display_author")]
    pub author: String,
    /// Raw `kind:` value; see [`PluginManifest::normalized_kind`].
    #[serde(default)]
    pub kind: Option<String>,
    /// Display label (platform adapters).
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default, deserialize_with = "lenient_env_list")]
    pub requires_env: Vec<EnvEntry>,
    #[serde(default, deserialize_with = "lenient_env_list")]
    pub optional_env: Vec<EnvEntry>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub provides_tools: Vec<String>,
    /// Hook names this plugin registers (upstream reads `provides_hooks` first…).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub provides_hooks: Vec<String>,
    /// …falling back to the legacy `hooks:` spelling (upstream reads `provides_hooks` first).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub hooks: Vec<String>,
    /// OS gate for general plugins (linux/macos/windows).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub external_dependencies: Vec<ExternalDependency>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub pip_dependencies: Vec<String>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub provides_browser_providers: Vec<String>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub provides_web_providers: Vec<String>,
    /// Manifest file-format version (absent = v1, supported forever). Non-int → 1.
    #[serde(
        default = "default_manifest_version",
        deserialize_with = "lenient_manifest_version"
    )]
    pub manifest_version: u32,
    /// Runtime plugin API generation (None = current). Non-int → None.
    #[serde(default, deserialize_with = "lenient_opt_u32")]
    pub api_version: Option<u32>,
    /// Advisory plugin dependencies; missing ones warn but load upstream.
    #[serde(default, deserialize_with = "lenient_dependency_list")]
    pub requires_plugins: Vec<PluginDependency>,
    /// Declared pip deps — validated and surfaced only, never auto-installed (upstream).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub python_dependencies: Vec<String>,
    /// Schema for `plugins.entries.<id>.settings` (raw mapping; mismatches warn upstream).
    #[serde(default)]
    pub config_schema: Option<Value>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub tags: Vec<String>,
    /// Declared capability ids (upstream normalizes to the known registry; raw list kept).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub capabilities: Vec<String>,
    /// Event-bus declarations, advisory (discoverability only).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub emits: Vec<String>,
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub listens: Vec<String>,
    /// Hermes extension block (raw; upstream reads it for portable plugins).
    #[serde(default)]
    pub hermes: Option<Value>,
    /// Legacy alias surface for `requires_plugins` (kept verbatim).
    #[serde(default)]
    pub depends: Option<Value>,
    /// Hermes version requirement (`">=0.19"`, comma-separated clauses allowed).
    #[serde(default, deserialize_with = "lenient_string")]
    pub requires_hermes: String,
    #[serde(default)]
    pub python_runtime: Option<String>,
    /// Language-pack declaration (raw; upstream normalizes language ids + metadata).
    #[serde(default)]
    pub provides_locales: Option<Value>,
    #[serde(default)]
    pub requires_auth: Option<Value>,
    #[serde(default)]
    pub oauth: Option<Value>,
    /// Dotted paths in Hermes' own config the plugin reads (e.g. `memory.byterover`).
    #[serde(default, deserialize_with = "lenient_string_list")]
    pub config_keys: Vec<String>,
}

fn default_manifest_version() -> u32 {
    1
}

impl PluginManifest {
    /// Effective hook list: `provides_hooks` when non-empty, else the legacy `hooks:` spelling.
    pub fn effective_provides_hooks(&self) -> &[String] {
        if !self.provides_hooks.is_empty() {
            &self.provides_hooks
        } else {
            &self.hooks
        }
    }

    /// Normalized `kind` field value (upstream `_manifest_kind`): trimmed, lowercased;
    /// unknown or absent values are treated as `"standalone"` (upstream warns).
    pub fn normalized_kind(&self) -> &'static str {
        let Some(raw) = self.kind.as_deref().map(|k| k.trim().to_ascii_lowercase()) else {
            return "standalone";
        };
        // Valid upstream kinds map to interned literals; unknown values → standalone (upstream warns).
        match raw.as_str() {
            "backend" => "backend",
            "exclusive" => "exclusive",
            "platform" => "platform",
            "model-provider" => "model-provider",
            _ => "standalone", // includes the literal "standalone" itself
        }
    }

    /// Classify into one of the six upstream kind families (see [`PluginKind`]).
    ///
    /// `category` is the first path segment of the plugin directory relative to the plugins
    /// root (`Some("memory")`, `None` for a flat top-level plugin). Upstream routes category
    /// directories to their own discovery, so they win over the manifest's `kind:` field.
    pub fn classify_kind(&self, category: Option<&str>) -> PluginKind {
        classify_kind(self, category, None)
    }

    /// RH-002: Normalisierte Capability-Liste (getrimmt, kleingeschrieben, dedupliziert).
    pub fn normalized_capabilities(&self) -> Vec<String> {
        let mut out = Vec::new();
        for cap in &self.capabilities {
            let norm = cap.trim().to_ascii_lowercase();
            if !norm.is_empty() && !out.contains(&norm) {
                out.push(norm);
            }
        }
        out
    }

    /// RH-002 (Least Privilege): Bestimmt, ob das Plugin ausgehenden Netzwerkzugriff deklariert.
    ///
    /// - Wenn `capabilities` explizit gesetzt ist, muss eine Netzwerk-Capability
    ///   (`network`, `net`, `http`, `https`, `egress`, `internet`, `websocket`, `remote_api`)
    ///   enthalten sein.
    /// - Ohne explizite `capabilities` erhalten nur inhärent netzwerkgebundene Plugin-Arten
    ///   (`model-provider`, `platform`, Web-/Browser-Provider) Netzwerkfreigabe; alle übrigen
    ///   (`standalone`/`general`/lokale Memory-/Context-Plugins) laufen ohne Netzwerk.
    pub fn allows_network(&self) -> bool {
        let caps = self.normalized_capabilities();
        if !caps.is_empty() {
            return caps.iter().any(|c| {
                matches!(
                    c.as_str(),
                    "network"
                        | "net"
                        | "http"
                        | "https"
                        | "egress"
                        | "internet"
                        | "websocket"
                        | "remote_api"
                )
            });
        }
        matches!(self.normalized_kind(), "model-provider" | "platform")
            || !self.provides_web_providers.is_empty()
            || !self.provides_browser_providers.is_empty()
    }

    /// RH-002 (Least Privilege): Bestimmt, ob das Plugin Kindprozesse (Subprocess-CLIs) starten darf.
    /// Nur erlaubt, wenn `external_dependencies` deklariert sind oder `capabilities` explizit
    /// `subprocess` / `exec` / `cli` / `process` enthält.
    pub fn allows_subprocess(&self) -> bool {
        if !self.external_dependencies.is_empty() {
            return true;
        }
        self.normalized_capabilities()
            .iter()
            .any(|c| matches!(c.as_str(), "subprocess" | "exec" | "cli" | "process"))
    }

    /// RH-002: True, wenn das Manifest explizit Dateisystem-Schreibzugriff deklariert.
    pub fn declares_filesystem_write(&self) -> bool {
        self.normalized_capabilities()
            .iter()
            .any(|c| matches!(c.as_str(), "filesystem" | "fs_write" | "disk_write" | "storage"))
    }

    /// RH-A03 (Least Privilege): True, wenn das Manifest explizit native FFI / `ctypes.dlopen`
    /// (`native_ext` / `ctypes` / `ffi`) anfordert.
    pub fn allows_native_ext(&self) -> bool {
        self.normalized_capabilities()
            .iter()
            .any(|c| matches!(c.as_str(), "native_ext" | "ctypes" | "ffi"))
    }
}

/// The six plugin kind families this port distinguishes (upstream discovery systems).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum PluginKind {
    /// General plugins: hooks + `register_tool` + CLI commands (`standalone`/`backend`,
    /// top-level or non-provider category dirs like web/, browser/, video_gen/).
    General,
    /// Memory providers — `plugins/memory/<name>/`, activated via `memory.provider`.
    MemoryProvider,
    /// Model providers — `kind: model-provider` or `plugins/model-providers/<name>/`.
    ModelProvider,
    /// Context engines — `plugins/context_engine/<name>/` (ABC + orchestrator).
    ContextEngine,
    /// Image-gen backends — `plugins/image_gen/<name>/`.
    ImageGen,
    /// Delegation providers — `plugins/delegation/<name>/`.
    Delegation,
    /// Platform adapters — `kind: platform` or `plugins/platforms/<name>/adapter.py`.
    PlatformAdapter,
}

impl PluginKind {
    /// Stable kebab-case identifier (e.g. `"memory-provider"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::MemoryProvider => "memory-provider",
            Self::ModelProvider => "model-provider",
            Self::ContextEngine => "context-engine",
            Self::ImageGen => "image-gen",
            Self::Delegation => "delegation",
            Self::PlatformAdapter => "platform-adapter",
        }
    }
}

impl std::fmt::Display for PluginKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upstream `_detect_kind_from_source`: the kind implied by source markers in `__init__.py`
/// (first 8192 chars). Memory/cron/computer-use provider markers → `"exclusive"`;
/// `register_provider` + `ProviderProfile` → `"model-provider"`; else `None`.
pub fn detect_upstream_kind_from_source(source_text: &str) -> Option<&'static str> {
    const HEAD: usize = 8192;
    let end = source_text.floor_char_boundary(source_text.len().min(HEAD));
    let head = &source_text[..end];
    if head.contains("register_memory_provider")
        || head.contains("MemoryProvider")
        || head.contains("register_cron_scheduler")
        || head.contains("CronScheduler")
        || head.contains("register_computer_use_provider")
        || head.contains("ComputerUseProvider")
    {
        return Some("exclusive");
    }
    if head.contains("register_provider") && head.contains("ProviderProfile") {
        return Some("model-provider");
    }
    None
}

/// Full kind classification, mirroring upstream:
///
/// 1. Category directories with dedicated provider discovery win (upstream excludes
///    `memory/`, `context_engine/`, `model-providers/` & co. from the general scan;
///    `platforms/` adapters are gateway-owned).
/// 2. The explicit `kind:` field (`standalone`/`backend`/`exclusive` → General family,
///    `model-provider` → ModelProvider, `platform` → PlatformAdapter; unknown values are
///    treated as `standalone`, like upstream).
/// 3. No explicit kind + `__init__.py` source available: marker auto-detection
///    (`"exclusive"` stays in the General family here — upstream's exclusive bucket is not one
///    of the six families; `"model-provider"` → ModelProvider).
pub fn classify_kind(
    manifest: &PluginManifest,
    category: Option<&str>,
    init_source: Option<&str>,
) -> PluginKind {
    // 1. Category directories with dedicated provider discovery.
    match category {
        Some("memory") => return PluginKind::MemoryProvider,
        Some(c) if c == "model-providers" || c == "model_providers" => {
            return PluginKind::ModelProvider;
        }
        Some("context_engine") => return PluginKind::ContextEngine,
        Some("image_gen") => return PluginKind::ImageGen,
        Some("delegation") => return PluginKind::Delegation,
        Some("platforms") => return PluginKind::PlatformAdapter,
        _ => {}
    }

    // 2. Explicit kind field (upstream `_manifest_kind` normalization).
    match manifest.normalized_kind() {
        "model-provider" => return PluginKind::ModelProvider,
        "platform" => return PluginKind::PlatformAdapter,
        _ => {}
    }

    // 3. Source-marker auto-detection when no kind is declared at all. ("exclusive" markers —
    // memory/cron/computer-use providers outside their category dirs — stay General in this port's
    // six-family scheme; upstream keeps them out of the general manager's eager import.)
    if manifest.kind.is_none()
        && let Some(source) = init_source
        && detect_upstream_kind_from_source(source) == Some("model-provider")
    {
        return PluginKind::ModelProvider;
    }

    PluginKind::General
}

// ── Parsing ─────────────────────────────────────────────────────────────────────

/// Result of parsing one `plugin.yaml`: the manifest plus the unknown top-level keys that were
/// tolerated (upstream warns and continues; v1 files at debug level).
#[derive(Debug, Clone)]
pub struct ManifestParse {
    pub manifest: PluginManifest,
    /// Top-level keys outside [`KNOWN_MANIFEST_FIELDS`], sorted.
    pub unknown_fields: Vec<String>,
}

/// Parse `plugin.yaml` text into a tolerant [`PluginManifest`].
///
/// `default_name` is the plugin directory name — upstream falls back to it when `name:` is
/// missing or empty. An empty document parses as an empty manifest (upstream `... or {}`).
/// Errors only on YAML syntax problems or a non-mapping top level (upstream #14066).
pub fn parse_manifest_text(text: &str, default_name: &str) -> anyhow::Result<ManifestParse> {
    const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
    if text.len() > MAX_MANIFEST_BYTES {
        anyhow::bail!("plugin.yaml überschreitet 1-MiB-Größenlimit");
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text); // upstream reads utf-8-sig
    let yaml_value: serde_yaml::Value = serde_yaml::from_str(text)
        .map_err(|err| anyhow::anyhow!("YAML-Parsefehler in plugin.yaml: {err}"))?;

    // Empty document → empty mapping (upstream `fast_safe_load(...) or {}`).
    let json_value: Value = if yaml_value.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::to_value(&yaml_value)
            .map_err(|err| anyhow::anyhow!("YAML-Wert nicht konvertierbar: {err}"))?
    };

    let object = json_value.as_object().ok_or_else(|| {
        anyhow::anyhow!(
            "plugin.yaml: oberstes Element muss ein Mapping sein, ist {}",
            value_type_name(&json_value)
        )
    })?;

    // Forward compat: unknown fields are collected + logged, never fatal.
    let known: BTreeSet<&str> = KNOWN_MANIFEST_FIELDS.iter().copied().collect();
    let mut unknown_fields: Vec<String> = object
        .keys()
        .filter(|key| !known.contains(key.as_str()))
        .map(String::from)
        .collect();
    unknown_fields.sort();
    if !unknown_fields.is_empty() {
        tracing::warn!(
            target: "hermes_plugins.manifest",
            plugin = default_name,
            fields = %unknown_fields.join(", "),
            "Unbekannte Manifest-Felder ignoriert (Plugin lädt trotzdem)"
        );
    }

    let mut manifest: PluginManifest = serde_json::from_value(json_value)
        .map_err(|err| anyhow::anyhow!("Manifest-Feld fehlerhaft: {err}"))?;
    if manifest.name.trim().is_empty() {
        manifest.name = default_name.to_string();
    }

    Ok(ManifestParse {
        manifest,
        unknown_fields,
    })
}

fn value_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "Zahl",
        Value::String(_) => "Zeichenkette",
        Value::Array(_) => "Liste",
        Value::Object(_) => "Mapping",
    }
}

// ── Discovery ───────────────────────────────────────────────────────────────────

/// One discovered plugin: the (path, manifest) pair plus upstream registry metadata.
#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    /// Absolute path of the `plugin.yaml` file.
    pub path: PathBuf,
    /// Plugin directory relative to the scan root (`"memory/byterover"` or `"disk-cleanup"`).
    pub rel_dir: String,
    /// Upstream registry key: `cat/name` for category plugins, manifest name otherwise.
    pub key: String,
    pub manifest: PluginManifest,
}

impl DiscoveredPlugin {
    /// Kind family derived from the manifest + directory location (upstream logic).
    pub fn kind(&self) -> PluginKind {
        let category = self
            .rel_dir
            .split('/')
            .next()
            .filter(|c| *c != self.rel_dir);
        classify_kind(&self.manifest, category, None)
    }
}

/// Per-file parse error collected during discovery (never aborts the scan).
#[derive(Debug, Clone)]
pub struct DiscoveryError {
    pub path: PathBuf,
    pub message: String,
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

/// Result of scanning a plugins root: all successfully parsed manifests plus per-file errors.
#[derive(Debug, Clone, Default)]
pub struct PluginDiscovery {
    /// Successfully parsed `(path, manifest)` pairs (sorted by directory).
    pub plugins: Vec<DiscoveredPlugin>,
    /// Per-file parse errors (the scan continues past them).
    pub errors: Vec<DiscoveryError>,
}

/// Scan a plugins root for all `plugin.yaml` files (upstream `scan_directory`): flat
/// `<root>/<name>/plugin.yaml` or category `<root>/<cat>/<name>/plugin.yaml`, depth capped at
/// two. Per-file parse errors are collected in [`PluginDiscovery::errors`] and never abort the
/// scan; dunder/foreign-harness directories are skipped like upstream.
pub fn discover_plugins(root: &Path) -> PluginDiscovery {
    let mut discovery = PluginDiscovery::default();
    if root.is_dir() {
        scan_directory(root, root, 0, &mut discovery);
    } else {
        tracing::warn!(target: "hermes_plugins.manifest", path = %root.display(), "Plugins-Verzeichnis nicht gefunden");
    }
    discovery
}

fn scan_directory(dir: &Path, root: &Path, depth: u32, out: &mut PluginDiscovery) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        tracing::warn!(target: "hermes_plugins.manifest", path = %dir.display(), "Plugins-Verzeichnis nicht lesbar");
        return;
    };

    let mut children: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| !entry.file_type().map(|ft| ft.is_symlink()).unwrap_or(true))
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && !is_skipped_plugin_dir(
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(""),
                )
        })
        .collect();
    children.sort();

    for child in children {
        let manifest_file = ["plugin.yaml", "plugin.yml"]
            .iter()
            .map(|file| child.join(file))
            .find(|path| path.is_file());

        match manifest_file {
            Some(file) => {
                let dir_name = child
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                let rel_dir = file
                    .parent()
                    .and_then(|p| p.strip_prefix(root).ok())
                    .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|| dir_name.clone());
                match std::fs::read_to_string(&file).and_then(|text| {
                    parse_manifest_text(&text, &dir_name).map_err(|err| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
                    })
                }) {
                    Ok(parsed) => out.plugins.push(DiscoveredPlugin {
                        key: if rel_dir.contains('/') {
                            rel_dir.clone()
                        } else {
                            parsed.manifest.name.clone()
                        },
                        path: file,
                        rel_dir,
                        manifest: parsed.manifest,
                    }),
                    Err(err) => out.errors.push(DiscoveryError {
                        path: file,
                        message: err.to_string(),
                    }),
                }
            }
            None if depth >= 1 => {
                // Upstream depth cap: no plugin.yaml and already one level deep.
            }
            None => scan_directory(&child, root, depth + 1, out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_kind_falls_back_to_standalone() {
        let manifest = PluginManifest::default();
        assert_eq!(manifest.normalized_kind(), "standalone");
        let mut m = PluginManifest {
            kind: Some("  MODEL-PROVIDER ".to_string()),
            ..Default::default()
        };
        assert_eq!(m.normalized_kind(), "model-provider");
        m.kind = Some("warp-drive".to_string()); // unknown → standalone (upstream warns)
        assert_eq!(m.normalized_kind(), "standalone");
    }

    #[test]
    fn effective_hooks_prefers_provides_hooks() {
        let mut m = PluginManifest {
            provides_hooks: vec!["pre_tool_call".to_string()],
            hooks: vec!["legacy_hook".to_string()],
            ..Default::default()
        };
        assert_eq!(
            m.effective_provides_hooks(),
            ["pre_tool_call".to_string()].as_slice()
        );
        m.provides_hooks.clear();
        assert_eq!(
            m.effective_provides_hooks(),
            ["legacy_hook".to_string()].as_slice()
        );
    }

    #[test]
    fn source_detection_markers() {
        assert_eq!(
            detect_upstream_kind_from_source("class X(MemoryProvider): ..."),
            Some("exclusive")
        );
        assert_eq!(
            detect_upstream_kind_from_source(
                "def register(ctx):\n    ctx.register_provider(ProviderProfile(...))"
            ),
            Some("model-provider")
        );
        // Both markers present: exclusive wins (upstream checks it first).
        assert_eq!(
            detect_upstream_kind_from_source("MemoryProvider + ProviderProfile"),
            Some("exclusive")
        );
        assert_eq!(
            detect_upstream_kind_from_source("def register(ctx): pass"),
            None
        );
    }

    #[test]
    fn parse_lenient_coercions() {
        let text = r#"
name: demo
version: 1
author:
  name: Alice
  email: alice@example.com
requires_env:
  - PLAIN_KEY
  - name: SPEC_KEY
    password: true
tags: [a, 2]
manifest_version: "2"
api_version: nope
"#;
        let parsed = parse_manifest_text(text, "demo-dir").expect("parse");
        assert_eq!(parsed.manifest.version, "1"); // int → string (upstream str() coercion)
        assert_eq!(parsed.manifest.author, "Alice, alice@example.com"); // mapping joined name,email,url
        assert_eq!(parsed.manifest.requires_env.len(), 2);
        assert_eq!(parsed.manifest.requires_env[0].name(), Some("PLAIN_KEY"));
        assert_eq!(parsed.manifest.requires_env[1].name(), Some("SPEC_KEY"));
        assert_eq!(parsed.manifest.tags, vec!["a".to_string(), "2".to_string()]);
        assert_eq!(parsed.manifest.manifest_version, 2); // string int → 2
        assert_eq!(parsed.manifest.api_version, None); // non-int ignored (upstream warns)
    }

    #[test]
    fn parse_empty_document_uses_default_name() {
        let parsed = parse_manifest_text("", "fallback-dir").expect("empty doc parses");
        assert_eq!(parsed.manifest.name, "fallback-dir");
    }

    #[test]
    fn parse_non_mapping_top_level_fails() {
        assert!(parse_manifest_text("- a\n- b\n", "x").is_err());
        assert!(parse_manifest_text("just a string", "x").is_err());
    }

    #[test]
    fn unknown_fields_are_collected_not_fatal() {
        let text = "name: x\nversion: 1.0\ntotally_new_field: [1, 2]\n";
        let parsed = parse_manifest_text(text, "x").expect("parse");
        assert_eq!(parsed.unknown_fields, vec!["totally_new_field".to_string()]);
        assert_eq!(parsed.manifest.name, "x");
    }

    #[test]
    fn discovery_finds_flat_and_category_plugins_with_errors_collected() {
        let root = tempfile::tempdir().expect("tempdir");
        // flat plugin
        std::fs::create_dir_all(root.path().join("alpha")).unwrap();
        std::fs::write(
            root.path().join("alpha/plugin.yaml"),
            "name: alpha\nversion: 1.0\n",
        )
        .unwrap();
        // category plugin
        std::fs::create_dir_all(root.path().join("memory/beta")).unwrap();
        std::fs::write(
            root.path().join("memory/beta/plugin.yaml"),
            "name: beta\ndescription: memory provider\n",
        )
        .unwrap();
        // broken manifest → collected, not fatal
        std::fs::create_dir_all(root.path().join("gamma")).unwrap();
        std::fs::write(root.path().join("gamma/plugin.yaml"), "name: [unclosed\n").unwrap();
        // dunder dir skipped
        std::fs::create_dir_all(root.path().join("__pycache__")).unwrap();

        let discovery = discover_plugins(root.path());
        assert_eq!(discovery.plugins.len(), 2, "errors must not abort the scan");
        assert_eq!(discovery.errors.len(), 1);
        assert!(discovery.errors[0].path.ends_with("gamma/plugin.yaml"));

        let alpha = &discovery.plugins[0];
        assert_eq!(alpha.rel_dir, "alpha");
        assert_eq!(alpha.key, "alpha");
        assert_eq!(alpha.kind(), PluginKind::General);
        let beta = &discovery.plugins[1];
        assert_eq!(beta.rel_dir, "memory/beta");
        assert_eq!(beta.key, "memory/beta");
        assert_eq!(beta.kind(), PluginKind::MemoryProvider);
    }

    #[test]
    fn classify_kind_matrix() {
        let mut m = PluginManifest::default();
        // Category dirs win over the kind field (upstream dedicated discovery).
        assert_eq!(
            classify_kind(&m, Some("memory"), None),
            PluginKind::MemoryProvider
        );
        assert_eq!(
            classify_kind(&m, Some("model-providers"), None),
            PluginKind::ModelProvider
        );
        assert_eq!(
            classify_kind(&m, Some("context_engine"), None),
            PluginKind::ContextEngine
        );
        assert_eq!(
            classify_kind(&m, Some("image_gen"), None),
            PluginKind::ImageGen
        );
        assert_eq!(
            classify_kind(&m, Some("delegation"), None),
            PluginKind::Delegation
        );
        assert_eq!(
            classify_kind(&m, Some("platforms"), None),
            PluginKind::PlatformAdapter
        );

        // Explicit kind field outside category dirs.
        m.kind = Some("model-provider".to_string());
        assert_eq!(classify_kind(&m, None, None), PluginKind::ModelProvider);
        m.kind = Some("platform".to_string());
        assert_eq!(classify_kind(&m, None, None), PluginKind::PlatformAdapter);
        m.kind = Some("backend".to_string());
        assert_eq!(classify_kind(&m, None, None), PluginKind::General);

        // Source detection only when no kind is declared.
        m.kind = None;
        let src = "def register(ctx):\n    ctx.register_provider(ProviderProfile())\n";
        assert_eq!(
            classify_kind(&m, None, Some(src)),
            PluginKind::ModelProvider
        );
        assert_eq!(classify_kind(&m, None, None), PluginKind::General);
    }

    #[test]
    fn roundtrip_json_is_stable() {
        let text = r#"
name: rt
version: 1.2.3
description: roundtrip test
author: NousResearch
kind: backend
requires_env:
  - KEY_A
  - name: KEY_B
    password: true
provides_tools: [t1, t2]
"#;
        let first = parse_manifest_text(text, "rt").expect("parse");
        let value = serde_json::to_value(&first.manifest).expect("serialize");
        let second: PluginManifest = serde_json::from_value(value).expect("deserialize");
        assert_eq!(first.manifest, second);
    }
}
