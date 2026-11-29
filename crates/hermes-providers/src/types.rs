use serde_json::{Value, json};

// ── Phase 2.2: Error-Classification für die Provider-Fallback-Kette ────────────
/// Classification of a failed provider call; decides whether the fallback chain retries, waits or gives up.
/// Klassifizierung von Provider-Fehlern (entscheidet, ob/wohin gefailt wird).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderErrorKind {
    /// Auth-Fehler (401/403) — mit demselben Key erneut versuchen bringt nichts.
    Auth,
    /// Rate-Limit (429) — kurz warten oder Fallback-Modell probieren.
    RateLimit,
    /// Request lief in einen Timeout — Fallback-Modell probieren.
    Timeout,
    /// Server nicht erreichbar / 5xx — Fallback-Modell probieren.
    Unavailable,
    /// Request selbst ungültig (sonstiges 4xx) — kein Fallback sinnvoll.
    BadRequest,
    /// Sonstiges/Unbekanntes.
    Other,
}

impl ProviderErrorKind {
    /// Stable snake_case name of this error kind (used in logs/UI).
    pub fn label(self) -> &'static str {
        match self {
            ProviderErrorKind::Auth => "auth",
            ProviderErrorKind::RateLimit => "rate_limit",
            ProviderErrorKind::Timeout => "timeout",
            ProviderErrorKind::Unavailable => "unavailable",
            ProviderErrorKind::BadRequest => "bad_request",
            ProviderErrorKind::Other => "other",
        }
    }

    /// Map an HTTP status code to a kind (401/403→Auth, 429→RateLimit, 5xx→Unavailable, other 4xx→BadRequest).
    /// Klassifiziert einen HTTP-Status-Code.
    pub fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => ProviderErrorKind::Auth,
            429 => ProviderErrorKind::RateLimit,
            500..=599 => ProviderErrorKind::Unavailable,
            400..=499 => ProviderErrorKind::BadRequest,
            _ => ProviderErrorKind::Other,
        }
    }
}

/// Structured error for one provider call; `status` is None when no HTTP response arrived at all (network/timeout).
/// Strukturierter Provider-Call-Fehler mit Klassifikation (Phase 2.2).
#[derive(Debug)]
pub struct ProviderCallError {
    pub kind: ProviderErrorKind,
    pub status: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for ProviderCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ProviderCallError {}


/// Inference generation parameters forwarded from UI/config into provider requests.
/// Konfigurierbare Denktiefe (wird an OpenAI-kompatible & lokale Server weitergereicht).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub fn from_config_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "false" | "disabled" | "off" => Some(Self::None),
            "minimal" => Some(Self::Minimal),
            "low" | "niedrig" => Some(Self::Low),
            "medium" | "mittel" => Some(Self::Medium),
            "high" | "xhigh" | "max" | "ultra" | "hoch" => Some(Self::High),
            _ => None,
        }
    }

    pub fn as_openai_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceTier {
    Auto,
    Default,
    Flex,
}

impl ServiceTier {
    pub fn from_config_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "default" => Some(Self::Default),
            "flex" | "priority" => Some(Self::Flex),
            _ => None,
        }
    }

    pub fn as_api_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => Some("auto"),
            Self::Default => Some("default"),
            Self::Flex => Some("flex"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct InferenceOptions {
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub service_tier: Option<ServiceTier>,
    /// KV-Cache / Prompt-Cache Affinitätsschlüssel (max. 64 Zeichen).
    pub prompt_cache_key: Option<String>,
    /// Deterministischer Server-Slot (`id_slot`) für Multi-Slot llama.cpp / lokale Backends.
    pub kv_cache_slot: Option<u32>,
    /// Aktiviert `cache_prompt: true` auf lokalen OpenAI-kompatiblen Endpoints (Default: true).
    pub cache_prompt: Option<bool>,
}

pub type StreamTextCallback = Box<dyn FnMut(&str) + Send>;
pub type StreamToolStartCallback = Box<dyn FnMut(usize, &str, &str) + Send>;

pub fn format_stream_error_message(err: &Value) -> (ProviderErrorKind, String) {
    let raw_msg = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if raw_msg.contains("terminated") {
        (
            ProviderErrorKind::Unavailable,
            format!(
                "Inferenz-Stream-Fehler: {} — Der Inferenz-Server hat den Stream vorzeitig beendet (häufig bei VRAM-/Kontextfenster-Überlauf, zu großem max_tokens oder Modell-Entladung in LM Studio/Ollama).",
                err
            ),
        )
    } else {
        (
            ProviderErrorKind::Other,
            format!("Inferenz-Stream-Fehler: {}", err),
        )
    }
}

/// Callbacks invoked incrementally while streaming tokens/thinking from a provider.
#[derive(Default)]
pub struct StreamCallbacks {
    pub on_content: Option<StreamTextCallback>,
    pub on_reasoning: Option<StreamTextCallback>,
    pub on_tool_start: Option<StreamToolStartCallback>,
}

impl StreamCallbacks {
    pub(crate) fn emit_content(&mut self, text: &str) {
        if !text.is_empty()
            && let Some(cb) = self.on_content.as_mut()
        {
            cb(text);
        }
    }

    pub(crate) fn emit_reasoning(&mut self, text: &str) {
        if !text.is_empty()
            && let Some(cb) = self.on_reasoning.as_mut()
        {
            cb(text);
        }
    }

    pub(crate) fn emit_tool_start(&mut self, index: usize, call_id: &str, name: &str) {
        if !name.trim().is_empty()
            && let Some(cb) = self.on_tool_start.as_mut()
        {
            cb(index, call_id, name);
        }
    }
}

/// Stateful UTF-8-safe splitter routing `<think>...</think>` spans to reasoning across chunk boundaries.
#[derive(Default)]
pub struct ThinkStreamSplitter {
    pending: String,
    in_think: bool,
}

impl ThinkStreamSplitter {
    const OPEN_TAG: &'static str = "<think>";
    const CLOSE_TAG: &'static str = "</think>";

    fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
        let n = needle.as_bytes();
        if n.is_empty() || haystack.len() < n.len() {
            return None;
        }
        haystack
            .as_bytes()
            .windows(n.len())
            .position(|w| w.eq_ignore_ascii_case(n))
    }

    /// Feed a streamed content chunk and invoke `emit(is_reasoning, slice)` for each safe span.
    pub fn feed(&mut self, chunk: &str, emit: &mut impl FnMut(bool, &str)) {
        if chunk.is_empty() {
            return;
        }
        self.pending.push_str(chunk);
        loop {
            let tag = if self.in_think {
                Self::CLOSE_TAG
            } else {
                Self::OPEN_TAG
            };
            if let Some(idx) = Self::find_ascii_ci(&self.pending, tag) {
                if idx > 0 {
                    emit(self.in_think, &self.pending[..idx]);
                }
                self.pending.drain(..idx + tag.len());
                self.in_think = !self.in_think;
                continue;
            }
            // Hold a trailing partial ASCII prefix of the active tag so split tags never leak raw.
            let len = self.pending.len();
            let max_prefix = (tag.len() - 1).min(len);
            let hold = (1..=max_prefix)
                .rev()
                .find(|&k| {
                    self.pending.is_char_boundary(len - k)
                        && self.pending[len - k..].eq_ignore_ascii_case(&tag[..k])
                })
                .unwrap_or(0);
            let emit_len = len - hold;
            if emit_len > 0 {
                emit(self.in_think, &self.pending[..emit_len]);
                self.pending.drain(..emit_len);
            }
            break;
        }
    }

    /// Flush any held trailing fragment once the stream ends.
    pub fn finish(&mut self, emit: &mut impl FnMut(bool, &str)) {
        if !self.pending.is_empty() {
            emit(self.in_think, &self.pending);
            self.pending.clear();
        }
    }
}

#[cfg(test)]
mod think_splitter_tests {
    use super::ThinkStreamSplitter;

    #[test]
    fn think_splitter_handles_case_insensitive_split_tags_and_utf8() {
        let mut s = ThinkStreamSplitter::default();
        let mut r = String::new();
        let mut c = String::new();
        for chunk in ["Vor ", "<TH", "INK>äöü🌡️", "</TH", "INK>Nach"] {
            s.feed(chunk, &mut |is_r, slice| {
                if is_r { r.push_str(slice); } else { c.push_str(slice); }
            });
        }
        s.finish(&mut |is_r, slice| {
            if is_r { r.push_str(slice); } else { c.push_str(slice); }
        });
        assert_eq!(r, "äöü🌡️");
        assert_eq!(c, "Vor Nach");
    }
}


/// Normalisiert OpenAI-Nachrichten für strikte Jinja-Templates (z. B. Qwen3.5/3.6 in LM Studio):
/// höchstens eine `system`-Nachricht und ausschließlich an Index 0 (`System message must be at the beginning`).
pub fn normalize_openai_messages(messages: &[Value]) -> Vec<Value> {
    let mut system_parts: Vec<String> = Vec::new();
    let mut rest: Vec<Value> = Vec::with_capacity(messages.len());
    let mut saw_non_system = false;
    for m in messages {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
        if role == "system" {
            let content = m
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim();
            if !saw_non_system {
                if !content.is_empty() {
                    system_parts.push(content.to_string());
                }
            } else if !content.is_empty() {
                // Mitten in der Historie (z. B. Compaction/System-Notiz) in `user` umwandeln,
                // damit `system` niemals auf Index > 0 erscheint.
                let mut converted = m.clone();
                converted["role"] = json!("user");
                converted["content"] = json!(format!("[System-Kontext]\n{content}"));
                rest.push(converted);
            }
        } else {
            saw_non_system = true;
            rest.push(m.clone());
        }
    }
    let mut out = Vec::with_capacity(rest.len() + 1);
    if !system_parts.is_empty() {
        out.push(json!({
            "role": "system",
            "content": system_parts.join("\n\n")
        }));
    }
    out.extend(rest);
    out
}

