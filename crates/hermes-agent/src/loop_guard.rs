//! Graduated loop detection and automatic recovery steering for the ReAct turn loop.
//!
//! Detects consecutive identical errors, repeated identical tool calls, 2-step/3-step
//! oscillation cycles (`A -> B -> A -> B` or `A -> B -> C -> A -> B -> C`), repeated
//! failures against the same normalized target path across varied tools/flags,
//! consecutive heterogeneous error streaks, and redundant read-only probes without
//! intervening mutations. Instead of aborting immediately on the first loop, it injects
//! escalating recovery steering messages up to `max_recovery_attempts` (default 3)
//! before forcing a clean stop.

use std::collections::HashMap;

/// Kind of stagnation or oscillation loop detected across consecutive ReAct steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopKind {
    IdenticalError,
    IdenticalToolCall,
    OscillationCycle(usize),
    RepeatedTargetFailure,
    ErrorStreak,
    RedundantReadOnlyProbe,
    DegenerateOutputRepetition,
    /// Phase 3: Identische nicht-triviale Tool-Ausgaben wiederholen sich im selben Turn ohne Mutation.
    IdenticalToolOutput,
    /// Phase 3 (Teil 2d): Wiederholte Nutzer-Ablehnung (Approval Deny/Timeout) derselben Aktion.
    RepeatedApprovalDenial,
}

impl LoopKind {
    pub fn reason_key(self) -> &'static str {
        match self {
            Self::IdenticalError => "identical_error_loop",
            Self::IdenticalToolCall => "identical_tool_call_loop",
            Self::OscillationCycle(2) => "oscillation_cycle_2",
            Self::OscillationCycle(_) => "oscillation_cycle_3",
            Self::RepeatedTargetFailure => "repeated_target_failure",
            Self::ErrorStreak => "consecutive_error_streak",
            Self::RedundantReadOnlyProbe => "redundant_readonly_probe",
            Self::DegenerateOutputRepetition => "degenerate_output_repetition",
            Self::IdenticalToolOutput => "identical_tool_output_loop",
            Self::RepeatedApprovalDenial => "repeated_approval_denial",
        }
    }

    fn label_de(self) -> String {
        match self {
            Self::IdenticalError => "wiederholte identische Fehlerausgabe".to_string(),
            Self::IdenticalToolCall => "wiederholter identischer Werkzeug-Aufruf".to_string(),
            Self::OscillationCycle(n) => format!("{n}-Schritt-Ping-Pong-Schleife"),
            Self::RepeatedTargetFailure => "wiederholter Fehlschlag auf demselben Zielpfad".to_string(),
            Self::ErrorStreak => "anhaltende Serie aufeinanderfolgender Werkzeugfehler".to_string(),
            Self::RedundantReadOnlyProbe => "redundante wiederholte Lese-Abfrage ohne Änderung".to_string(),
            Self::DegenerateOutputRepetition => "degenerierte Text-/Token-Wiederholungsschleife".to_string(),
            Self::IdenticalToolOutput => "wiederholte identische Werkzeug-Ausgabe ohne Fortschritt".to_string(),
            Self::RepeatedApprovalDenial => "wiederholte Freigabe-Ablehnung derselben Aktion".to_string(),
        }
    }
}

/// Decision returned by `LoopGuard::record_step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopAction {
    Continue,
    Steer {
        kind: LoopKind,
        attempt: usize,
        max_attempts: usize,
        repeats: usize,
        signature: String,
        message: String,
    },
    HardStop {
        kind: LoopKind,
        attempts_exhausted: usize,
        max_attempts: usize,
        repeats: usize,
        signature: String,
        system_message: String,
        fallback_response: String,
    },
}

/// Stateful per-turn loop detector with configurable recovery steering budget.
#[derive(Debug, Clone)]
pub struct LoopGuard {
    enabled: bool,
    max_recovery_attempts: usize,
    recovery_attempts: usize,
    last_error_sig: Option<String>,
    consecutive_error_repeats: usize,
    consecutive_any_errors: usize,
    target_failure_counts: HashMap<String, usize>,
    readonly_probe_counts: HashMap<String, usize>,
    /// Phase 3: Nicht-konsekutiver Frequenzzähler für identische Aufrufe im laufenden Turn
    /// (fängt alternierende `A -> B1 -> A -> B2 -> A`-Schleifen sofort bei Wiederholung #3).
    turn_call_counts: HashMap<String, usize>,
    /// Phase 3: Zähler für identische Tool-Ausgaben ohne zwischenzeitliche Mutation.
    turn_output_counts: HashMap<String, usize>,
    /// Phase 3 (2d): Zähler für wiederholte Approval-Ablehnungen je `(tool, target)`.
    approval_denial_counts: HashMap<String, usize>,
    recent_call_sigs: Vec<String>,
    last_call_sig: Option<String>,
    identical_call_repeats: usize,
}

impl LoopGuard {
    pub fn new(enabled: bool, max_recovery_attempts: usize) -> Self {
        Self {
            enabled,
            max_recovery_attempts: max_recovery_attempts.min(10),
            recovery_attempts: 0,
            last_error_sig: None,
            consecutive_error_repeats: 0,
            consecutive_any_errors: 0,
            target_failure_counts: HashMap::new(),
            readonly_probe_counts: HashMap::new(),
            turn_call_counts: HashMap::new(),
            turn_output_counts: HashMap::new(),
            approval_denial_counts: HashMap::new(),
            recent_call_sigs: Vec::with_capacity(12),
            last_call_sig: None,
            identical_call_repeats: 0,
        }
    }

    /// Phase 3 (2d): Registriert eine Approval-Ablehnung für `(tool_name, target_key)` und liefert
    /// den aktuellen Ablehnungszähler (ab `>= 2` löst `turn_loop` eine HIL-Clarify-Eskalation aus).
    pub fn record_approval_denial(&mut self, tool_name: &str, target_key: &str) -> usize {
        if !self.enabled {
            return 0;
        }
        let norm_target: String = target_key
            .trim()
            .to_ascii_lowercase()
            .chars()
            .take(80)
            .collect();
        let key = format!("{}::{}", tool_name.trim().to_ascii_lowercase(), norm_target);
        let cnt = self.approval_denial_counts.entry(key).or_insert(0);
        *cnt += 1;
        *cnt
    }

    pub fn record_step(&mut self, call_sig: &str, error_sig: Option<&str>) -> LoopAction {
        self.record_step_with_outputs(call_sig, error_sig, &[])
    }

    /// Wie [`Self::record_step`], berücksichtigt aber zusätzlich normalisierte Tool-Output-Signaturen
    /// (`"<tool>:<hash>"`), um wiederholte identische Ausgaben ohne Fortschritt zu erkennen (Phase 3).
    pub fn record_step_with_outputs(
        &mut self,
        call_sig: &str,
        error_sig: Option<&str>,
        output_sigs: &[String],
    ) -> LoopAction {
        if !self.enabled {
            return LoopAction::Continue;
        }

        let has_error = error_sig.is_some_and(|s| !s.trim().is_empty());
        let mut repeated_target_hit: Option<(usize, String)> = None;

        if let Some(err) = error_sig.filter(|s| !s.trim().is_empty()) {
            self.consecutive_any_errors += 1;
            if self.last_error_sig.as_deref() == Some(err) {
                self.consecutive_error_repeats += 1;
            } else {
                self.last_error_sig = Some(err.to_string());
                self.consecutive_error_repeats = 1;
            }
            if !is_code_or_policy_progress_error(err)
                && let Some(target_key) = normalize_target_from_call_or_error(call_sig, Some(err))
            {
                let count = self.target_failure_counts.entry(target_key.clone()).or_insert(0);
                *count += 1;
                if *count >= 2 {
                    repeated_target_hit = Some((*count, target_key));
                }
            }
        } else {
            self.last_error_sig = None;
            self.consecutive_error_repeats = 0;
            self.consecutive_any_errors = 0;
            if is_mutating_call_batch(call_sig) {
                self.readonly_probe_counts.clear();
                self.target_failure_counts.clear();
                self.turn_call_counts.clear();
                self.turn_output_counts.clear();
            }
        }

        if self.last_call_sig.as_deref() == Some(call_sig) {
            self.identical_call_repeats += 1;
        } else {
            self.last_call_sig = Some(call_sig.to_string());
            self.identical_call_repeats = 1;
        }

        // Phase 3: Nicht-konsekutiver Turn-Frequenzzähler (fängt `A -> B1 -> A -> B2 -> A`)
        let non_consec_count = {
            let entry = self.turn_call_counts.entry(call_sig.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };

        let mut redundant_readonly_hit: Option<(usize, String)> = None;
        if !has_error
            && let Some(ro_key) = normalize_readonly_probe_key(call_sig)
        {
            let count = self.readonly_probe_counts.entry(ro_key.clone()).or_insert(0);
            *count += 1;
            if *count >= 3 {
                redundant_readonly_hit = Some((*count, ro_key));
            }
        }

        let mut identical_output_hit: Option<(usize, String)> = None;
        if !has_error {
            for osig in output_sigs {
                if osig.is_empty() {
                    continue;
                }
                let count = self.turn_output_counts.entry(osig.clone()).or_insert(0);
                *count += 1;
                if *count >= 3 && identical_output_hit.is_none() {
                    identical_output_hit = Some((*count, osig.clone()));
                }
            }
        }

        self.recent_call_sigs.push(call_sig.to_string());
        if self.recent_call_sigs.len() > 12 {
            let drain = self.recent_call_sigs.len() - 12;
            self.recent_call_sigs.drain(..drain);
        }

        // v0.6.1 + Audit M-2: Striktes JSON-Parsing für einzelne `delegate_task`-Calls (verhindert
        // Bypass über `|mutating_tool`-Batches, verschachtelte `meta.action`-Felder und
        // Whitespace-Differenzen wie `{"action": "wait"}`).
        let single_delegate_action: Option<String> = call_sig
            .strip_prefix("delegate_task:")
            .and_then(|raw_args| serde_json::from_str::<serde_json::Value>(raw_args).ok())
            .and_then(|v| {
                v.as_object()?
                    .get("action")?
                    .as_str()
                    .map(|s| s.trim().to_ascii_lowercase())
            });
        let is_delegate_wait_only = single_delegate_action.as_deref() == Some("wait");
        let is_delegate_status_only = single_delegate_action.as_deref() == Some("status");
        let identical_call_threshold = if is_delegate_wait_only { 7 } else { 2 };
        let non_consec_threshold = if is_delegate_wait_only { 7 } else { 3 };

        let detected = if self.consecutive_error_repeats >= 2 {
            Some((
                LoopKind::IdenticalError,
                self.consecutive_error_repeats,
                self.last_error_sig.clone().unwrap_or_default(),
            ))
        } else if self.identical_call_repeats >= identical_call_threshold {
            Some((
                LoopKind::IdenticalToolCall,
                self.identical_call_repeats,
                call_sig.to_string(),
            ))
        } else if !is_delegate_wait_only
            && let Some(period) = detect_oscillation_period(&self.recent_call_sigs)
        {
            Some((LoopKind::OscillationCycle(period), 2, call_sig.to_string()))
        } else if let Some((count, target_key)) = repeated_target_hit {
            Some((LoopKind::RepeatedTargetFailure, count, target_key))
        } else if self.consecutive_any_errors >= 3 {
            Some((
                LoopKind::ErrorStreak,
                self.consecutive_any_errors,
                self.last_error_sig.clone().unwrap_or_default(),
            ))
        } else if !is_delegate_wait_only
            && let Some((count, ro_key)) = redundant_readonly_hit
        {
            Some((LoopKind::RedundantReadOnlyProbe, count, ro_key))
        } else if non_consec_count >= non_consec_threshold {
            Some((
                LoopKind::IdenticalToolCall,
                non_consec_count,
                call_sig.to_string(),
            ))
        } else if !is_delegate_wait_only
            && let Some((count, osig)) = identical_output_hit
        {
            Some((LoopKind::IdenticalToolOutput, count, osig))
        } else {
            None
        };

        let Some((kind, repeats, signature)) = detected else {
            return LoopAction::Continue;
        };

        if self.recovery_attempts < self.max_recovery_attempts {
            self.recovery_attempts += 1;
            let attempt = self.recovery_attempts;
            let max_attempts = self.max_recovery_attempts;
            self.reset_window();
            let message = if is_delegate_status_only && kind == LoopKind::IdenticalToolCall {
                format!(
                    "[SYSTEM-UMLENKUNG (Loop-Schutz {attempt}/{max_attempts}): Du hast `delegate_task(action=\"status\")` {repeats}× hintereinander ohne Wartezeit gepollt. Nutze stattdessen `delegate_task(action=\"wait\", id=\"...\", wait_seconds=120)`, um effizient auf den Abschluss des Subagenten zu warten.]"
                )
            } else {
                build_steer_message(kind, attempt, max_attempts, repeats)
            };
            LoopAction::Steer {
                kind,
                attempt,
                max_attempts,
                repeats,
                signature,
                message,
            }
        } else {
            let max_attempts = self.max_recovery_attempts;
            let attempts_exhausted = self.recovery_attempts;
            let system_message = format!(
                "[SYSTEM: Loop-Schutz aktiv (permissions.stagnation_detection) — {} erkannt und alle {max_attempts} automatischen Umlenk-Versuche erschöpft. Es stehen keine weiteren Tool-Aufrufe mehr zur Verfügung. Liefere nun eine klare Abschlussantwort, benenne was bereits ausgeschlossen wurde und erkläre den Blocker.]",
                kind.label_de()
            );
            let fallback_response = if max_attempts == 0 {
                format!(
                    "⛔ Loop-Schutz: {} erkannt ({}x) — Ausführung gestoppt.",
                    kind.label_de(),
                    repeats
                )
            } else {
                format!(
                    "⛔ Loop-Schutz: {} nach {} automatischen Umlenk-Versuchen gestoppt.",
                    kind.label_de(),
                    attempts_exhausted
                )
            };
            LoopAction::HardStop {
                kind,
                attempts_exhausted,
                max_attempts,
                repeats,
                signature,
                system_message,
                fallback_response,
            }
        }
    }

    pub(crate) fn reset_window(&mut self) {
        self.last_error_sig = None;
        self.consecutive_error_repeats = 0;
        self.consecutive_any_errors = 0;
        self.target_failure_counts.clear();
        self.readonly_probe_counts.clear();
        self.turn_call_counts.clear();
        self.turn_output_counts.clear();
        self.last_call_sig = None;
        self.identical_call_repeats = 0;
        self.recent_call_sigs.clear();
    }

    /// Records a severe intra-step degenerate repetition (e.g. QLoRA babble loop or intra-batch
    /// duplicate read-only tool burst) and returns an escalating `Steer` or `HardStop`.
    pub fn record_degenerate_output(&mut self, repeats: usize, signature: String) -> LoopAction {
        if !self.enabled {
            return LoopAction::Continue;
        }
        let kind = LoopKind::DegenerateOutputRepetition;
        if self.recovery_attempts < self.max_recovery_attempts {
            self.recovery_attempts += 1;
            let attempt = self.recovery_attempts;
            let max_attempts = self.max_recovery_attempts;
            self.reset_window();
            let message = build_steer_message(kind, attempt, max_attempts, repeats);
            LoopAction::Steer {
                kind,
                attempt,
                max_attempts,
                repeats,
                signature,
                message,
            }
        } else {
            let max_attempts = self.max_recovery_attempts;
            let attempts_exhausted = self.recovery_attempts;
            let system_message = format!(
                "[SYSTEM: Loop-Schutz aktiv (permissions.stagnation_detection) — {} erkannt und alle {max_attempts} automatischen Umlenk-Versuche erschöpft. Liefere nun eine kurze, prägnante Abschlussantwort ohne Wiederholungen.]",
                kind.label_de()
            );
            let fallback_response = format!(
                "⛔ Loop-Schutz: {} nach {} automatischen Umlenk-Versuchen gestoppt.",
                kind.label_de(),
                attempts_exhausted
            );
            LoopAction::HardStop {
                kind,
                attempts_exhausted,
                max_attempts,
                repeats,
                signature,
                system_message,
                fallback_response,
            }
        }
    }
}

/// Detects severe intra-step degenerate text/phrase repetition (classic QLoRA collapse) in
/// assistant text or `<think>` traces.
///
/// Triggers on:
/// - `>= 6` consecutive identical non-empty trimmed lines (`len >= 8`), OR
/// - `>= 8` consecutive back-to-back repetitions of a `20..=160`-char substring.
///
/// Returns `Some((cleaned_prefix, repeats, signature))` so the turn loop can strip the looping
/// tail before persisting into `api_messages` (preventing KV-cache/context poisoning).
pub fn detect_and_trim_degenerate_repetition(text: &str) -> Option<(String, usize, String)> {
    if text.len() < 80 {
        return None;
    }

    // 1. Consecutive identical non-empty lines (`>= 6`).
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() >= 6 {
        let mut run_start = 0usize;
        let mut run_count = 0usize;
        let mut prev_norm = "";
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.len() >= 8 && trimmed == prev_norm {
                run_count += 1;
                if run_count >= 6 {
                    // Keep up to 2 occurrences for context, strip the looping tail.
                    let keep_end = (run_start + 2).min(i);
                    let cleaned = lines[..keep_end].join("\n").trim_end().to_string();
                    let sig = format!("line_repeat:{}", trimmed.chars().take(60).collect::<String>());
                    return Some((cleaned, run_count, sig));
                }
            } else if trimmed.len() >= 8 {
                prev_norm = trimmed;
                run_start = i;
                run_count = 1;
            } else {
                prev_norm = "";
                run_count = 0;
            }
        }
    }

    // 2. Consecutive identical inline phrase repetitions (`>= 8` repeats of `20..=160` chars).
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    if n >= 160 {
        // Scan from the tail backward for periodic repetition of length `p` in `20..=160`.
        let max_p = 160.min(n / 8);
        for p in 20..=max_p {
            let tail_start = n - p;
            let pattern = &chars[tail_start..n];
            if pattern.iter().all(|c| c.is_whitespace()) {
                continue;
            }
            let mut reps = 1usize;
            let mut pos = tail_start;
            while pos >= p && &chars[pos - p..pos] == pattern {
                reps += 1;
                pos -= p;
            }
            if reps >= 8 {
                let keep_end = (pos + p).min(n);
                let cleaned: String = chars[..keep_end].iter().collect();
                let sig_pat: String = pattern.iter().take(60).collect();
                return Some((cleaned.trim_end().to_string(), reps, format!("phrase_repeat:{sig_pat}")));
            }
        }
    }

    None
}

/// Deduplicates identical read-only tool calls emitted multiple times within a *single*
/// assistant turn (common in looping QLoRA models). Returns `(kept_indices, dropped_count)`.
pub fn dedup_identical_readonly_batch_indices(
    calls: &[(String, String)],
    is_readonly: impl Fn(&str) -> bool,
) -> (Vec<usize>, usize) {
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(calls.len());
    let mut dropped = 0usize;
    for (idx, (name, args)) in calls.iter().enumerate() {
        if is_readonly(name) {
            let norm_args: String = args.split_whitespace().collect::<Vec<_>>().join(" ");
            let key = (name.trim().to_ascii_lowercase(), norm_args);
            if seen.insert(key) {
                kept.push(idx);
            } else {
                dropped += 1;
            }
        } else {
            kept.push(idx);
        }
    }
    (kept, dropped)
}

/// Extracts a normalized target path/filename key from a tool batch signature or error
/// string so varied attempts against the same missing path (e.g. `fs_read` vs `./` vs
/// `terminal_exec`) map to the same canonical target key.
pub(crate) fn normalize_target_from_call_or_error(
    call_sig: &str,
    error_sig: Option<&str>,
) -> Option<String> {
    let extract_from = |raw: &str| -> Option<String> {
        for key in ["\"path\"", "\"file\"", "\"target\"", "\"dir\"", "\"directory\""] {
            if let Some(idx) = raw.find(key) {
                let after = &raw[idx + key.len()..];
                if let Some(colon) = after.find(':') {
                    let val = after[colon + 1..].trim_start();
                    if let Some(stripped) = val.strip_prefix('"')
                        && let Some(end) = stripped.find('"')
                    {
                        let p = normalize_path_token(&stripped[..end]);
                        if !p.is_empty() {
                            return Some(p);
                        }
                    }
                }
            }
        }
        // Fallback: extract path-like token containing `/` or `\` or `.txt`/`.rs`/`.md`/`.json`
        for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}' | '(' | ')' | ';')) {
            let trimmed = tok.trim();
            if trimmed.len() >= 4
                && (trimmed.contains('/') || trimmed.contains('\\') || trimmed.ends_with(".txt") || trimmed.ends_with(".rs") || trimmed.ends_with(".md") || trimmed.ends_with(".json") || trimmed.ends_with(".ini"))
                && !trimmed.starts_with("http://")
                && !trimmed.starts_with("https://")
            {
                let p = normalize_path_token(trimmed);
                if !p.is_empty() {
                    return Some(p);
                }
            }
        }
        None
    };

    extract_from(call_sig).or_else(|| error_sig.and_then(extract_from))
}

fn normalize_path_token(raw: &str) -> String {
    let mut s = raw
        .trim()
        .replace("\\\\", "/")
        .replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    while s.contains("//") {
        s = s.replace("//", "/");
    }
    s = s.trim_end_matches('/').to_ascii_lowercase();
    // Collapse to canonical basename when the path has directory segments so
    // `dir/missing_report.txt` and `missing_report.txt` share a failure bucket.
    if let Some(base) = s.rsplit('/').next()
        && base.len() >= 3
        && base.contains('.')
    {
        return base.to_string();
    }
    s
}

/// Extrahiert das `cmd`-/`command`-Feld aus einem `terminal_exec:<json>`-Argumentstring.
fn extract_terminal_cmd_from_args(args: &str) -> Option<String> {
    let trimmed = args.trim();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(cmd) = v["cmd"].as_str().or_else(|| v["command"].as_str())
    {
        return Some(cmd.to_string());
    }
    // Fallback bei gekürzten/nicht-parsbaren JSON-Signaturen (`{"cmd":"...`)
    for key in ["\"cmd\":\"", "\"command\":\""] {
        if let Some(pos) = trimmed.find(key) {
            let rest = &trimmed[pos + key.len()..];
            let end = rest.find('"').unwrap_or(rest.len());
            return Some(rest[..end].replace("\\\"", "\""));
        }
    }
    None
}

/// Phase 3: Prüft konservativ, ob ein `terminal_exec`-Befehl rein lesend ist (z. B. `cd ... && grep/ls/sed -n/date/echo`),
/// damit Polling- & Inspektions-Loops nicht fälschlich als „mutierend“ eingestuft werden.
pub(crate) fn is_readonly_shell_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Jede Ausgabe-Umleitung (`>`, `>>`) oder In-Place-Edit (`sed -i`) gilt als mutierend.
    if trimmed.contains('>') || trimmed.contains("`") || trimmed.contains("$(") {
        return false;
    }
    let lower_full = trimmed.to_ascii_lowercase();
    if lower_full.contains("sed -i")
        || lower_full.contains("set-content")
        || lower_full.contains("out-file")
        || lower_full.contains("add-content")
        || lower_full.contains("remove-item")
        || lower_full.contains("move-item")
        || lower_full.contains("copy-item")
    {
        return false;
    }
    // Zerlege an `;`, `&&`, `||`, `|` (Pipeline-/Sequenz-Segmente)
    let segments: Vec<&str> = trimmed
        .split([';', '|'])
        .flat_map(|s| s.split("&&"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    segments.iter().all(|seg| {
        let mut parts = seg.split_whitespace();
        let Some(first) = parts.next() else {
            return true;
        };
        let bin = first
            .trim_matches(['"', '\''])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(first)
            .to_ascii_lowercase();
        let bin = bin.strip_suffix(".exe").unwrap_or(&bin);
        match bin {
            "cd" | "ls" | "dir" | "ll" | "grep" | "rg" | "egrep" | "fgrep" | "cat" | "head"
            | "tail" | "awk" | "wc" | "date" | "echo" | "printf" | "stat" | "file" | "pwd"
            | "which" | "where" | "ps" | "uname" | "env" | "printenv" | "true" | "nl"
            | "sort" | "uniq" | "cut" | "tr" | "write-host" | "get-date" | "get-content"
            | "get-childitem" | "select-string" | "measure-object" | "select-object" => true,
            "sed" => {
                // `sed` ist nur mit `-n` (und ohne `-i`) rein lesend
                let rest: Vec<String> = parts.map(|p| p.to_ascii_lowercase()).collect();
                rest.iter().any(|p| p == "-n" || p == "--quiet" || p == "--silent")
                    && !rest.iter().any(|p| p == "-i" || p.starts_with("-i"))
            }
            "find" => {
                let rest = seg.to_ascii_lowercase();
                !rest.contains("-delete") && !rest.contains("-exec")
            }
            "git" => matches!(
                parts.next().map(|s| s.to_ascii_lowercase()).as_deref(),
                Some("status" | "diff" | "log" | "show" | "branch" | "rev-parse" | "describe" | "tag")
            ),
            _ => false,
        }
    })
}

/// Normalisiert einen rein lesenden Shell-Befehl für die Loop-Erkennung:
/// entfernt ephemere `echo ===...===`, `Write-Host ...` und `date ...`-Banner, damit Polling-Loops
/// mit wechselnden Label-Texten (`===FINAL-CHECK===` vs. `===FINAL-STATUS===`) zuverlässig zusammenfallen.
fn normalize_readonly_shell_probe(cmd: &str) -> Option<String> {
    if !is_readonly_shell_command(cmd) {
        return None;
    }
    let mut kept = Vec::new();
    for seg in cmd.split(';').flat_map(|s| s.split("&&")) {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let first = s
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['"', '\''])
            .to_ascii_lowercase();
        if matches!(
            first.as_str(),
            "echo" | "write-host" | "date" | "get-date" | "cd" | "pwd"
        ) {
            continue;
        }
        // Normalisiere reine Zeilennummern in `sed -n '1760,1780p'` leicht? Nur Whitespace kollabieren,
        // damit unterschiedliche echte Datei-Inspektionen distinct bleiben, identische/banner-variierte jedoch matchen.
        let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        kept.push(collapsed);
    }
    if kept.is_empty() {
        return None;
    }
    let joined = kept.join(" ; ");
    Some(format!(
        "terminal_ro:{}",
        joined.chars().take(160).collect::<String>()
    ))
}

fn normalize_readonly_probe_key(call_sig: &str) -> Option<String> {
    let (tool, args) = call_sig.split_once(':')?;
    let tool_norm = tool.trim().to_ascii_lowercase();
    if tool_norm == "terminal_exec" {
        if let Some(cmd) = extract_terminal_cmd_from_args(args) {
            return normalize_readonly_shell_probe(&cmd);
        }
        return None;
    }
    // Only single-tool read-only batches qualify for non-terminal probe detection
    if call_sig.contains('|') {
        return None;
    }
    if !matches!(
        tool_norm.as_str(),
        "fs_read" | "fs_list" | "search_files" | "git_status"
    ) {
        return None;
    }
    let target = normalize_target_from_call_or_error(call_sig, None)
        .unwrap_or_else(|| args.trim().to_ascii_lowercase());
    Some(format!("{tool_norm}:{target}"))
}

/// v0.6.0 (Paket A): Unterscheidet aktive Compile-/Syntax-/ExecutionPolicy-Debugging-Fehler
/// von echten Missing-File-Fehlern, damit iteratives Fixen derselben Datei keinen falschen
/// `RepeatedTargetFailure`-Loop-Guard auslöst.
fn is_code_or_policy_progress_error(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    if low.contains("nicht gefunden")
        || low.contains("existiert nicht")
        || low.contains("no such file")
        || low.contains("file not found")
        || low.contains("pathnotfound")
        || low.contains("cannot find path")
        || low.contains("does not exist")
    {
        return false;
    }
    low.contains("parsererror")
        || low.contains("syntaxerror")
        || low.contains("indentationerror")
        || low.contains("nameerror")
        || low.contains("typeerror")
        || low.contains("attributeerror")
        || low.contains("pssecurityexception")
        || low.contains("memoryerror")
        || low.contains("error cs")
        || low.contains("error msb")
        || low.contains("compilation failed")
        || low.contains("build failed")
        || low.contains("cannot compile")
}

pub(crate) fn is_mutating_call_batch(call_sig: &str) -> bool {
    // Hinweis: Shell-Pipelines enthalten selbst `|`, daher erst Top-Level-Tool-Name prüfen.
    if let Some((first_tool, first_args)) = call_sig.split_once(':')
        && first_tool.trim().eq_ignore_ascii_case("terminal_exec")
        && let Some(cmd) = extract_terminal_cmd_from_args(first_args)
    {
        return !is_readonly_shell_command(&cmd);
    }
    call_sig.split('|').any(|part| {
        let tool = part.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        matches!(
            tool.as_str(),
            "fs_write"
                | "patch"
                | "terminal_exec"
                | "process_manage"
                | "memory"
                | "folder_memory"
                | "markdown_doc_write"
                | "skill_manage"
                | "todo_list"
                | "goal_manage"
                | "execute_code"
        )
    })
}

fn detect_oscillation_period(sigs: &[String]) -> Option<usize> {
    let n = sigs.len();
    if n >= 4 && sigs[n - 4] == sigs[n - 2] && sigs[n - 3] == sigs[n - 1] && sigs[n - 4] != sigs[n - 3] {
        return Some(2);
    }
    if n >= 6
        && sigs[n - 6] == sigs[n - 3]
        && sigs[n - 5] == sigs[n - 2]
        && sigs[n - 4] == sigs[n - 1]
        && !(sigs[n - 6] == sigs[n - 5] && sigs[n - 5] == sigs[n - 4])
    {
        return Some(3);
    }
    None
}

fn build_steer_message(kind: LoopKind, attempt: usize, max_attempts: usize, repeats: usize) -> String {
    let cause = match kind {
        LoopKind::IdenticalError => format!("Du hast gerade {repeats}x hintereinander denselben Werkzeugfehler erhalten."),
        LoopKind::IdenticalToolCall => format!("Du hast gerade {repeats}x hintereinander exakt denselben Werkzeug-Aufruf ausgeführt."),
        LoopKind::OscillationCycle(p) => format!("Du pendelst in einer {p}-Schritt-Schleife zwischen denselben Werkzeug-Aufrufen hin und her."),
        LoopKind::RepeatedTargetFailure => format!("Du hast gerade {repeats}x hintereinander Fehler auf demselben Zielpfad erhalten — dieser Pfad existiert wahrscheinlich nicht oder ist nicht direkt zugreifbar."),
        LoopKind::ErrorStreak => format!("Du hast gerade {repeats} fehlgeschlagene Werkzeug-Schritte in Folge ausgeführt."),
        LoopKind::RedundantReadOnlyProbe => format!("Du hast gerade {repeats}x dieselbe unveränderte Lese-Abfrage ohne zwischenzeitliche Änderung wiederholt."),
        LoopKind::DegenerateOutputRepetition => format!("Deine Ausgabe enthielt eine degenerierte Wiederholungsschleife ({repeats}x identische Zeilen/Phrasen oder doppelte Tool-Calls)."),
        LoopKind::IdenticalToolOutput => format!("Deine letzten Werkzeug-Aufrufe haben {repeats}x exakt dieselbe unveränderte Ausgabe geliefert — es entsteht kein Fortschritt."),
        LoopKind::RepeatedApprovalDenial => format!("Dieselbe Aktion wurde {repeats}x vom Nutzer abgelehnt."),
    };
    let directive = if attempt >= max_attempts {
        "LETZTER RETTUNGSVERSUCH vor automatischem Tool-Stopp: Wiederhole KEINEN der bisherigen Aufrufe. Entweder du löst das Problem jetzt mit einem völlig neuen Schritt, oder du fragst per `clarify` nach / gibst dem Nutzer direkt eine ehrliche Diagnose."
    } else if matches!(kind, LoopKind::RepeatedTargetFailure) {
        "Wechsle die Strategie sofort: Frage diesen fehlgeschlagenen Pfad NICHT erneut ab. Nutze stattdessen einmalig `fs_list` auf das übergeordnete Verzeichnis, um den tatsächlichen Dateinamen zu finden, und lies danach die gefundene Datei direkt."
    } else if matches!(kind, LoopKind::RedundantReadOnlyProbe) {
        "Nutze die bereits gelesenen Ergebnisse aus dem Verlauf statt erneut zu lesen, führe den nächsten produktiven Schritt aus oder schließe deine Antwort direkt ab."
    } else if attempt == 2 {
        "Wechsle radikal die Perspektive: Benenne kurz, was bereits ausgeschlossen ist, und wähle einen komplett anderen Ansatz, anderes Werkzeug oder andere Argumente (ggf. `clarify`)."
    } else {
        "Wechsle die Strategie: Wiederhole diesen Schritt nicht erneut. Prüfe die Ursache anders, nutze vorhandene Ausgaben oder wähle andere Parameter/Werkzeuge."
    };
    format!(
        "[SYSTEM-UMLENKUNG {attempt}/{max_attempts}: {cause} {directive}]"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_tool_calls_steer_up_to_limit_then_hard_stop() {
        let mut guard = LoopGuard::new(true, 3);

        assert_eq!(guard.record_step("fs_read:a", None), LoopAction::Continue);
        match guard.record_step("fs_read:a", None) {
            LoopAction::Steer { kind, attempt, max_attempts, .. } => {
                assert_eq!(kind, LoopKind::IdenticalToolCall);
                assert_eq!(attempt, 1);
                assert_eq!(max_attempts, 3);
            }
            other => panic!("expected Steer #1, got {other:?}"),
        }

        // Attempt 2
        assert_eq!(guard.record_step("fs_read:a", None), LoopAction::Continue);
        assert!(matches!(
            guard.record_step("fs_read:a", None),
            LoopAction::Steer { attempt: 2, .. }
        ));

        // Attempt 3
        assert_eq!(guard.record_step("fs_read:a", None), LoopAction::Continue);
        assert!(matches!(
            guard.record_step("fs_read:a", None),
            LoopAction::Steer { attempt: 3, .. }
        ));

        // 4th detection exhausts budget -> HardStop
        assert_eq!(guard.record_step("fs_read:a", None), LoopAction::Continue);
        match guard.record_step("fs_read:a", None) {
            LoopAction::HardStop { kind, attempts_exhausted, max_attempts, fallback_response, .. } => {
                assert_eq!(kind, LoopKind::IdenticalToolCall);
                assert_eq!(attempts_exhausted, 3);
                assert_eq!(max_attempts, 3);
                assert!(fallback_response.contains("3 automatischen Umlenk-Versuchen"));
            }
            other => panic!("expected HardStop, got {other:?}"),
        }
    }

    #[test]
    fn period_2_oscillation_steers_and_recovers_on_new_calls() {
        let mut guard = LoopGuard::new(true, 3);
        assert_eq!(guard.record_step("A", None), LoopAction::Continue);
        assert_eq!(guard.record_step("B", None), LoopAction::Continue);
        assert_eq!(guard.record_step("A", None), LoopAction::Continue);
        match guard.record_step("B", None) {
            LoopAction::Steer { kind, attempt, .. } => {
                assert_eq!(kind, LoopKind::OscillationCycle(2));
                assert_eq!(attempt, 1);
            }
            other => panic!("expected OscillationCycle(2) Steer, got {other:?}"),
        }

        // Model pivots to new steps C -> D without looping
        assert_eq!(guard.record_step("C", None), LoopAction::Continue);
        assert_eq!(guard.record_step("D", None), LoopAction::Continue);
    }

    #[test]
    fn period_3_oscillation_triggers_steer() {
        let mut guard = LoopGuard::new(true, 2);
        for sig in ["A", "B", "C", "A", "B"] {
            assert_eq!(guard.record_step(sig, None), LoopAction::Continue);
        }
        match guard.record_step("C", None) {
            LoopAction::Steer { kind, attempt, .. } => {
                assert_eq!(kind, LoopKind::OscillationCycle(3));
                assert_eq!(attempt, 1);
            }
            other => panic!("expected OscillationCycle(3) Steer, got {other:?}"),
        }
    }

    #[test]
    fn identical_errors_steer_then_stop() {
        let mut guard = LoopGuard::new(true, 1);
        assert_eq!(guard.record_step("exec:1", Some("ENOENT")), LoopAction::Continue);
        match guard.record_step("exec:2", Some("ENOENT")) {
            LoopAction::Steer { kind, attempt, .. } => {
                assert_eq!(kind, LoopKind::IdenticalError);
                assert_eq!(attempt, 1);
            }
            other => panic!("expected IdenticalError Steer, got {other:?}"),
        }

        assert_eq!(guard.record_step("exec:3", Some("ENOENT")), LoopAction::Continue);
        assert!(matches!(
            guard.record_step("exec:4", Some("ENOENT")),
            LoopAction::HardStop { kind: LoopKind::IdenticalError, attempts_exhausted: 1, .. }
        ));
    }

    #[test]
    fn zero_recovery_attempts_stops_immediately() {
        let mut guard = LoopGuard::new(true, 0);
        assert_eq!(guard.record_step("A", None), LoopAction::Continue);
        assert!(matches!(
            guard.record_step("A", None),
            LoopAction::HardStop { max_attempts: 0, attempts_exhausted: 0, .. }
        ));
    }

    #[test]
    fn disabled_guard_always_continues() {
        let mut guard = LoopGuard::new(false, 0);
        for _ in 0..10 {
            assert_eq!(guard.record_step("A", Some("ERR")), LoopAction::Continue);
        }
    }

    #[test]
    fn repeated_target_failure_across_varied_tools_and_paths_triggers_steer() {
        let mut guard = LoopGuard::new(true, 3);
        assert_eq!(
            guard.record_step(
                r#"fs_read:{"path":"C:\\tmp\\missing_report.txt"}"#,
                Some("fs_read::Datei nicht gefunden: missing_report.txt")
            ),
            LoopAction::Continue
        );
        match guard.record_step(
            r#"terminal_exec:{"command":"cat ./missing_report.txt"}"#,
            Some("terminal_exec::No such file or directory: ./missing_report.txt"),
        ) {
            LoopAction::Steer { kind, attempt, message, .. } => {
                assert_eq!(kind, LoopKind::RepeatedTargetFailure);
                assert_eq!(attempt, 1);
                assert!(message.contains("fs_list"));
            }
            other => panic!("expected RepeatedTargetFailure Steer, got {other:?}"),
        }
    }

    #[test]
    fn consecutive_heterogeneous_error_streak_triggers_steer() {
        let mut guard = LoopGuard::new(true, 2);
        assert_eq!(guard.record_step("tool_a:1", Some("err_one")), LoopAction::Continue);
        assert_eq!(guard.record_step("tool_b:2", Some("err_two")), LoopAction::Continue);
        match guard.record_step("tool_c:3", Some("err_three")) {
            LoopAction::Steer { kind, attempt, repeats, .. } => {
                assert_eq!(kind, LoopKind::ErrorStreak);
                assert_eq!(attempt, 1);
                assert_eq!(repeats, 3);
            }
            other => panic!("expected ErrorStreak Steer, got {other:?}"),
        }
    }

    #[test]
    fn redundant_readonly_probe_triggers_steer_and_clears_after_mutation() {
        let mut guard = LoopGuard::new(true, 2);
        // Alternating with a different tool avoids IdenticalToolCall and OscillationCycle(2)
        assert_eq!(guard.record_step(r#"fs_list:{"path":"/repo/src"}"#, None), LoopAction::Continue);
        assert_eq!(guard.record_step("git_status:{}", None), LoopAction::Continue);
        assert_eq!(guard.record_step(r#"fs_list:{"path":"/repo/src/"}"#, None), LoopAction::Continue);
        // Intervening mutation resets the read-only probe counter
        assert_eq!(guard.record_step(r#"fs_write:{"path":"/repo/src/a.rs"}"#, None), LoopAction::Continue);
        assert_eq!(guard.record_step(r#"fs_list:{"path":"/repo/src"}"#, None), LoopAction::Continue);
        assert_eq!(guard.record_step("git_status:{}", None), LoopAction::Continue);
        assert_eq!(guard.record_step(r#"fs_list:{"path":"/repo/src"}"#, None), LoopAction::Continue);
        assert_eq!(guard.record_step(r#"search_files:{"query":"foo"}"#, None), LoopAction::Continue);
        match guard.record_step(r#"fs_list:{"path":"/repo/src"}"#, None) {
            LoopAction::Steer { kind, attempt, repeats, .. } => {
                assert_eq!(kind, LoopKind::RedundantReadOnlyProbe);
                assert_eq!(attempt, 1);
                assert_eq!(repeats, 3);
            }
            other => panic!("expected RedundantReadOnlyProbe Steer, got {other:?}"),
        }
    }

    #[test]
    fn normalize_target_unifies_windows_posix_and_relative_paths() {
        let a = normalize_target_from_call_or_error(
            r#"fs_read:{"path":"C:\\work\\sub\\Missing_Report.TXT"}"#,
            None,
        );
        let b = normalize_target_from_call_or_error(
            r#"search_files:{"path":"./sub/missing_report.txt"}"#,
            None,
        );
        assert_eq!(a.as_deref(), Some("missing_report.txt"));
        assert_eq!(a, b);
    }

    #[test]
    fn degenerate_line_repetition_trims_babble_tail() {
        let mut lines = vec!["Initial useful diagnosis line."];
        lines.extend(std::iter::repeat_n(
            "Let me double check the exact same thing again.",
            8,
        ));
        let raw = lines.join("\n");
        let (cleaned, reps, sig) =
            detect_and_trim_degenerate_repetition(&raw).expect("expected line loop detection");
        assert!(reps >= 6);
        assert!(sig.starts_with("line_repeat:"));
        assert!(cleaned.contains("Initial useful diagnosis line."));
        assert!(cleaned.len() < raw.len());
    }

    #[test]
    fn degenerate_inline_phrase_repetition_trims_qlora_collapse() {
        let prefix = "Summary of findings: ";
        let phrase = "checking the exact file path now. ";
        let raw = format!("{prefix}{}", phrase.repeat(12));
        let (cleaned, reps, sig) =
            detect_and_trim_degenerate_repetition(&raw).expect("expected phrase loop detection");
        assert!(reps >= 8);
        assert!(sig.starts_with("phrase_repeat:"));
        assert!(cleaned.starts_with(prefix));
        assert!(cleaned.len() < raw.len() / 2);
    }

    #[test]
    fn degenerate_repetition_ignores_normal_structured_output() {
        let normal = "Step 1: Read Cargo.toml\nStep 2: Patch lib.rs\nStep 3: Run cargo test\nStep 4: Verify all 12 assertions pass cleanly.";
        assert!(detect_and_trim_degenerate_repetition(normal).is_none());
    }

    #[test]
    fn record_degenerate_output_escalates_from_steer_to_hard_stop() {
        let mut guard = LoopGuard::new(true, 1);
        match guard.record_degenerate_output(9, "phrase_repeat:loop".to_string()) {
            LoopAction::Steer { kind, attempt, .. } => {
                assert_eq!(kind, LoopKind::DegenerateOutputRepetition);
                assert_eq!(attempt, 1);
            }
            other => panic!("expected Steer #1, got {other:?}"),
        }
        match guard.record_degenerate_output(9, "phrase_repeat:loop".to_string()) {
            LoopAction::HardStop { kind, attempts_exhausted, .. } => {
                assert_eq!(kind, LoopKind::DegenerateOutputRepetition);
                assert_eq!(attempts_exhausted, 1);
            }
            other => panic!("expected HardStop, got {other:?}"),
        }
    }

    #[test]
    fn dedup_identical_readonly_batch_collapses_duplicates_and_keeps_mutating() {
        let calls = vec![
            ("fs_read".to_string(), r#"{"path": "a.txt"}"#.to_string()),
            ("fs_read".to_string(), r#"{"path":   "a.txt"}"#.to_string()),
            ("fs_read".to_string(), r#"{"path": "b.txt"}"#.to_string()),
            ("fs_write".to_string(), r#"{"path": "a.txt"}"#.to_string()),
            ("fs_write".to_string(), r#"{"path": "a.txt"}"#.to_string()),
        ];
        let (kept, dropped) = dedup_identical_readonly_batch_indices(&calls, |n| n == "fs_read");
        assert_eq!(dropped, 1);
        assert_eq!(kept, vec![0, 2, 3, 4]);
    }

    #[test]
    fn phase3_catches_alternating_turn5_grep_loop_and_turn7_polling_loop() {
        // Replays Dec 6 Turn 5: exact command A alternates with banner-varied B1, B2, B3
        let mut g1 = LoopGuard::new(true, 2);
        let cmd_a = r#"terminal_exec:{"cmd":"cd /mnt/c/AI/Hermes_rust && grep -rn \"fn push_history_message_with_mode\" crates/hermes-agent/src/attachments.rs; echo ===TURNLOOP-1765==="}"#;
        let cmd_b1 = r#"terminal_exec:{"cmd":"cd /mnt/c/AI/Hermes_rust && grep -rn \"fn push_history_message_with_mode\" crates/hermes-agent/src/attachments.rs; echo ===WRAP-CHECK2==="}"#;
        let cmd_b2 = r#"terminal_exec:{"cmd":"cd /mnt/c/AI/Hermes_rust && grep -rn \"fn push_history_message_with_mode\" crates/hermes-agent/src/attachments.rs; echo ===WRAP-FINAL==="}"#;
        assert_eq!(g1.record_step(cmd_a, None), LoopAction::Continue);
        assert_eq!(g1.record_step(cmd_b1, None), LoopAction::Continue);
        match g1.record_step(cmd_b2, None) {
            LoopAction::Steer { kind, .. } => {
                assert_eq!(kind, LoopKind::RedundantReadOnlyProbe);
            }
            other => panic!("expected Turn 5 alternating banner loop Steer at step 3, got {other:?}"),
        }

        // Replays Dec 6 Turn 7: busy-wait `ls -lt ... | head -3; date; echo ===FINAL-*===`
        let mut g2 = LoopGuard::new(true, 1);
        for lbl in ["FINAL-CHECK", "FINAL-STATUS", "BUILD-STATUS-FINAL"] {
            let sig = format!(
                r#"terminal_exec:{{"cmd":"ls -lt target/debug/deps | head -3; date '+%H:%M:%S'; echo ==={lbl}==="}}"#
            );
            let act = g2.record_step(&sig, None);
            if lbl == "BUILD-STATUS-FINAL" {
                assert!(
                    matches!(act, LoopAction::Steer { kind: LoopKind::RedundantReadOnlyProbe, .. }),
                    "expected Turn 7 polling loop Steer, got {act:?}"
                );
            } else {
                assert_eq!(act, LoopAction::Continue);
            }
        }

        // Real mutating command resets read-only counters cleanly (zero false positives)
        let mut g3 = LoopGuard::new(true, 2);
        let poll = r#"terminal_exec:{"cmd":"ls -lt target/debug/deps | head -3"}"#;
        let mutate = r#"terminal_exec:{"cmd":"cargo build -p hermes-state"}"#;
        assert_eq!(g3.record_step(poll, None), LoopAction::Continue);
        assert_eq!(g3.record_step(poll, None), LoopAction::Steer {
            kind: LoopKind::IdenticalToolCall,
            attempt: 1,
            max_attempts: 2,
            repeats: 2,
            signature: poll.to_string(),
            message: build_steer_message(LoopKind::IdenticalToolCall, 1, 2, 2),
        });
        assert_eq!(g3.record_step(mutate, None), LoopAction::Continue);
        assert_eq!(g3.record_step(poll, None), LoopAction::Continue);

        // Identical tool output loop detection & approval denial counter
        let mut g4 = LoopGuard::new(true, 1);
        let out_sig = vec!["terminal_exec:deadbeef1234".to_string()];
        assert_eq!(g4.record_step_with_outputs("execute_code:a", None, &out_sig), LoopAction::Continue);
        assert_eq!(g4.record_step_with_outputs("fs_read:b", None, &out_sig), LoopAction::Continue);
        assert!(matches!(
            g4.record_step_with_outputs("fs_read:c", None, &out_sig),
            LoopAction::Steer { kind: LoopKind::IdenticalToolOutput, .. }
        ));
        assert_eq!(g4.record_approval_denial("terminal_exec", "rm foo"), 1);
        assert_eq!(g4.record_approval_denial("terminal_exec", "rm foo"), 2);
    }

    #[test]
    fn v060_skill_manage_mutating_and_syntax_error_not_target_failure() {
        assert!(is_mutating_call_batch(r#"skill_manage:{"action":"patch","name":"demo"}"#));
        assert!(is_mutating_call_batch(r#"folder_memory:{"action":"append"}"#));
        assert!(is_mutating_call_batch(r#"markdown_doc_write:{"path":"plan.md"}"#));

        // Two distinct syntax/compile errors on the same script must NOT trigger RepeatedTargetFailure
        let mut g = LoopGuard::new(true, 2);
        let a1 = g.record_step(
            r#"terminal_exec:{"cmd":"python script.py"}"#,
            Some("SyntaxError: invalid syntax in script.py line 10"),
        );
        assert_eq!(a1, LoopAction::Continue);
        let a2 = g.record_step(
            r#"terminal_exec:{"cmd":"python script.py --retry"}"#,
            Some("ParserError: unexpected token in script.py line 14"),
        );
        assert_eq!(a2, LoopAction::Continue, "distinct syntax errors are debugging progress, not missing-file loops");
    }
}
