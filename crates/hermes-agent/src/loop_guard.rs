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
            recent_call_sigs: Vec::with_capacity(12),
            last_call_sig: None,
            identical_call_repeats: 0,
        }
    }

    pub fn record_step(&mut self, call_sig: &str, error_sig: Option<&str>) -> LoopAction {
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
            if let Some(target_key) = normalize_target_from_call_or_error(call_sig, Some(err)) {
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
            }
        }

        if self.last_call_sig.as_deref() == Some(call_sig) {
            self.identical_call_repeats += 1;
        } else {
            self.last_call_sig = Some(call_sig.to_string());
            self.identical_call_repeats = 1;
        }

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

        self.recent_call_sigs.push(call_sig.to_string());
        if self.recent_call_sigs.len() > 12 {
            let drain = self.recent_call_sigs.len() - 12;
            self.recent_call_sigs.drain(..drain);
        }

        let detected = if self.consecutive_error_repeats >= 2 {
            Some((
                LoopKind::IdenticalError,
                self.consecutive_error_repeats,
                self.last_error_sig.clone().unwrap_or_default(),
            ))
        } else if self.identical_call_repeats >= 2 {
            Some((
                LoopKind::IdenticalToolCall,
                self.identical_call_repeats,
                call_sig.to_string(),
            ))
        } else if let Some(period) = detect_oscillation_period(&self.recent_call_sigs) {
            Some((LoopKind::OscillationCycle(period), 2, call_sig.to_string()))
        } else if let Some((count, target_key)) = repeated_target_hit {
            Some((LoopKind::RepeatedTargetFailure, count, target_key))
        } else if self.consecutive_any_errors >= 3 {
            Some((
                LoopKind::ErrorStreak,
                self.consecutive_any_errors,
                self.last_error_sig.clone().unwrap_or_default(),
            ))
        } else if let Some((count, ro_key)) = redundant_readonly_hit {
            Some((LoopKind::RedundantReadOnlyProbe, count, ro_key))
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

    fn reset_window(&mut self) {
        self.last_error_sig = None;
        self.consecutive_error_repeats = 0;
        self.consecutive_any_errors = 0;
        self.target_failure_counts.clear();
        self.readonly_probe_counts.clear();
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

fn normalize_readonly_probe_key(call_sig: &str) -> Option<String> {
    // Only single-tool read-only batches qualify for redundant probe detection
    if call_sig.contains('|') {
        return None;
    }
    let (tool, args) = call_sig.split_once(':')?;
    let tool_norm = tool.trim().to_ascii_lowercase();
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

fn is_mutating_call_batch(call_sig: &str) -> bool {
    call_sig.split('|').any(|part| {
        let tool = part.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        matches!(
            tool.as_str(),
            "fs_write"
                | "patch"
                | "terminal_exec"
                | "process_manage"
                | "memory"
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
}
