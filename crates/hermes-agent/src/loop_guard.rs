//! Graduated loop detection and automatic recovery steering for the ReAct turn loop.
//!
//! Detects consecutive identical errors, repeated identical tool calls, and 2-step/3-step
//! oscillation cycles (`A -> B -> A -> B` or `A -> B -> C -> A -> B -> C`). Instead of
//! aborting immediately on the first loop, it injects escalating recovery steering messages
//! up to `max_recovery_attempts` (default 3) before forcing a clean stop.

/// Kind of stagnation or oscillation loop detected across consecutive ReAct steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopKind {
    IdenticalError,
    IdenticalToolCall,
    OscillationCycle(usize),
}

impl LoopKind {
    pub(crate) fn reason_key(self) -> &'static str {
        match self {
            Self::IdenticalError => "identical_error_loop",
            Self::IdenticalToolCall => "identical_tool_call_loop",
            Self::OscillationCycle(2) => "oscillation_cycle_2",
            Self::OscillationCycle(_) => "oscillation_cycle_3",
        }
    }

    fn label_de(self) -> String {
        match self {
            Self::IdenticalError => "wiederholte identische Fehlerausgabe".to_string(),
            Self::IdenticalToolCall => "wiederholter identischer Werkzeug-Aufruf".to_string(),
            Self::OscillationCycle(n) => format!("{n}-Schritt-Ping-Pong-Schleife"),
        }
    }
}

/// Decision returned by `LoopGuard::record_step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoopAction {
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
pub(crate) struct LoopGuard {
    enabled: bool,
    max_recovery_attempts: usize,
    recovery_attempts: usize,
    last_error_sig: Option<String>,
    consecutive_error_repeats: usize,
    recent_call_sigs: Vec<String>,
    last_call_sig: Option<String>,
    identical_call_repeats: usize,
}

impl LoopGuard {
    pub(crate) fn new(enabled: bool, max_recovery_attempts: usize) -> Self {
        Self {
            enabled,
            max_recovery_attempts: max_recovery_attempts.min(10),
            recovery_attempts: 0,
            last_error_sig: None,
            consecutive_error_repeats: 0,
            recent_call_sigs: Vec::with_capacity(12),
            last_call_sig: None,
            identical_call_repeats: 0,
        }
    }

    pub(crate) fn record_step(&mut self, call_sig: &str, error_sig: Option<&str>) -> LoopAction {
        if !self.enabled {
            return LoopAction::Continue;
        }

        if let Some(err) = error_sig.filter(|s| !s.trim().is_empty()) {
            if self.last_error_sig.as_deref() == Some(err) {
                self.consecutive_error_repeats += 1;
            } else {
                self.last_error_sig = Some(err.to_string());
                self.consecutive_error_repeats = 1;
            }
        } else {
            self.last_error_sig = None;
            self.consecutive_error_repeats = 0;
        }

        if self.last_call_sig.as_deref() == Some(call_sig) {
            self.identical_call_repeats += 1;
        } else {
            self.last_call_sig = Some(call_sig.to_string());
            self.identical_call_repeats = 1;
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
        } else {
            detect_oscillation_period(&self.recent_call_sigs)
                .map(|period| (LoopKind::OscillationCycle(period), 2, call_sig.to_string()))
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
        self.last_call_sig = None;
        self.identical_call_repeats = 0;
        self.recent_call_sigs.clear();
    }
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
    };
    let directive = if attempt >= max_attempts {
        "LETZTER RETTUNGSVERSUCH vor automatischem Tool-Stopp: Wiederhole KEINEN der bisherigen Aufrufe. Entweder du löst das Problem jetzt mit einem völlig neuen Schritt, oder du fragst per `clarify` nach / gibst dem Nutzer direkt eine ehrliche Diagnose."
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
}
