//! Phase 1: `clarify` — strukturierte Fragen an den Nutzer (Multiple-Choice / Open-Ended).
//!
//! Port der Validierungs- und Ergebnislogik aus dem Original-Hermes (`tools/clarify_tool.py`).
//! Die eigentliche Wartezeit auf die Antwort läuft über den Event-Bus in `hermes-agent`
//! (Gateway-API + UI-Dialog); hier bleiben nur die reinen Funktionen.

use serde_json::{Value, json};
use std::collections::HashMap;

/// Max. Fragen pro Aufruf (Original: MAX_QUESTIONS).
pub const MAX_QUESTIONS: usize = 5;
/// Max. Optionen pro Frage — die UI hängt immer eine "Other"-Zeile an (Original: MAX_CHOICES).
pub const MAX_CHOICES: usize = 4;
/// Zeichen-Limit pro Optionstext (Original: MAX_CHOICE_CHARS).
pub const MAX_CHOICE_CHARS: usize = 8000;
/// Label für die empfohlene (erste) Option.
pub const RECOMMENDED_LABEL: &str = "(Recommended)";

/// Eine normalisierte Frage (wie sie an die UI übergeben wird).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClarifyQuestion {
    /// Stabile Wire-ID (`q0`, `q1`, …), mit der Antworten adressiert werden.
    pub qid: String,
    pub question: String,
    /// Dekorierte Optionen (erste trägt das Recommended-Label) — None = Open-Ended.
    pub choices: Option<Vec<String>>,
    /// Unveränderte Optionen wie angeboten (für die Ergebnis-Echo).
    pub choices_offered: Option<Vec<String>>,
    pub multi_select: bool,
}

/// Entfernt ein einzelnes trailing `(Recommended)` / `(Empfohlen)`-Label (char-sicher).
fn strip_recommended_suffix(text: &str) -> String {
    let stripped = text.trim();
    for label in [RECOMMENDED_LABEL, "(Empfohlen)"] {
        let label_lower = label.to_lowercase();
        let tail_len = label_lower.chars().count();
        if stripped.len() >= label_lower.len() {
            let char_starts: Vec<usize> = stripped.char_indices().map(|(i, _)| i).collect();
            if char_starts.len() >= tail_len {
                let real_start = char_starts[char_starts.len() - tail_len];
                if stripped[real_start..].to_lowercase() == label_lower {
                    return stripped[..real_start].trim_end().to_string();
                }
            }
        }
    }
    stripped.to_string()
}

/// Entfernt das Recommended-Label (auch vor `" — "` bei Choice+Freitext-Antworten),
/// damit Präsentation nicht in die Antwort gelangt (v0.6.2).
pub fn strip_recommended(text: &str) -> String {
    let trimmed = text.trim();
    if let Some((left, right)) = trimmed.split_once(" — ") {
        let clean_left = strip_recommended_suffix(left);
        let clean_right = strip_recommended_suffix(right);
        if clean_right.is_empty() {
            return clean_left;
        }
        return format!("{clean_left} — {clean_right}");
    }
    strip_recommended_suffix(trimmed)
}

/// Markiert die erste Option als empfohlen (nur ab 2 Optionen; idempotent).
fn mark_recommended(choices: &[String]) -> Vec<String> {
    let first = choices.first().map(|c| c.trim()).unwrap_or("");
    if choices.len() < 2 || strip_recommended(first) != first {
        return choices.to_vec();
    }
    let mut out = vec![format!("{} {}", first, RECOMMENDED_LABEL)];
    out.extend_from_slice(&choices[1..]);
    out
}

/// Validiert die `questions`-Argumente → normalisierte Liste oder Fehlermeldung.
pub fn normalize_questions(questions: &Value) -> Result<Vec<ClarifyQuestion>, String> {
    let shape = "Pass questions=[{question, choices?, multi_select?}]; a single question is a one-entry array.";
    let list = questions
        .as_array()
        .ok_or_else(|| format!("questions must be a non-empty array. {}", shape))?;
    if list.is_empty() {
        return Err(format!("questions must be a non-empty array. {}", shape));
    }
    if list.len() > MAX_QUESTIONS {
        return Err(format!(
            "questions supports at most {} items.",
            MAX_QUESTIONS
        ));
    }

    let mut normalized = Vec::new();
    for (index, item) in list.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("questions[{}] must be an object. {}", index, shape))?;
        let text = obj
            .get("question")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if text.is_empty() {
            return Err(format!(
                "questions[{}].question must be non-empty text.",
                index
            ));
        }

        let mut choices: Option<Vec<String>> = None;
        if let Some(raw) = obj.get("choices") {
            let arr = raw.as_array().ok_or_else(|| {
                format!("questions[{}].choices must be a list of strings.", index)
            })?;
            for (pos, c) in arr.iter().enumerate() {
                let s = c.as_str().ok_or_else(|| {
                    format!("questions[{}].choices[{}] must be a string.", index, pos)
                })?;
                if s.trim().len() > MAX_CHOICE_CHARS {
                    return Err(format!(
                        "questions[{}].choices[{}] is {} characters; the limit is {}. Move detail into the question text and resend.",
                        index,
                        pos,
                        s.trim().len(),
                        MAX_CHOICE_CHARS
                    ));
                }
            }
            let cleaned: Vec<String> = arr
                .iter()
                .filter_map(|c| c.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .take(MAX_CHOICES)
                .collect();
            if !arr.is_empty() && cleaned.is_empty() {
                return Err(format!(
                    "questions[{}].choices has {} entries but all are blank. Send real labels, or omit choices to ask open-ended.",
                    index,
                    arr.len()
                ));
            }
            choices = (!cleaned.is_empty()).then_some(cleaned);
        }

        let offered = choices.clone();
        let decorated = choices.as_ref().map(|c| mark_recommended(c));
        normalized.push(ClarifyQuestion {
            qid: format!("q{}", index),
            question: text.to_string(),
            choices: decorated,
            choices_offered: offered,
            multi_select: obj
                .get("multi_select")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                && choices.is_some(),
        });
    }
    Ok(normalized)
}

/// Bereinigt eine einzelne Antwort (Recommended-Label entfernen; Multi-Select → Liste).
fn clean_answer(raw: &Value, multi: bool) -> Option<Value> {
    let items: Vec<String> = if multi {
        match raw {
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect(),
            Value::String(s) => {
                // JSON-Array-String oder einzelne eingegebene Antwort
                if let Ok(Value::Array(parsed)) = serde_json::from_str::<Value>(s.trim()) {
                    parsed
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(|x| x.to_string())
                        .collect()
                } else {
                    vec![s.clone()]
                }
            }
            _ => return None,
        }
    } else {
        let s = raw.as_str()?;
        vec![s.to_string()]
    };

    let cleaned: Vec<String> = items
        .into_iter()
        .map(|s| strip_recommended(&s))
        .filter(|s| !s.trim().is_empty())
        .collect();
    if cleaned.is_empty() {
        None
    } else if multi {
        Some(Value::Array(
            cleaned.into_iter().map(Value::String).collect(),
        ))
    } else {
        Some(Value::String(
            cleaned.into_iter().next().unwrap_or_default(),
        ))
    }
}

/// Baut das Ergebnis-JSON aus Antworten + Outcome (Format wie im Original).
pub fn format_result(
    questions: &[ClarifyQuestion],
    answers: &HashMap<String, Value>,
    outcome: &str,
    notice: Option<&str>,
) -> String {
    let mut responses = Vec::new();
    for q in questions {
        let (status, user_response) = match answers.get(&q.qid) {
            Some(raw) if !matches!(raw, Value::Null) => match clean_answer(raw, q.multi_select) {
                Some(v) => ("answered", v),
                None => ("skipped", Value::Null),
            },
            Some(_) => ("skipped", Value::Null),
            None => ("unanswered", Value::Null),
        };
        let mut entry = json!({
            "question": q.question,
            "choices_offered": q.choices_offered,
            "status": status,
            "user_response": user_response,
        });
        if status == "unanswered" {
            entry["hint"] = json!(
                "Nicht vom Nutzer beantwortet — bleibe strikt beim minimalen vom Nutzer explizit angeforderten Umfang (keine ungefragten Zusatz-Features)."
            );
        } else if !q.multi_select
            && let Some(ans_str) = entry["user_response"].as_str().map(str::to_string)
            && let Some((left, right)) = ans_str.split_once(" — ")
            && let Some(ref offered) = q.choices_offered
        {
            let clean_left = strip_recommended_suffix(left);
            if offered
                .iter()
                .any(|c| strip_recommended_suffix(c).eq_ignore_ascii_case(&clean_left))
            {
                entry["selected_choice"] = json!(clean_left);
                entry["custom_note"] = json!(right.trim());
            }
        }
        responses.push(entry);
    }

    let mut result = json!({
        "responses": responses,
        "outcome": outcome,
    });
    if let Some(n) = notice
        && !n.trim().is_empty()
    {
        result["notice"] = Value::String(n.to_string());
    }
    result.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_basic_and_recommended() {
        let q = json!([{
            "question": "Welche Option?",
            "choices": ["Alpha", "Beta"]
        }]);
        let norm = normalize_questions(&q).unwrap();
        assert_eq!(norm.len(), 1);
        assert_eq!(norm[0].qid, "q0");
        assert_eq!(norm[0].choices.as_ref().unwrap()[0], "Alpha (Recommended)");
        assert_eq!(
            norm[0].choices_offered.as_ref().unwrap(),
            &vec!["Alpha".to_string(), "Beta".to_string()]
        );
    }

    #[test]
    fn test_normalize_single_choice_no_label() {
        let q = json!([{"question": "Einzig?", "choices": ["Nur eine"]}]);
        let norm = normalize_questions(&q).unwrap();
        assert_eq!(norm[0].choices.as_ref().unwrap()[0], "Nur eine");
    }

    #[test]
    fn test_normalize_errors() {
        assert!(normalize_questions(&json!("kein Array")).is_err());
        assert!(normalize_questions(&json!([])).is_err());
        let too_many = {
            let v: Vec<Value> = (0..6)
                .map(|i| json!({"question": format!("Q{}", i)}))
                .collect();
            Value::Array(v)
        };
        assert!(normalize_questions(&too_many).is_err());
        assert!(normalize_questions(&json!([{"choices": ["a"]}])).is_err()); // question fehlt
        assert!(normalize_questions(&json!([{"question": "x", "choices": [1, 2]}])).is_err());
        assert!(
            normalize_questions(&json!([{"question": "x", "choices": ["   ", "  "]}])).is_err()
        );
    }

    #[test]
    fn test_normalize_caps_and_multi() {
        let q = json!([{
            "question": "Viele?",
            "choices": ["a", "b", "c", "d", "e"],
            "multi_select": true
        }]);
        let norm = normalize_questions(&q).unwrap();
        assert_eq!(norm[0].choices.as_ref().unwrap().len(), MAX_CHOICES); // e wird gekappt
        assert!(norm[0].multi_select);

        // multi_select ohne choices → false (Open-Ended)
        let q2 = json!([{"question": "Frei?", "multi_select": true}]);
        let norm2 = normalize_questions(&q2).unwrap();
        assert!(!norm2[0].multi_select);
        assert!(norm2[0].choices.is_none());
    }

    #[test]
    fn test_format_result_statuses() {
        let q = json!([
            {"question": "A?", "choices": ["x", "y"]},
            {"question": "B?"}
        ]);
        let norm = normalize_questions(&q).unwrap();
        let mut answers: HashMap<String, Value> = HashMap::new();
        answers.insert("q0".to_string(), json!("x (Recommended)"));

        let out: Value =
            serde_json::from_str(&format_result(&norm, &answers, "submitted", None)).unwrap();
        assert_eq!(out["responses"][0]["status"], "answered");
        assert_eq!(out["responses"][0]["user_response"], "x"); // Label gestrippt
        assert_eq!(out["responses"][1]["status"], "unanswered");
        assert_eq!(out["outcome"], "submitted");

        // Multi-Select-Antwort als JSON-Array-String
        let q2 = json!([{"question": "M?", "choices": ["a", "b"], "multi_select": true}]);
        let norm2 = normalize_questions(&q2).unwrap();
        let mut a2: HashMap<String, Value> = HashMap::new();
        a2.insert("q0".to_string(), json!("[\"a (Recommended)\", \"b\"]"));
        let out2: Value =
            serde_json::from_str(&format_result(&norm2, &a2, "submitted", Some("ok"))).unwrap();
        assert_eq!(out2["responses"][0]["user_response"], json!(["a", "b"]));
        assert_eq!(out2["notice"], "ok");
    }

    #[test]
    fn v062_clarify_strips_mid_recommended_and_splits_choice_note() {
        assert_eq!(
            strip_recommended("Option A (Recommended) — Feldname_Neu"),
            "Option A — Feldname_Neu"
        );
        let q = json!([
            {"question": "Name?", "choices": ["Option A", "Option B"]},
            {"question": "Details?", "choices": ["Minimal", "Erweitert"]}
        ]);
        let norm = normalize_questions(&q).unwrap();
        let mut answers: HashMap<String, Value> = HashMap::new();
        answers.insert(
            "q0".to_string(),
            json!("Option A (Recommended) — Feldname_Neu"),
        );
        let out: Value =
            serde_json::from_str(&format_result(&norm, &answers, "submitted", None)).unwrap();
        assert_eq!(out["responses"][0]["user_response"], "Option A — Feldname_Neu");
        assert_eq!(out["responses"][0]["selected_choice"], "Option A");
        assert_eq!(out["responses"][0]["custom_note"], "Feldname_Neu");
        assert_eq!(out["responses"][1]["status"], "unanswered");
        assert!(
            out["responses"][1]["hint"]
                .as_str()
                .unwrap_or("")
                .contains("minimalen"),
            "unanswered question must carry minimal-scope hint: {out}"
        );
    }
}
