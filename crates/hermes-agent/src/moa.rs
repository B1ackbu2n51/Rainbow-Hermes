//! Phase 2.5: MoA-Engine (Mixture of Agents) — Parallel-Multi-Model-Queries + Aggregation.
//!
//! Port-Kern des Originals (`agent/moa_loop.py`): Ein Turn kann als MoA-Turn markiert werden
//! (`/moa <message>` oder `moa.enabled=true`). Pro Layer werden alle konfigurierten
//! Reference-Modelle (Advisors) **parallel** mit dem Gesprächskontext befragt; ihre Antworten
//! werden als gelabelte Referenzblöcke in die nächste Layer-Ebene bzw. an das Aggregator-Modell
//! übergeben. Das Hauptmodell (Aggregator) synthetisiert am Ende die finale Antwort — der
//! normale ReAct-Loop bleibt dabei vollständig erhalten (Tool-Calls, Turn-Termination).

use serde_json::{Value, json};

/// Ein Reference-Modell (Advisor) in der MoA-Kette.
#[derive(Debug, Clone)]
pub struct MoaAdvisor {
    pub provider_name: String,
    pub model: String,
}

impl MoaAdvisor {
    pub fn label(&self) -> String {
        format!("{}/{}", self.provider_name, self.model)
    }
}

/// Parst `moa.reference_models` im Format "provider:model,provider2:model2" (wie Fallbacks).
/// Einträge ohne Provider-Präfix verwenden den Default-Provider. Duplikate werden entfernt.
pub fn parse_reference_models(raw: &str, default_provider: &str) -> Vec<MoaAdvisor> {
    let mut out: Vec<MoaAdvisor> = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (provider, model) = match entry.split_once(':') {
            Some((p, m)) => (p.trim().to_lowercase(), m.trim()),
            None => (default_provider.to_string(), entry),
        };
        if model.is_empty() || provider.is_empty() {
            continue;
        }
        let key = format!("{}|{}", provider, model);
        if out
            .iter()
            .any(|a| format!("{}|{}", a.provider_name, a.model) == key)
        {
            continue;
        }
        out.push(MoaAdvisor {
            provider_name: provider,
            model: model.to_string(),
        });
    }
    out
}

/// System-Prompt für Advisor-Modelle (Layer 1+).
const ADVISOR_SYSTEM_PROMPT: &str = "You are an expert advisor model in a Mixture-of-Agents setup. \
Analyze the conversation and provide your best, concrete answer or recommendation for the current task. \
Other models will synthesize your output — be complete but focused.";

/// Baut das Advisor-Kontext aus den API-Messages: System-Prompt + letzte `max_context_msgs`
/// Nachrichten (ohne die führenden System-Rows) + aktuelle Aufgabe.
pub fn build_advisor_messages(
    api_messages: &[Value],
    user_prompt: &str,
    max_context_msgs: usize,
    previous_layer_outputs: Option<&[(String, String)]>,
) -> Vec<Value> {
    let mut msgs = vec![json!({ "role": "system", "content": ADVISOR_SYSTEM_PROMPT })];

    // Letzte N Nicht-System-Nachrichten als Kontext
    let non_system: Vec<&Value> = api_messages
        .iter()
        .filter(|m| m["role"].as_str().map(|r| r != "system").unwrap_or(true))
        .collect();
    let start = non_system.len().saturating_sub(max_context_msgs);
    for m in &non_system[start..] {
        msgs.push((*m).clone());
    }

    // Vorherige Layer-Ebene als gelabelte Referenz (Layer 2+)
    if let Some(prev) = previous_layer_outputs.filter(|p| !p.is_empty()) {
        let mut block = String::from("[Reference Answers from the previous MoA layer]\n");
        for (label, text) in prev {
            block.push_str(&format!("\n--- Advisor: {} ---\n{}\n", label, text));
        }
        msgs.push(json!({ "role": "user", "content": format!(
            "{}\n\nBuild on these reference answers and refine your own answer for the task.", block) }));
    }

    // Aktuelle Aufgabe (immer als letzte User-Message, damit sie nicht im Kontext-Fenster verloren geht)
    msgs.push(json!({ "role": "user", "content": format!("Current task: {}", user_prompt) }));
    msgs
}

/// Führt eine Advisor-Ebene parallel aus (eigener Task pro Advisor).
/// Gibt pro Advisor `(label, Ok(text) | Err(message))` zurück.
pub async fn run_advisor_layer(
    advisors: &[MoaAdvisor],
    make_client: impl Fn(
        &MoaAdvisor,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Value, String>> + Send>,
    >,
) -> Vec<(String, Result<String, String>)> {
    let handles: Vec<tokio::task::JoinHandle<(String, Result<String, String>)>> = advisors
        .iter()
        .map(|adv| {
            let fut = make_client(adv);
            let label = adv.label();
            tokio::spawn(async move {
                match fut.await {
                    Ok(resp) => {
                        let content = resp["choices"][0]["message"]["content"]
                            .as_str()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if content.is_empty() {
                            (label, Err("leere Antwort".to_string()))
                        } else {
                            (label, Ok(content))
                        }
                    }
                    Err(e) => (label, Err(e)),
                }
            })
        })
        .collect();

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        out.push(
            h.await
                .unwrap_or_else(|e| ("?".to_string(), Err(format!("Task-Abbruch: {}", e)))),
        );
    }
    out
}

/// Baut den Guidance-Block für das Aggregator-Modell: gelabelte Referenzantworten + Synthese-Anweisung.
pub fn build_guidance_block(
    layer_results: &[(String, Result<String, String>)],
    layer: usize,
    total_layers: usize,
) -> String {
    let mut block = format!(
        "[MoA Reference Answers — Layer {} of {}]\n",
        layer, total_layers
    );
    for (label, res) in layer_results {
        match res {
            Ok(text) => block.push_str(&format!("--- Advisor: {} ---\n{}\n\n", label, text)),
            Err(e) => block.push_str(&format!(
                "--- Advisor: {} (FAILED) ---\nError: {}\n\n",
                label, e
            )),
        }
    }
    block.push_str(
        "Synthesize the reference answers above into a single coherent final answer for the user's task. \
Use them as strong context, but verify claims and reconcile conflicts yourself.",
    );
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_reference_models() {
        let refs = parse_reference_models(
            "local:qwen3.5-9b-evil, ollama:qwen2.5-coder , local:qwen3.5-9b-evil",
            "lmstudio",
        );
        assert_eq!(refs.len(), 2, "Duplikate müssen entfernt werden");
        assert_eq!(refs[0].provider_name, "local");
        assert_eq!(refs[0].model, "qwen3.5-9b-evil");
        assert_eq!(refs[1].label(), "ollama/qwen2.5-coder");

        // Ohne Provider-Präfix → Default-Provider
        let refs2 = parse_reference_models("some-model", "lmstudio");
        assert_eq!(refs2.len(), 1);
        assert_eq!(refs2[0].provider_name, "lmstudio");
        assert_eq!(refs2[0].model, "some-model");

        // Leer → leer
        assert!(parse_reference_models("", "x").is_empty());
    }

    #[test]
    fn test_build_advisor_messages() {
        let api = vec![
            json!({ "role": "system", "content": "Haupt-System" }),
            json!({ "role": "user", "content": "Frage 1" }),
            json!({ "role": "assistant", "content": "Antwort 1" }),
        ];
        let msgs = build_advisor_messages(&api, "Aktuelle Aufgabe?", 10, None);
        assert_eq!(msgs[0]["role"], "system");
        assert!(msgs[0]["content"].as_str().unwrap().contains("advisor"));
        // System-Row des Hauptkontexts wird nicht mitgenommen
        let has_main_system = msgs
            .iter()
            .any(|m| m["content"] == "Haupt-Task" || m["content"] == "Haupt-System");
        assert!(!has_main_system);
        // Aufgabe ist die letzte Message
        assert!(
            msgs.last().unwrap()["content"]
                .as_str()
                .unwrap()
                .contains("Aktuelle Aufgabe?")
        );

        // max_context_msgs=1 → nur die letzte Nicht-System-Nachricht
        let msgs2 = build_advisor_messages(&api, "Task", 1, None);
        let user_assistant_rows: Vec<&Value> = msgs2
            .iter()
            .filter(|m| {
                m["role"] != "system"
                    && !m["content"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with("Current task")
            })
            .collect();
        assert_eq!(user_assistant_rows.len(), 1);

        // Layer-2: vorherige Outputs werden injiziert
        let prev = vec![("local/model-a".to_string(), "Antwort A".to_string())];
        let msgs3 = build_advisor_messages(&api, "Task", 5, Some(&prev));
        let joined = msgs3
            .iter()
            .map(|m| m["content"].as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Advisor: local/model-a"));
    }

    #[test]
    fn test_build_guidance_block() {
        let results = vec![
            ("local/a".to_string(), Ok("Antwort A".to_string())),
            ("ollama/b".to_string(), Err("timeout".to_string())),
        ];
        let block = build_guidance_block(&results, 2, 2);
        assert!(block.contains("Layer 2 of 2"));
        assert!(block.contains("--- Advisor: local/a ---"));
        assert!(block.contains("Antwort A"));
        assert!(block.contains("(FAILED)"));
        assert!(block.contains("Synthesize the reference answers"));
    }

    #[tokio::test]
    async fn test_run_advisor_layer_parallel() {
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let advisors = vec![
            MoaAdvisor {
                provider_name: "p1".into(),
                model: "m1".into(),
            },
            MoaAdvisor {
                provider_name: "p2".into(),
                model: "m2".into(),
            },
        ];

        let results = run_advisor_layer(&advisors, |adv| {
            let calls = Arc::clone(&calls);
            let label = adv.label();
            let model = adv.model.clone();
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                calls.lock().unwrap().push(label.clone());
                if model == "m2" {
                    Err("simulierter Fehler".to_string())
                } else {
                    Ok(json!({ "choices": [{ "message": { "content": "Antwort von m1" } }] }))
                }
            })
        })
        .await;

        assert_eq!(results.len(), 2);
        match &results[0].1 {
            Ok(t) => assert!(t.contains("m1")),
            Err(e) => panic!("unerwarteter Fehler: {}", e),
        }
        assert!(matches!(&results[1].1, Err(e) if e.contains("simuliert")));
        // Beide Advisor wurden aufgerufen (parallel)
        let c = calls.lock().unwrap();
        assert_eq!(c.len(), 2);
    }
}
