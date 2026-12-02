use super::*;
#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::gateway_server::AppState;
    use hermes_agent::AgentLoop;
    use hermes_state::StateDb;
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn test_state() -> AppState {
        let db = Arc::new(StateDb::open_in_memory().unwrap());
        let agent = Arc::new(AgentLoop::new(db.clone()));
        let remote_manager = Arc::new(crate::remote_support::RemoteSessionManager::new());
        AppState::new(agent, db, remote_manager, 0)
    }

    #[test]
    fn test_turn_gate_fifo() {
        let gate = TurnGate::default();
        assert!(!gate.is_busy("s1"));

        gate.mark_running("s1");
        assert!(gate.is_busy("s1"));

        // Queue-on-Busy: zwei Jobs eingereiht → FIFO-Reihenfolge beim Release.
        gate.enqueue(TurnJob {
            session_id: "s1".into(),
            prompt: "job-1".into(),
            attachments: Vec::new(),
            profile_db: None,
        });
        gate.enqueue(TurnJob {
            session_id: "s1".into(),
            prompt: "job-2".into(),
            attachments: Vec::new(),
            profile_db: None,
        });
        assert!(gate.is_busy("s1"));

        let j1 = gate.release("s1").expect("erster Job");
        assert_eq!(j1.prompt, "job-1");
        // Noch laufend (j1 übernommen) + queueder Job → weiterhin busy.
        assert!(gate.is_busy("s1"));
        let j2 = gate.release("s1").expect("zweiter Job");
        assert_eq!(j2.prompt, "job-2");
        // j2 atomar als laufend übernommen (kein TOCTOU-Fenster) → bleibt busy bis zum finalen release.
        assert!(gate.is_busy("s1"));
        assert!(gate.release("s1").is_none());
        assert!(!gate.is_busy("s1"));

        // Andere Session bleibt unberührt.
        assert!(!gate.is_busy("s2"));
    }

    #[tokio::test]
    async fn test_turn_gate_serializes_acquire_and_guard_releases_on_drop() {
        let state = test_state();
        state.turn_gate.acquire_session("s_serial").await;
        assert!(state.turn_gate.is_busy("s_serial"));

        let acquired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let acquired_bg = acquired.clone();
        let state_bg = state.clone();
        let waiter = tokio::spawn(async move {
            state_bg.turn_gate.acquire_session("s_serial").await;
            acquired_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            let _drop_guard = SessionGateGuard::new(state_bg, "s_serial");
        });

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            !acquired.load(std::sync::atomic::Ordering::SeqCst),
            "Zweiter Aufrufer darf aktiven Lock nicht vorab übernehmen"
        );

        {
            let guard = SessionGateGuard::new(state.clone(), "s_serial");
            drop(guard);
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("Waiter muss nach Lock-Freigabe fortfahren")
            .unwrap();
        assert!(acquired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!state.turn_gate.is_busy("s_serial"));
    }

    #[test]
    fn test_rpc_hub_seq_and_replay() {
        let hub = RpcHub::new();
        for i in 1..=3u64 {
            let frame = hub
                .publish_event("s1", json!({ "type": "t", "n": i }))
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&frame).unwrap()["params"]["seq"],
                i
            );
        }

        // Replay ab 0 → alle drei; ab 2 → nur das dritte.
        let (events, last_seq) = hub.events_since("s1", 0);
        assert_eq!(events.len(), 3);
        assert_eq!(last_seq, 3);
        let (events, _) = hub.events_since("s1", 2);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["params"]["seq"], 3);

        // Unbekannte Session → leer.
        let (events, last_seq) = hub.events_since("unknown", 0);
        assert!(events.is_empty());
        assert_eq!(last_seq, 0);
    }

    #[tokio::test]
    async fn test_dispatch_core_methods() {
        let state = test_state();

        // status → healthy
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                1,
                &json!({ "id": 1, "method": "status", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["status"], "healthy");

        // config.set + config.get Roundtrip
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 2, &json!({ "id": 2, "method": "config.set", "params": { "key": "rpc.test", "value": "42" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                3,
                &json!({ "id": 3, "method": "config.get", "params": { "key": "rpc.test" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["value"], "42");

        // session.create → session.resume (Snapshot) → session.status
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                4,
                &json!({ "id": 4, "method": "session.create", "params": { "id": "rpc_s1" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 5, &json!({ "id": 5, "method": "session.resume", "params": { "session_id": "rpc_s1" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["message_count"], 0);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 6, &json!({ "id": 6, "method": "session.status", "params": { "session_id": "rpc_s1" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["running"], false);

        // Nicht existierende Session → 4064 (wie im Original: Profile/Session unavailable)
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 7, &json!({ "id": 7, "method": "session.resume", "params": { "session_id": "ghost" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["error"]["code"], 4064);

        // Unbekannte Methode → -32601
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                8,
                &json!({ "id": 8, "method": "nope.nope", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32601);

        // prompt.submit ohne Text → -32602
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                9,
                &json!({ "id": 9, "method": "prompt.submit", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);

        // session.list enthält die angelegte Session
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                10,
                &json!({ "id": 10, "method": "session.list", "params": {} }),
            )
            .await,
        )
        .unwrap();
        let ids: Vec<&str> = resp["result"]["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["id"].as_str())
            .collect();
        assert!(ids.contains(&"rpc_s1"));
    }

    #[tokio::test]
    async fn test_dispatch_prompt_submit_accepted_and_queued() {
        let state = test_state();

        // Erster Submit → accepted (Turn startet asynchron gegen fehlenden Provider — egal für den Test).
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 1, &json!({ "id": 1, "method": "prompt.submit", "params": { "session_id": "q_s1", "text": "erst" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["status"], "accepted");

        // Session ist jetzt busy → zweiter Submit wird eingereiht.
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 2, &json!({ "id": 2, "method": "prompt.submit", "params": { "session_id": "q_s1", "text": "zweit" } }),
        ).await)
        .unwrap();
        assert_eq!(resp["result"]["status"], "queued");

        // Gate-Status: busy (running oder queued).
        assert!(state.turn_gate.is_busy("q_s1"));
    }

    // ── Stage B Tests ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn stage_b_ping_and_capabilities() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 100, &json!({ "id": 100, "method": "ping" })).await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                101,
                &json!({ "id": 101, "method": "gateway.capabilities" }),
            )
            .await,
        )
        .unwrap();
        assert!(resp["result"].get("version").is_some());
        let methods = resp["result"]["methods"].as_array().unwrap();
        assert!(methods.iter().any(|m| m == "session.compress"));
    }

    #[tokio::test]
    async fn stage_b_session_lifecycle() {
        let state = test_state();
        // active_list leer am Anfang (nur die Test-Session aus test_state, falls vorhanden)
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                102,
                &json!({ "id": 102, "method": "session.active_list" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // Session anlegen + Titel setzen
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                103,
                &json!({ "id": 103, "method": "session.create", "params": { "title": "StageB" } }),
            )
            .await,
        )
        .unwrap();
        let sid = resp["result"]["session_id"].as_str().unwrap().to_string();

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 104, &json!({ "id": 104, "method": "session.title", "params": { "session_id": sid.clone(), "title": "StageB-Renamed" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // most_recent findet sie
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                105,
                &json!({ "id": 105, "method": "session.most_recent" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // archive + close
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 106, &json!({ "id": 106, "method": "session.archive", "params": { "session_id": sid.clone(), "archived": true } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 107, &json!({ "id": 107, "method": "session.close", "params": { "session_id": sid.clone(), "reason": "test" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // branch_stored ohne Messages → Fehler
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 108, &json!({ "id": 108, "method": "session.branch_stored", "params": { "source_session_id": sid } })
        ).await).unwrap();
        assert!(resp["error"].is_object());
    }

    #[tokio::test]
    async fn stage_b_model_and_i18n() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                110,
                &json!({ "id": 110, "method": "model.options" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                111,
                &json!({ "id": 111, "method": "i18n.catalog", "params": { "lang": "en" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["catalog"]["send"], "Send");

        let resp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 112, &json!({ "id": 112, "method": "i18n.catalog" })).await,
        )
        .unwrap();
        assert_eq!(resp["result"]["lang"], "de");
    }

    #[tokio::test]
    async fn stage_b_vault_roundtrip() {
        let state = test_state();
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 120, &json!({ "id": 120, "method": "vault.add", "params": { "key": "stageb_test_key", "value": "s3cret" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 121, &json!({ "id": 121, "method": "vault.list", "params": { "include_values": false } })
        ).await).unwrap();
        let items = resp["result"]["items"].as_array().unwrap();
        assert!(items.iter().any(|i| i["key"] == "stageb_test_key"));

        // ohne include_values → kein Klartext
        for item in items {
            assert!(item.get("value").is_none() || item["value"].is_null());
        }

        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 122, &json!({ "id": 122, "method": "vault.remove", "params": { "key": "stageb_test_key" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["removed"], true);
    }

    #[tokio::test]
    async fn stage_b_spawn_tree_and_facts() {
        let state = test_state();
        // Parent-Session anlegen
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                130,
                &json!({ "id": 130, "method": "session.create", "params": { "title": "Parent" } }),
            )
            .await,
        )
        .unwrap();
        let parent = resp["result"]["session_id"].as_str().unwrap().to_string();

        // spawn_tree.save hängt Child an Parent
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 131, &json!({ "id": 131, "method": "spawn_tree.save", "params": { "parent_session_id": parent.clone(), "id": "stageb-child" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);

        // spawn_tree.load zeigt das Child
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 132, &json!({ "id": 132, "method": "spawn_tree.load", "params": { "session_id": parent } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let children = resp["result"]["children"].as_array().unwrap();
        assert!(children.iter().any(|c| c["id"] == "stageb-child"));

        // machine.facts liefert OS/Arch
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                133,
                &json!({ "id": 133, "method": "machine.facts" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["os"], std::env::consts::OS);
    }

    #[tokio::test]
    async fn stage_b_connectors_and_metrics() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                140,
                &json!({ "id": 140, "method": "connectors.catalog" }),
            )
            .await,
        )
        .unwrap();
        assert!(!resp["result"]["platforms"].as_array().unwrap().is_empty());

        // connect + list (Token wird in Config gespeichert)
        let resp: Value = serde_json::from_str(&dispatch_rpc(
            &state, 141, &json!({ "id": 141, "method": "connectors.connect", "params": { "name": "telegram", "token": "TESTTOKEN" } })
        ).await).unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                142,
                &json!({ "id": 142, "method": "connectors.list" }),
            )
            .await,
        )
        .unwrap();
        let platforms = resp["result"]["platforms"].as_array().unwrap();
        assert!(
            platforms
                .iter()
                .any(|p| p["name"] == "telegram" && p["connected"] == true)
        );

        // shared_metrics: setzen + status
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                143,
                &json!({ "id": 143, "method": "shared_metrics.set", "params": { "value": 42 } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                144,
                &json!({ "id": 144, "method": "shared_metrics.status" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["metrics"]["set"]["value"], 42);

        // onboarding.state Roundtrip
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                145,
                &json!({ "id": 145, "method": "onboarding.skip" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["state"]["completed"], true);
    }

    #[tokio::test]
    async fn stage_b_model_set_skills_and_tools() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                148,
                &json!({ "id": 148, "method": "model.set", "params": { "model": "qwen3-coder", "provider": "lmstudio" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        assert_eq!(resp["result"]["model"], "qwen3-coder");

        let opts: Value = serde_json::from_str(
            &dispatch_rpc(&state, 149, &json!({ "id": 149, "method": "model.options" })).await,
        )
        .unwrap();
        assert_eq!(opts["result"]["model"], "qwen3-coder");
        assert!(opts["result"]["options"].as_array().is_some_and(|a| a.iter().any(|o| o["id"] == "qwen3-coder")));

        let skills: Value = serde_json::from_str(
            &dispatch_rpc(&state, 152, &json!({ "id": 152, "method": "skills.list" })).await,
        )
        .unwrap();
        assert_eq!(skills["result"]["ok"], true);
        assert!(skills["result"]["skills"].is_array());

        let tools: Value = serde_json::from_str(
            &dispatch_rpc(&state, 153, &json!({ "id": 153, "method": "tools.status" })).await,
        )
        .unwrap();
        assert_eq!(tools["result"]["ok"], true);
        assert!(tools["result"]["toolsets"].is_object());
    }

    #[tokio::test]
    async fn stage_b_subagent_list_empty() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                150,
                &json!({ "id": 150, "method": "subagent.list" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["result"]["ok"], true);
        assert_eq!(resp["result"]["delegations"].as_array().unwrap().len(), 0);

        // delegation.pause ohne id/session_id → -32602
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                151,
                &json!({ "id": 151, "method": "delegation.pause" }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);

        // delegation.pause / delegation.resume gegen aktiven Turn
        let (handle, _rx) = hermes_agent::register_turn("sess-rpc-pause");
        let p_resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                152,
                &json!({ "id": 152, "method": "delegation.pause", "params": { "session_id": "sess-rpc-pause" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(p_resp["result"]["applied"], true);
        assert!(handle.paused.load(std::sync::atomic::Ordering::SeqCst));

        let r_resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                153,
                &json!({ "id": 153, "method": "delegation.resume", "params": { "session_id": "sess-rpc-pause" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(r_resp["result"]["applied"], true);
        assert!(!handle.paused.load(std::sync::atomic::Ordering::SeqCst));
        hermes_agent::unregister_turn("sess-rpc-pause");
    }

    #[tokio::test]
    async fn stage_b_openrpc_contract_sync_methods_and_replay() {
        let state = test_state();

        let caps: Value = serde_json::from_str(
            &dispatch_rpc(&state, 200, &json!({ "id": 200, "method": "gateway.capabilities" })).await,
        )
        .unwrap();
        let methods: Vec<&str> = caps["result"]["methods"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for expected in [
            "approval.pending",
            "approval.respond",
            "config.show",
            "tools.list",
            "toolsets.list",
            "tools.configure",
            "commands.catalog",
            "complete.slash",
            "skills.manage",
            "skills.reload",
            "session.activate",
            "session.events.stats",
            "session.history",
            "session.undo",
            "cron.manage",
            "mcp.catalog",
            "profiles.list",
            "rollback.list",
            "system.battery",
            "usage.bars",
        ] {
            assert!(methods.contains(&expected), "capabilities missing: {expected}");
        }

        let (_cid, mut rx) = state.rpc_hub.register();
        state.rpc_hub.attach(1, "s_contract");
        let _ = dispatch_rpc(
            &state,
            1,
            &json!({ "id": 201, "method": "client.capabilities", "params": { "openrpc_notifications": true } }),
        )
        .await;
        let _ = state.rpc_hub.publish_event(
            "s_contract",
            json!({ "type": "assistant_delta", "session_id": "s_contract", "delta": "chunk" }),
        );
        let f1: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
        let f2: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
        assert_eq!(f1["method"], "event");
        assert_eq!(f1["params"]["canonical_type"], "message.delta");
        assert_eq!(f2["method"], "message.delta");
        assert_eq!(f2["params"]["text"], "chunk");

        let replay: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                202,
                &json!({ "id": 202, "method": "session.events.since", "params": { "session_id": "s_contract", "after_seq": 0 } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(replay["result"]["count"], 1);
        assert_eq!(replay["result"]["latest_seq"], 1);
        assert_eq!(replay["result"]["truncated"], false);
        assert!(replay["result"]["epoch"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(replay["result"]["open_requests"].is_array());

        let stats: Value = serde_json::from_str(
            &dispatch_rpc(&state, 203, &json!({ "id": 203, "method": "session.events.stats" })).await,
        )
        .unwrap();
        assert_eq!(stats["result"]["sessions"], 1);
        assert_eq!(stats["result"]["events"], 1);

        state.db.set_config("CUSTOM_API_KEY", "sk-secret-12345").unwrap();
        let cfg_show: Value = serde_json::from_str(
            &dispatch_rpc(&state, 204, &json!({ "id": 204, "method": "config.show" })).await,
        )
        .unwrap();
        let sec_rows = cfg_show["result"]["sections"][1]["rows"].as_array().unwrap();
        let secret_row = sec_rows.iter().find(|r| r["key"] == "CUSTOM_API_KEY").unwrap();
        assert_eq!(secret_row["masked"], true);
        assert!(!secret_row["value"].as_str().unwrap().contains("secret-12345"));

        let tools: Value = serde_json::from_str(
            &dispatch_rpc(&state, 205, &json!({ "id": 205, "method": "tools.list" })).await,
        )
        .unwrap();
        assert_eq!(tools["result"]["toolsets"].as_array().unwrap().len(), 59);

        let cat: Value = serde_json::from_str(
            &dispatch_rpc(&state, 206, &json!({ "id": 206, "method": "commands.catalog" })).await,
        )
        .unwrap();
        assert!(!cat["result"]["pairs"].as_array().unwrap().is_empty());

        let comp: Value = serde_json::from_str(
            &dispatch_rpc(&state, 207, &json!({ "id": 207, "method": "complete.slash", "params": { "text": "/mod" } })).await,
        )
        .unwrap();
        assert!(comp["result"]["items"].as_array().unwrap().iter().any(|i| i["value"] == "/model"));

        let cron_add: Value = serde_json::from_str(
            &dispatch_rpc(&state, 208, &json!({
                "id": 208,
                "method": "cron.manage",
                "params": { "action": "create", "name": "daily", "schedule": "0 * * * *", "prompt": "ping" }
            }))
            .await,
        )
        .unwrap();
        assert_eq!(cron_add["result"]["success"], true);

        let ap_pending: Value = serde_json::from_str(
            &dispatch_rpc(&state, 209, &json!({ "id": 209, "method": "approval.pending", "params": { "session_id": "s_contract" } })).await,
        )
        .unwrap();
        assert!(ap_pending["result"]["approvals"].is_array());

        // Vault lock / unlock gating on vault.list(include_values=true)
        let v_add: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                210,
                &json!({
                    "id": 210,
                    "method": "vault.add",
                    "params": { "key": "GH_PAT", "value": "ghp_supersecret_99" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(v_add["result"]["ok"], true);

        let v_masked: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                211,
                &json!({ "id": 211, "method": "vault.list", "params": { "include_values": false } }),
            )
            .await,
        )
        .unwrap();
        assert!(!v_masked.to_string().contains("ghp_supersecret_99"));

        let _ = dispatch_rpc(&state, 212, &json!({ "id": 212, "method": "vault.lock" })).await;
        let v_locked: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                213,
                &json!({ "id": 213, "method": "vault.list", "params": { "include_values": true } }),
            )
            .await,
        )
        .unwrap();
        assert!(
            v_locked["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("gesperrt")),
            "locked vault must reject plaintext list: {v_locked}"
        );

        let _ = dispatch_rpc(&state, 214, &json!({ "id": 214, "method": "vault.unlock" })).await;
        let v_unlocked: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                215,
                &json!({ "id": 215, "method": "vault.list", "params": { "include_values": true } }),
            )
            .await,
        )
        .unwrap();
        assert!(v_unlocked.to_string().contains("ghp_supersecret_99"));

        // Blocked config keys via WS RPC `config.set` (including `vault.locked`, `gateway.*`, `mcp.server.*`, `local_runtime.command`, `security.yolo_mode`)
        for blocked_key in [
            "gateway.token",
            "gateway.session_secret",
            "gateway.auth_mode",
            "gateway.basic_password",
            "local_runtime.command",
            "mcp.server.allow_write",
            "security.yolo_mode",
            "vault.locked",
            "plugins.roots",
            "shell_hooks.pre_exec",
        ] {
            let before_val = state.db.get_config(blocked_key).unwrap();
            let blocked_resp: Value = serde_json::from_str(
                &dispatch_rpc(
                    &state,
                    220,
                    &json!({
                        "id": 220,
                        "method": "config.set",
                        "params": { "key": blocked_key, "value": "pwned" }
                    }),
                )
                .await,
            )
            .unwrap();
            assert!(
                blocked_resp.get("error").is_some(),
                "RPC config.set must block '{blocked_key}': {blocked_resp}"
            );
            assert_eq!(
                state.db.get_config(blocked_key).unwrap(),
                before_val,
                "blocked key '{blocked_key}' must not be overwritten"
            );
            assert_ne!(
                state.db.get_config(blocked_key).unwrap().as_deref(),
                Some("pwned"),
                "blocked key '{blocked_key}' must never accept 'pwned'"
            );
        }

        // Vault unlock/lock must enforce gateway.token when configured, and vault.passphrase_hash when configured
        state.db.set_config("vault.locked", "1").unwrap();
        state.db.set_config("gateway.token", "rpc-vault-tok").unwrap();
        let bad_unlock: Value = serde_json::from_str(
            &dispatch_rpc(&state, 221, &json!({ "id": 221, "method": "vault.unlock", "params": {} })).await,
        )
        .unwrap();
        assert!(bad_unlock.get("error").is_some(), "vault.unlock without token must fail: {bad_unlock}");
        assert_eq!(state.db.get_config("vault.locked").unwrap().as_deref(), Some("1"));

        let wrong_tok_unlock: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                222,
                &json!({ "id": 222, "method": "vault.unlock", "params": { "token": "wrong" } }),
            )
            .await,
        )
        .unwrap();
        assert!(wrong_tok_unlock.get("error").is_some());

        let ok_tok_unlock: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                223,
                &json!({ "id": 223, "method": "vault.unlock", "params": { "token": "rpc-vault-tok" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(ok_tok_unlock["result"]["ok"], true);
        assert_eq!(state.db.get_config("vault.locked").unwrap().as_deref(), Some("0"));

        // Configure SHA-256 passphrase hash for "correct-horse"
        let pass_hash = {
            use sha2::Digest as _;
            let d = sha2::Sha256::digest(b"correct-horse");
            let mut h = String::from("sha256:");
            for b in d {
                use std::fmt::Write as _;
                let _ = write!(&mut h, "{b:02x}");
            }
            h
        };
        state.db.set_config("vault.passphrase_hash", &pass_hash).unwrap();

        let bad_lock: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                224,
                &json!({ "id": 224, "method": "vault.lock", "params": { "passphrase": "wrong" } }),
            )
            .await,
        )
        .unwrap();
        assert!(bad_lock.get("error").is_some(), "vault.lock with wrong passphrase must fail: {bad_lock}");

        let ok_lock: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                225,
                &json!({ "id": 225, "method": "vault.lock", "params": { "passphrase": "correct-horse" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(ok_lock["result"]["locked"], true);

        let ok_unlock_pw: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                226,
                &json!({ "id": 226, "method": "vault.unlock", "params": { "passphrase": "correct-horse" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(ok_unlock_pw["result"]["locked"], false);
    }

    async fn wait_for_pending_approval_id(session_id: &str) -> String {
        for _ in 0..50 {
            let list = hermes_agent::approval::pending_approvals_for_session(session_id);
            if let Some(id) = list.first().and_then(|v| v["id"].as_str()) {
                return id.to_string();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("timeout waiting for pending approval in session '{session_id}'");
    }

    #[tokio::test]
    async fn f05_approval_answer_requires_session_id_and_blocks_cross_session() {
        let state = test_state();
        let sid_a = format!("f05-rpc-ans-a-{}", uuid::Uuid::new_v4());
        let sid_b = format!("f05-rpc-ans-b-{}", uuid::Uuid::new_v4());

        let sid_a_bg = sid_a.clone();
        let task_a = tokio::spawn(async move {
            hermes_agent::approval::request_approval(
                &sid_a_bg,
                "terminal_exec",
                "rm -rf /tmp/f05-ans",
                hermes_agent::approval::RiskLevel::Dangerous,
                5,
            )
            .await
        });
        let approval_id = wait_for_pending_approval_id(&sid_a).await;

        // 1. Without session_id and unattached connection -> fail-closed (-32602).
        let no_sid: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                901,
                &json!({
                    "id": 901,
                    "method": "approval.answer",
                    "params": { "id": approval_id, "decision": "approve" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(no_sid["error"]["code"], -32602, "missing session_id must fail-closed: {no_sid}");
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1,
            "approval must remain pending after missing session_id"
        );

        // 2. Attached to multiple sessions without explicit session_id -> ambiguous -> fail-closed (-32602).
        state.rpc_hub.attach(902, &sid_a);
        state.rpc_hub.attach(902, &sid_b);
        let multi_att: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                902,
                &json!({
                    "id": 902,
                    "method": "approval.answer",
                    "params": { "id": approval_id, "decision": "approve" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(
            multi_att["error"]["code"], -32602,
            "multi-attached conn without explicit session_id must fail-closed: {multi_att}"
        );
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1
        );

        // 3. Wrong session_id -> ok: false and pending approval remains intact.
        let wrong_sid: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                903,
                &json!({
                    "id": 903,
                    "method": "approval.answer",
                    "params": { "id": approval_id, "session_id": sid_b, "decision": "approve" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(wrong_sid["result"]["ok"], false, "wrong session_id must return ok:false: {wrong_sid}");
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1,
            "approval for session A must remain intact after session B attempt"
        );

        // 4. Connection attached to exactly 1 session (sid_a) resolves without explicit session_id.
        state.rpc_hub.attach(904, &sid_a);
        let single_att: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                904,
                &json!({
                    "id": 904,
                    "method": "approval.answer",
                    "params": { "id": approval_id, "decision": "approve" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(single_att["result"]["ok"], true, "{single_att}");
        assert_eq!(
            task_a.await.unwrap(),
            Some(hermes_agent::approval::ApprovalDecision::Approve)
        );
    }

    #[tokio::test]
    async fn f05_approval_respond_and_pending_enforce_session_binding() {
        let state = test_state();
        let sid_a = format!("f05-rpc-resp-a-{}", uuid::Uuid::new_v4());
        let sid_b = format!("f05-rpc-resp-b-{}", uuid::Uuid::new_v4());

        // 1. approval.pending & approval.respond without session_id (unattached) -> fail-closed (-32602).
        let pending_no_sid: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                910,
                &json!({ "id": 910, "method": "approval.pending", "params": {} }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(pending_no_sid["error"]["code"], -32602, "{pending_no_sid}");

        let respond_no_sid: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                910,
                &json!({ "id": 911, "method": "approval.respond", "params": { "choice": "once" } }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(respond_no_sid["error"]["code"], -32602, "{respond_no_sid}");

        let sid_a_bg = sid_a.clone();
        let task_a = tokio::spawn(async move {
            hermes_agent::approval::request_approval(
                &sid_a_bg,
                "terminal_exec",
                "git push --force",
                hermes_agent::approval::RiskLevel::Dangerous,
                5,
            )
            .await
        });
        let req_id = wait_for_pending_approval_id(&sid_a).await;

        // 2. approval.respond with valid request_id from Session A called with Session B -> resolved: 0, intact!
        let cross_resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                912,
                &json!({
                    "id": 912,
                    "method": "approval.respond",
                    "params": { "session_id": sid_b, "request_id": req_id, "choice": "once" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(cross_resp["result"]["resolved"], 0, "{cross_resp}");
        assert_eq!(cross_resp["result"]["ok"], false, "{cross_resp}");
        assert_eq!(
            hermes_agent::approval::pending_approvals_for_session(&sid_a).len(),
            1,
            "Session A approval must remain intact after cross-session approval.respond"
        );

        // 3. approval.respond with matching Session A -> resolved: 1!
        let ok_resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                913,
                &json!({
                    "id": 913,
                    "method": "approval.respond",
                    "params": { "session_id": sid_a, "request_id": req_id, "choice": "once" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(ok_resp["result"]["resolved"], 1, "{ok_resp}");
        assert_eq!(ok_resp["result"]["ok"], true, "{ok_resp}");
        assert_eq!(
            task_a.await.unwrap(),
            Some(hermes_agent::approval::ApprovalDecision::Approve)
        );
    }

    #[tokio::test]
    async fn f02_rpc_config_set_rejects_invalid_sandbox_mode() {
        let state = test_state();
        let resp: Value = serde_json::from_str(
            &dispatch_rpc(
                &state,
                920,
                &json!({
                    "id": 920,
                    "method": "config.set",
                    "params": { "key": "permissions.sandbox_mode", "value": "projct" }
                }),
            )
            .await,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602, "{resp}");
        assert!(
            resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("projct")),
            "error message should mention invalid value: {resp}"
        );
        assert!(state.db.get_config("permissions.sandbox_mode").unwrap().is_none());
    }
}
