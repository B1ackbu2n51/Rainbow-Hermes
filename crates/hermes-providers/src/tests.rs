use super::*;
#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;

    #[test]
    fn test_schema_relaxation_bounds() {
        let raw_schema = json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "maximum": 50000
                }
            }
        });

        let relaxed = InferenceProvider::relax_json_schema(raw_schema);
        assert!(!relaxed.as_object().unwrap().contains_key("$schema"));
        assert_eq!(
            relaxed["properties"]["limit"]["maximum"], 1999,
            "Maximum-Wert muss für Qwen-Modelle auf <= 1999 beschränkt sein"
        );

        // WP-K1: Local-provider schemas additionally pass through the vendored schema
        // sanitizer (order: relax first, then sanitize — see schema_sanitizer docs).
        let mut tools = vec![json!({
            "type": "function",
            "function": { "name": "t", "parameters": relaxed }
        })];
        crate::schema_sanitizer::sanitize_tool_schemas_in_place(&mut tools);
        let params = &tools[0]["function"]["parameters"];
        assert!(!params.as_object().unwrap().contains_key("$schema"));
        assert_eq!(
            params["properties"]["limit"]["maximum"], 1999,
            "Sanitizer darf die Relaxation (Maximum-Clamp) nicht rückgängig machen"
        );
    }

    // Phase 2.2: Error-Classification
    #[test]
    fn test_error_classification_from_status() {
        use ProviderErrorKind::*;
        assert_eq!(ProviderErrorKind::from_status(401), Auth);
        assert_eq!(ProviderErrorKind::from_status(403), Auth);
        assert_eq!(ProviderErrorKind::from_status(429), RateLimit);
        assert_eq!(ProviderErrorKind::from_status(500), Unavailable);
        assert_eq!(ProviderErrorKind::from_status(503), Unavailable);
        assert_eq!(ProviderErrorKind::from_status(529), Unavailable); // Anthropic overloaded
        assert_eq!(ProviderErrorKind::from_status(400), BadRequest);
        assert_eq!(ProviderErrorKind::from_status(404), BadRequest);
        assert_eq!(ProviderErrorKind::from_status(200), Other);
    }

    #[test]
    fn test_error_kind_labels() {
        use ProviderErrorKind::*;
        assert_eq!(Auth.label(), "auth");
        assert_eq!(RateLimit.label(), "rate_limit");
        assert_eq!(Timeout.label(), "timeout");
        assert_eq!(Unavailable.label(), "unavailable");
        assert_eq!(BadRequest.label(), "bad_request");
        assert_eq!(Other.label(), "other");
    }

    #[test]
    fn test_call_error_display() {
        let err = ProviderCallError {
            kind: ProviderErrorKind::Auth,
            status: Some(401),
            message: "Inferenzfehler HTTP 401: unauthorized".to_string(),
        };
        assert_eq!(err.to_string(), "Inferenzfehler HTTP 401: unauthorized");
    }

    // ── WP-5.1: SSE-Streaming-Tests (Raw-TCP-Mock, keine zusätzlichen Deps) ─────

    /// Startet einen Einmal-HTTP-Server; liefert den Body in `parts` mit Pausen dazwischen.
    async fn start_http_mock(content_type: &str, parts: Vec<String>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ct = content_type.to_string();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // Request lesen (bis zum leeren Header-Zeile).
            let mut buf = Vec::new();
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {}\r\nconnection: close\r\n\r\n",
                ct
            );
            sock.write_all(head.as_bytes()).await.ok();
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                sock.write_all(part.as_bytes()).await.ok();
            }
            let _ = sock.shutdown().await;
        });
        port
    }

    #[tokio::test]
    async fn streaming_content_deltas_are_assembled_and_forwarded() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Hallo \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"Welt\"}}]}\n\n".to_string(),
            ": ping\n\ndata: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = chunks.clone();
        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
            )
            .await
            .expect("Streaming-Call muss succeeden");

        assert_eq!(resp["choices"][0]["message"]["content"], "Hallo Welt");
        assert_eq!(*chunks.lock().unwrap(), vec!["Hallo ".to_string(), "Welt".to_string()]);
    }

    #[tokio::test]
    async fn streaming_tool_call_fragments_are_merged() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "read a.txt"})],
                Some(&[json!({"type":"function","function":{"name":"read_file"}})]),
                Some(0.2),
                Some(100),
                None,
            )
            .await
            .expect("Streaming-Call mit Tool-Calls muss succeeden");

        let tc = &resp["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(tc["id"], "call_1");
        assert_eq!(tc["function"]["name"], "read_file");
        assert_eq!(tc["function"]["arguments"], "{\"path\":\"a.txt\"}");
        assert_eq!(resp["choices"][0]["finish_reason"], "tool_calls");
    }

    #[tokio::test]
    async fn streaming_falls_back_to_json_when_not_sse() {
        let body = vec![json!({
            "id": "batch",
            "object": "chat.completion",
            "model": "test-model",
            "choices": [{ "message": {"role": "assistant", "content": "Batch-Antwort"}, "finish_reason": "stop" }],
        })
        .to_string()];
        let port = start_http_mock("application/json", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let resp = provider
            .chat_completion_stream(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                None,
            )
            .await
            .expect("JSON-Fallback muss succeeden");

        assert_eq!(resp["choices"][0]["message"]["content"], "Batch-Antwort");
    }

    #[test]
    fn think_stream_splitter_handles_split_tags_and_plain_angle_brackets() {
        let mut splitter = ThinkStreamSplitter::default();
        let mut got_reason = String::new();
        let mut got_content = String::new();
        for chunk in ["Intro <thi", "nk>step 1 < 2", "</thi", "nk> Answer < ok"] {
            splitter.feed(chunk, &mut |is_r, s| {
                if is_r {
                    got_reason.push_str(s);
                } else {
                    got_content.push_str(s);
                }
            });
        }
        splitter.finish(&mut |is_r, s| {
            if is_r {
                got_reason.push_str(s);
            } else {
                got_content.push_str(s);
            }
        });
        assert_eq!(got_reason, "step 1 < 2");
        assert_eq!(got_content, "Intro  Answer < ok");
    }

    #[tokio::test]
    async fn openai_stream_with_events_emits_live_reasoning_and_splits_think_tags() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Plan \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"reasoning\":\"B \"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"<thi\"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"nk>Inner</th\"}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"content\":\"ink>Visible\"}}]}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);

        let contents = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = contents.clone();
        let rc = reasons.clone();
        let resp = provider
            .chat_completion_stream_with_events(
                "test-model",
                &[json!({"role": "user", "content": "hi"})],
                None,
                Some(0.2),
                Some(100),
                StreamCallbacks {
                    on_content: Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
                    on_reasoning: Some(Box::new(move |r: &str| rc.lock().unwrap().push(r.to_string()))),
                    on_tool_start: None,
                },
            )
            .await
            .expect("OpenAI reasoning stream must succeed");

        assert_eq!(resp["choices"][0]["message"]["content"], "Visible");
        assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "Plan B Inner");
        assert_eq!(contents.lock().unwrap().concat(), "Visible");
        assert_eq!(reasons.lock().unwrap().concat(), "Plan B Inner");
    }

    #[tokio::test]
    async fn anthropic_native_sse_streams_thinking_text_and_tool_use_deltas() {
        let body = vec![
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Step 1\"}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking \"}}\n\n".to_string(),
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_file\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\"}}\n\n".to_string(),
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"a.txt\\\"}\"}}\n\n".to_string(),
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n".to_string(),
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(
            format!("http://127.0.0.1:{port}/api.anthropic.com"),
            Some("sk-ant-test".into()),
        );

        let contents = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cc = contents.clone();
        let rc = reasons.clone();
        let resp = provider
            .chat_completion_stream_with_events(
                "claude-sonnet-4-20250514",
                &[json!({"role": "system", "content": "be brief"}), json!({"role": "user", "content": "go"})],
                None,
                Some(0.2),
                Some(200),
                StreamCallbacks {
                    on_content: Some(Box::new(move |c: &str| cc.lock().unwrap().push(c.to_string()))),
                    on_reasoning: Some(Box::new(move |r: &str| rc.lock().unwrap().push(r.to_string()))),
                    on_tool_start: None,
                },
            )
            .await
            .expect("Anthropic SSE stream must succeed");

        assert_eq!(resp["choices"][0]["message"]["content"], "Checking ");
        assert_eq!(resp["choices"][0]["message"]["reasoning_content"], "Step 1");
        assert_eq!(resp["choices"][0]["finish_reason"], "tool_use");
        let tc = &resp["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(tc["id"], "toolu_1");
        assert_eq!(tc["function"]["name"], "read_file");
        assert_eq!(tc["function"]["arguments"], "{\"path\":\"a.txt\"}");
        assert_eq!(contents.lock().unwrap().concat(), "Checking ");
        assert_eq!(reasons.lock().unwrap().concat(), "Step 1");
    }

    #[tokio::test]
    async fn stream_with_options_captures_usage_and_forwards_top_p() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
        let cap_clone = captured.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = Vec::new();
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 || buf.len() > 65536 {
                    return;
                }
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                    break;
                }
            }
            let body_slice = &buf[header_end..buf.len().min(header_end + content_len)];
            if let Ok(val) = serde_json::from_slice::<Value>(body_slice) {
                *cap_clone.lock().unwrap() = Some(val);
            }
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}

",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":6,\"total_tokens\":20}}

",
                "data: [DONE]

"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
                sse
            );
            sock.write_all(resp.as_bytes()).await.ok();
            let _ = sock.shutdown().await;
        });

        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "hi"})],
                None,
                InferenceOptions {
                    temperature: Some(0.45),
                    top_p: Some(0.85),
                    max_tokens: Some(512),
                    reasoning_effort: None,
                    service_tier: None,
                    ..Default::default()
                },
                StreamCallbacks::default(),
            )
            .await
            .expect("stream with options must succeed");

        let sent = captured.lock().unwrap().clone().expect("request body captured");
        assert!((sent["temperature"].as_f64().unwrap() - 0.45).abs() < 1e-4);
        assert!((sent["top_p"].as_f64().unwrap() - 0.85).abs() < 1e-4);
        assert_eq!(sent["max_tokens"], 512);
        assert_eq!(resp["usage"]["prompt_tokens"], 14);
        assert_eq!(resp["usage"]["completion_tokens"], 6);
        assert_eq!(resp["usage"]["total_tokens"], 20);
    }

    #[tokio::test]
    async fn streaming_allows_slow_continuous_chunks_beyond_idle_timeout() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 2048];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            sock.write_all(head.as_bytes()).await.ok();
            // 4 chunks spaced 450ms apart = ~1.8s total > 1s per-chunk read_timeout; must succeed!
            for part in ["H", "e", "y", "!"] {
                tokio::time::sleep(Duration::from_millis(450)).await;
                let frame = format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{part}\"}}}}]}}\n\n");
                sock.write_all(frame.as_bytes()).await.ok();
            }
            sock.write_all(b"data: [DONE]\n\n").await.ok();
            let _ = sock.shutdown().await;
        });

        let provider = InferenceProvider::new_with_timeout(format!("http://127.0.0.1:{port}/v1"), None, 1);
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "slow stream"})],
                None,
                InferenceOptions::default(),
                StreamCallbacks::default(),
            )
            .await
            .expect("active slow stream must not time out at total deadline");
        assert_eq!(resp["choices"][0]["message"]["content"], "Hey!");
    }

    #[tokio::test]
    async fn openai_sse_emits_on_tool_start_once_per_tool_index() {
        let body = vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_abc\",\"function\":{\"name\":\"web_search\",\"arguments\":\"\"}}]}}]}\n\n".to_string(),
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"web_search\",\"arguments\":\"{\\\"query\\\":\\\"test\\\"}\"}}]}}],\"finish_reason\":\"tool_calls\"}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
        ];
        let port = start_http_mock("text/event-stream", body).await;
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let started = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(usize, String, String)>::new()));
        let st = started.clone();
        let resp = provider
            .chat_completion_stream_with_options(
                "m1",
                &[json!({"role": "user", "content": "search"})],
                None,
                InferenceOptions::default(),
                StreamCallbacks {
                    on_tool_start: Some(Box::new(move |idx, id, name| {
                        st.lock().unwrap().push((idx, id.to_string(), name.to_string()));
                    })),
                    ..Default::default()
                },
            )
            .await
            .expect("tool stream must succeed");
        let calls = started.lock().unwrap().clone();
        assert_eq!(calls, vec![(0, "call_abc".to_string(), "web_search".to_string())]);
        assert_eq!(resp["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "web_search");
    }

    #[tokio::test]
    async fn stream_with_options_forwards_reasoning_effort_and_local_disable_thinking() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
        let cap = captured.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut buf = Vec::new();
            let hdr_end = loop {
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
                if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 { return; }
            };
            let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
            let clen: usize = hdrs.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") { v.trim().parse().ok() } else { None }
            }).unwrap_or(0);
            while buf.len() < hdr_end + clen { if sock.read_buf(&mut buf).await.unwrap_or(0) == 0 { break; } }
            if let Ok(v) = serde_json::from_slice::<Value>(&buf[hdr_end..buf.len().min(hdr_end + clen)]) {
                *cap.lock().unwrap() = Some(v);
            }
            let sse = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"Ok\"}}]}\n\ndata: [DONE]\n\n";
            let _ = sock.write_all(sse.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
        let _ = provider.chat_completion_stream_with_options(
            "m1", &[json!({"role":"user","content":"hi"})], None,
            InferenceOptions { reasoning_effort: Some(ReasoningEffort::None), ..Default::default() },
            StreamCallbacks::default(),
        ).await.unwrap();
        let sent = captured.lock().unwrap().clone().unwrap();
        assert_eq!(sent["reasoning_effort"], "none");
        assert_eq!(sent["chat_template_kwargs"]["enable_thinking"], false);
    }

    #[tokio::test]
    async fn qwen4_local_reasoning_options_match_gguf_template_and_preserve_thinking_kv_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (effort, expected_effort, expected_enable) in [
            // LM Studio validates top-level `reasoning_effort` strictly against
            // OpenAI values (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`).
            (Some(ReasoningEffort::None), Some("none"), Some(false)),
            (Some(ReasoningEffort::Low), Some("low"), None),
            (Some(ReasoningEffort::Medium), Some("high"), None),
            (Some(ReasoningEffort::High), Some("high"), None),
            (None, None, None),
        ] {
            let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Value>));
            let cap = captured.clone();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = req_str.split_once("\r\n\r\n") {
                    *cap.lock().unwrap() = serde_json::from_str::<Value>(body_str.trim()).ok();
                }
                let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    sse.len(),
                    sse
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
            let provider = InferenceProvider::new(format!("http://127.0.0.1:{port}/v1"), None);
            let _ = provider
                .chat_completion_stream_with_options(
                    "qwen4-35b-a3b",
                    &[json!({"role":"user","content":"hi"})],
                    None,
                    InferenceOptions {
                        reasoning_effort: effort,
                        ..Default::default()
                    },
                    StreamCallbacks::default(),
                )
                .await
                .unwrap();
            let sent = captured.lock().unwrap().clone().unwrap();
            assert_eq!(
                sent.get("reasoning_effort").and_then(|v| v.as_str()),
                expected_effort,
                "qwen4 reasoning_effort mismatch for {effort:?}: {sent}"
            );
            assert_eq!(
                sent["chat_template_kwargs"].get("enable_thinking").and_then(|v| v.as_bool()),
                expected_enable,
                "qwen4 enable_thinking mismatch for {effort:?}: {sent}"
            );
            assert_eq!(
                sent["chat_template_kwargs"]["preserve_thinking"], true,
                "qwen4 must explicitly keep preserve_thinking=true for multi-turn KV-cache: {sent}"
            );
        }
    }

    #[test]
    fn normalize_openai_messages_enforces_single_leading_system() {
        let msgs = vec![
            json!({ "role": "system", "content": "Base" }),
            json!({ "role": "system", "content": "Compaction" }),
            json!({ "role": "user", "content": "Hallo" }),
            json!({ "role": "system", "content": "Mid-turn note" }),
            json!({ "role": "assistant", "content": "Antwort" }),
        ];
        let norm = super::normalize_openai_messages(&msgs);
        assert_eq!(norm.len(), 4);
        assert_eq!(norm[0]["role"], "system");
        assert_eq!(norm[0]["content"], "Base\n\nCompaction");
        assert_eq!(norm[1]["role"], "user");
        assert_eq!(norm[2]["role"], "user");
        assert!(norm[2]["content"].as_str().unwrap().contains("Mid-turn note"));
        assert!(!norm.iter().skip(1).any(|m| m["role"] == "system"));
    }

    #[test]
    fn multimodal_user_parts_preserved_in_openai_and_converted_for_anthropic() {
        let content = json!([
            { "type": "text", "text": "Was ist auf diesem Bild?" },
            { "type": "image_url", "image_url": { "url": "data:image/jpeg;base64,/9j/4AAQ" } }
        ]);
        let openai = super::normalize_openai_messages(&[
            json!({ "role": "system", "content": "System" }),
            json!({ "role": "user", "content": content }),
        ]);
        assert!(openai[1]["content"].is_array());
        assert_eq!(openai[1]["content"][1]["type"], "image_url");

        let anthropic = super::InferenceProvider::openai_content_to_anthropic(Some(&openai[1]["content"]));
        assert_eq!(anthropic[0]["type"], "text");
        assert_eq!(anthropic[1]["type"], "image");
        assert_eq!(anthropic[1]["source"]["type"], "base64");
        assert_eq!(anthropic[1]["source"]["media_type"], "image/jpeg");
        assert_eq!(anthropic[1]["source"]["data"], "/9j/4AAQ");
    }

    #[test]
    fn stream_terminated_error_adds_diagnostic_and_marks_unavailable() {
        let (kind, msg) = super::format_stream_error_message(&json!({ "message": "terminated" }));
        assert_eq!(kind, super::ProviderErrorKind::Unavailable);
        assert!(msg.contains("VRAM-/Kontextfenster-Überlauf"), "{msg}");

        let (other_kind, other_msg) =
            super::format_stream_error_message(&json!({ "message": "invalid parameter" }));
        assert_eq!(other_kind, super::ProviderErrorKind::Other);
        assert_eq!(other_msg, r#"Inferenz-Stream-Fehler: {"message":"invalid parameter"}"#);
    }

    #[test]
    fn lan_ip_parsing_and_prefix_filtering() {
        use std::net::Ipv4Addr;
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(192, 168, 178, 42)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(10, 0, 1, 5)));
        assert!(InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(172, 20, 0, 8)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!InferenceProvider::is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        let sample = "   IPv4-Adresse  . . . . . . . . . . : 192.168.178.25\n   Subnetzmaske . . : 255.255.255.0\n   IPv4-Adresse : 10.0.0.12\n";
        let parsed = InferenceProvider::parse_ipv4s_from_text(sample);
        assert!(parsed.contains(&Ipv4Addr::new(192, 168, 178, 25)));
        assert!(parsed.contains(&Ipv4Addr::new(10, 0, 0, 12)));
        let prefixes = InferenceProvider::local_lan_prefixes(&parsed);
        assert_eq!(prefixes, vec![(192, 168, 178), (10, 0, 0)]);
    }

    #[test]
    fn windows_ipconfig_skips_virtual_switches_and_gateways() {
        use std::net::Ipv4Addr;
        let sample = "\
Windows-IP-Konfiguration

Unbekannter Adapter Tailscale:

   IPv4-Adresse  . . . . . . . . . . : 100.82.81.123
   Subnetzmaske  . . . . . . . . . . : 255.255.255.255

Ethernet-Adapter vEthernet (Default Switch):

   IPv4-Adresse  . . . . . . . . . . : 172.31.160.1
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Ethernet-Adapter vEthernet (WSL (Hyper-V firewall)):

   IPv4-Adresse  . . . . . . . . . . : 172.24.224.1
   Subnetzmaske  . . . . . . . . . . : 255.255.240.0

Ethernet-Adapter Ethernet:

   IPv4-Adresse  . . . . . . . . . . : 192.168.178.130
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : fe80::9a9b:cbff:fe50:743a%23
                                       192.168.178.1
";
        let ips = InferenceProvider::parse_windows_ipconfig_lan_ips(sample);
        assert_eq!(ips, vec![Ipv4Addr::new(192, 168, 178, 130)]);
        assert!(!ips.contains(&Ipv4Addr::new(192, 168, 178, 1)));
        assert!(!ips.contains(&Ipv4Addr::new(172, 31, 160, 1)));
        assert!(!ips.contains(&Ipv4Addr::new(172, 24, 224, 1)));
    }

    #[test]
    fn arp_and_tailscale_peer_parsers_extract_live_peers() {
        use std::net::Ipv4Addr;
        let arp_text = "\
Schnittstelle: 192.168.178.130 --- 0x17
  Internetadresse       Physische Adresse     Typ
  192.168.178.42        3c-52-a1-ff-f4-a6     dynamisch
  192.168.178.255       ff-ff-ff-ff-ff-ff     statisch
  224.0.0.22            01-00-5e-00-00-16     statisch
Schnittstelle: 100.82.81.123 --- 0x37
  100.91.92.39                                dynamisch
";
        let arp_ips = InferenceProvider::parse_arp_lan_peers(arp_text);
        assert_eq!(
            arp_ips,
            vec![Ipv4Addr::new(192, 168, 178, 42), Ipv4Addr::new(100, 91, 92, 39)]
        );

        let ts_json = r#"{
            "Peer": {
                "nodekey:online": { "Online": true, "TailscaleIPs": ["100.91.92.39", "fd7a::1"] },
                "nodekey:offline": { "Online": false, "TailscaleIPs": ["100.114.14.74"] }
            }
        }"#;
        let ts_ips = InferenceProvider::parse_tailscale_status_peers(ts_json);
        assert_eq!(ts_ips, vec![Ipv4Addr::new(100, 91, 92, 39)]);
    }

    #[test]
    fn parse_host_and_port_normalizes_urls_and_custom_ports() {
        assert_eq!(
            InferenceProvider::parse_host_and_port("http://192.168.178.42:1234/v1"),
            ("192.168.178.42".to_string(), Some(1234))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("https://100.82.81.123:11434"),
            ("100.82.81.123".to_string(), Some(11434))
        );
        assert_eq!(
            InferenceProvider::parse_host_and_port("192.168.178.130"),
            ("192.168.178.130".to_string(), None)
        );
    }

    #[test]
    fn build_anthropic_request_converts_tool_use_and_merges_tool_results() {
        let client = InferenceProvider::new(
            "https://api.anthropic.com".into(),
            Some("sk-ant-test".into()),
        );
        let messages = vec![
            json!({ "role": "system", "content": "Be concise." }),
            json!({ "role": "user", "content": "Check status and version" }),
            json!({
                "role": "assistant",
                "content": "Checking both.",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "read_file", "arguments": "{\"path\":\"Cargo.toml\"}" }
                    },
                    {
                        "id": "call_2",
                        "type": "function",
                        "function": { "name": "terminal_exec", "arguments": "{\"command\":\"git status\"}" }
                    }
                ]
            }),
            json!({ "role": "tool", "tool_call_id": "call_1", "content": "version = 0.2.5" }),
            json!({ "role": "tool", "tool_call_id": "call_2", "content": "clean tree" }),
        ];

        let req = client
            .build_anthropic_request(
                "claude-sonnet-4-20250514",
                &messages,
                None,
                &InferenceOptions::default(),
                false,
            )
            .expect("request builder")
            .build()
            .expect("build request");

        let body_bytes = req.body().and_then(|b| b.as_bytes()).expect("json body");
        let payload: Value = serde_json::from_slice(body_bytes).expect("parse json");

        assert_eq!(payload["system"][0]["text"], "Be concise.");
        let msgs = payload["messages"].as_array().expect("messages array");
        assert_eq!(msgs.len(), 3, "payload: {payload}");
        assert_eq!(msgs[0]["role"], "user");

        let asst_blocks = msgs[1]["content"].as_array().expect("assistant content blocks");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(asst_blocks.len(), 3);
        assert_eq!(asst_blocks[0]["type"], "text");
        assert_eq!(asst_blocks[1]["type"], "tool_use");
        assert_eq!(asst_blocks[1]["id"], "call_1");
        assert_eq!(asst_blocks[1]["name"], "read_file");
        assert_eq!(asst_blocks[1]["input"]["path"], "Cargo.toml");
        assert_eq!(asst_blocks[2]["type"], "tool_use");
        assert_eq!(asst_blocks[2]["id"], "call_2");
        assert_eq!(asst_blocks[2]["name"], "terminal_exec");

        let res_blocks = msgs[2]["content"].as_array().expect("merged tool_result blocks");
        assert_eq!(msgs[2]["role"], "user");
        assert_eq!(res_blocks.len(), 2);
        assert_eq!(res_blocks[0]["type"], "tool_result");
        assert_eq!(res_blocks[0]["tool_use_id"], "call_1");
        assert_eq!(res_blocks[0]["content"], "version = 0.2.5");
        assert_eq!(res_blocks[1]["type"], "tool_result");
        assert_eq!(res_blocks[1]["tool_use_id"], "call_2");
        assert_eq!(res_blocks[1]["content"], "clean tree");
    }
}
