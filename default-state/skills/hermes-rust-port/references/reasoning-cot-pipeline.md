# Reasoning / CoT Pipeline (thinking-model visualization)

End-to-end data path for thinking-process display in the Hermes_rust desktop UI — every link must carry the field or it silently drops:

1. **Provider response**: `message.reasoning_content` (non-streaming) or per-chunk `reasoning_content`; also parse think-blocks embedded in `content`.
2. **Agent turn loop**: accumulate across ReAct steps into one string → `TurnOutput.reasoning: Option<String>`; set it on the persisted final assistant message too.
3. **Persistence**: `messages.reasoning TEXT` column (idempotent ALTER); INSERT in `append_message`; SELECT + row-index shift in both message queries; branch-copy query includes the column. Import from foreign DBs may omit it (source might not have the column).
4. **API surface**: REST `/api/sessions/{id}/messages` returns `"reasoning"` per message; WS `turn_complete` event carries it for cross-tab sync.
5. **UI**: live push on chat response AND every history mapping (session select, rewind reload, tab reload) must map `m.reasoning`; render as collapsible block only when non-null.

## Pitfalls
- **max_tokens budget includes CoT tokens.** Thinking models consume reasoning tokens from the same completion budget (`usage.completion_tokens_details.reasoning_tokens`). A small hardcoded cap (e.g. 2048) truncates reasoning mid-thought or leaves empty content on complex turns → make it config-driven with a generous default (8192).
- **Display toggles must target the actual rendered CSS class** — verify against the render function, not the toggle handler; a stale selector makes the setting silently dead.
- **Reasoning-effort steering without provider wire params**: append a short DENKTIEFE instruction to the system prompt from an `agent.reasoning_effort` config (none/low/medium/high) — provider-agnostic and minimal-port-safe. The original's full per-provider wire mapping (`<hermes-python-repo>/agent/reasoning_effort.py`, ~278 lines, 10 effort levels) is overkill unless a specific provider needs it.
- **Serde compat**: new optional struct field needs `#[serde(default, skip_serializing_if = "Option::is_none")]` so old JSON/DB rows still deserialize.
