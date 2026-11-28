# Original tui_gateway — scope & port effort

The original Hermes gateway for TUI/desktop clients is the top-level package `<hermes-python-repo>/tui_gateway/`: **~37,900 lines of Python across ~105 files**, exposing **~135 distinct JSON-RPC methods over WebSocket** (plus REST adapters elsewhere). Dedicated test suite: `tests/tui_gateway/` (event replay, loop noise, notification poller, queue-on-busy, branch idempotency, server attach errors...).

## Subsystem breakdown
| Subsystem | Size | Contents |
|---|---|---|
| RPC/WS core | ~4–5k | `server.py`, `rpc_dispatch`, `method_ctx`, `transport`, `ws` (750), `ws_legacy_fallback` — session attach, event replay, queue-on-busy, loop-noise suppression, notification poller |
| Session machinery | ~6–8k | lifecycle, registry, reaper, notifications, history, compression, auto-continue, transports, workdir, branch idempotency, foreign sessions, interrupts, model guard |
| Methods (~30 files) | ~12k | prompt, config(+set), connectors(+account OAuth), display (largest: install/lease/theme/skin/tips/thinking_mode...), profiles, projects, groups+forward, machine, vault, voice, images, tools(+plugin servers), plugin_catalog, onboarding, i18n, slash, subagents, browser, bot_relay, complete |
| Hosted rooms (multi-peer) | ~3k | `hosted_room_*` — driver, member activity, peer HTTP transport, prepare stall, server RPC. Skippable for single-user desktop parity |
| Compute host + bridge | ~2k | remote compute execution; skippable unless used |
| MCP OAuth sessions + RPC helpers | ~1–2k | full OAuth flow beyond basic config/probe/toggle |
| Agent integration glue | ~4k | agent_callbacks, prompt_turn, synthetic_turn, stream_segments, turn_marker, user_messages, loop_noise, event_publisher/replay — segment-level streaming with replay |
| UI support | ~3k | `render.py` (TUI renderer), theme_bridge, pet_sheet, checkpoints, command_discovery, slash_fuzzy/slash_worker(+client), tool_progress, model_switch, project_tree, git_probe |

## Effort estimates (Rust workspace already in place)
- **Full parity** incl. hosted rooms / compute host / voice / billing: ~6–9 weeks
- **Practical desktop parity** (core semantics + the methods our UI actually calls): ~3–4 weeks
- **Minimum viable RPC core** (session attach/replay/queue-on-busy + ~25 methods wrapping existing REST handlers): ~1 week

## Consequences of porting
- JSON-RPC over WS becomes the primary protocol; REST endpoints become a thin adapter layer (or keep dual-protocol as the original does).
- The TUI *client* is separate: prompt_toolkit terminal app (~3.7k lines in `hermes_cli/cli_tui_*` + `main_tui_launch.py`). Porting it too means ratatui work (+1–2 weeks); if only the server is ported, the desktop UI stays the frontend.
- Behavioral guarantees (event replay, queue-on-busy, branch idempotency, loop-noise suppression) have dedicated test suites — parity requires porting those semantics + tests.
- Safe path: additive dual-protocol — keep working REST, add an RPC layer that reuses the same handlers; migrate clients gradually. No big-bang rewrite.
