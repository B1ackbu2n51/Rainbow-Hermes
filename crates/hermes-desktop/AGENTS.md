# `crates/hermes-desktop/` — WebView2 Shell & Modular UI Controllers

Tauri v2 (`tao`/`wry`) desktop host and single-source-of-truth frontend (`ui/`), shared with `hermes-gateway`.

## Key Files
- `src/main.rs` & `src/shell.rs`: Native window lifecycle, `spawn-ledger.json` gateway attachment, drag-and-drop passthrough (`.disable_drag_drop_handler()`).
- `ui/index.html` & `ui/css/app.css`: Unified Command Center + 4-button bottom `#nav-rail`, Profile/Persona/Behavior settings view, Persona Presets, Subagenten-Matrix, `🧩 Skill`-Badge & `/skill`, theme styles.
- `ui/js/settings-panel.js`: Declarative `createSettingsSections` catalog (every key must have a Rust or JS consumer; includes `memory.auto_extract`, `memory.extract_model`, `stt.local.model`, `tts.provider`).
- `ui/js/queue-panel.js`: `HermesQueue` (`park`/`resume`, `moveToTop`, attachments, steer-on-send).
- `ui/js/subagent-panel.js`: `HermesSubagents` (`#hermes-subagent-bar`, Steer/Interrupt/Tail, `.delegate-tool-card`).
- `ui/js/chat-stream.js`, `status-metrics.js`, `capabilities-panel.js`, `artifacts-preview.js`, `offline-mode.js`, `pet-drag.js`, `lm-monitor-panel.js`, `i18n.js`, `diff-card.js`, `timeline-rail.js`, `themes-compat.js`, `native-bridge.js`, `pane-shell.js`.

## Invariants
- **Frontend tests:** Always run `node crates/hermes-desktop/tests/ui_controllers_test.mjs` (32 tests incl. inline `<script>` & `ui/js/*.js` syntax checks) after UI changes.
- **Live deployment:** Run `.\build.ps1` from repo root so `hermes-gateway`'s embedded `ui/` and `bin/` stay in sync.
