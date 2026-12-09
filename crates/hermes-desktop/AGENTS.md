# `crates/hermes-desktop/` — WebView2 Shell & Modular UI Controllers

Tauri v2 (`tao`/`wry`) desktop host and single-source-of-truth frontend (`ui/`), shared with `hermes-gateway`.

## Key Files
- `src/main.rs` & `src/shell.rs`: Native window lifecycle, Nested Root Job Object / `PR_SET_CHILD_SUBREAPER`, `spawn-ledger.json` gateway attachment, drag-and-drop passthrough (`.disable_drag_drop_handler()`).
- `ui/index.html` & `ui/css/app.css`: Unified Command Center + 4-button bottom `#nav-rail`, collapsible sidebar subagent tree, Profile/Persona/Behavior settings view, Persona Presets, Monotonic Subagenten-Matrix, `📦 /attachments` badges, `🧩 Skill`-Badge & `/skill`, 22 Light/Dark themes.
- `ui/js/settings-panel.js`: Declarative `createSettingsSections` catalog (every key must have a Rust or JS consumer; includes `memory.auto_extract`, `memory.extract_model`, `stt.local.model`, `tts.provider`, `terminal.workspace_dirs`).
- `ui/js/queue-panel.js`: `HermesQueue` (`park`/`resume`, `moveToTop`, attachments, steer-on-send).
- `ui/js/subagent-panel.js`: `HermesSubagents` (`#hermes-subagent-bar`, Steer/Interrupt/Tail, `.delegate-tool-card`, inline subagent approvals).
- `ui/js/` (27 vanilla-JS modules): `app-core.js`, `app-composer.js`, `app-events.js`, `app-extras.js`, `app-panels.js`, `bootstrap-early.js`, `csp-events.js` (strict CSP AST interpreter, `0` inline `on*=`), `backend-hub.js`, `chat-stream.js`, `status-metrics.js`, `capabilities-panel.js`, `artifacts-preview.js`, `offline-mode.js`, `pet-drag.js`, `pet-mascot.js`, `lm-monitor-panel.js`, `i18n.js` (`428` DE/EN keys), `i18n-settings.js`, `diff-card.js`, `timeline-rail.js`, `themes-compat.js`, `native-bridge.js`, `pane-shell.js`, `version-banner.js`.

## Invariants
- **Strict CSP & DOMPurify:** Never add inline `on*=` attributes, `alert()`/`confirm()`, `eval`/`new Function`, or `DOMPurify.sanitize(...)` calls without `ALLOW_DATA_ATTR: false`.
- **Frontend tests:** Always run `node crates/hermes-desktop/tests/ui_controllers_test.mjs` (1,245 assertions incl. CSP AST fuzzing, DOMPurify & `ui/js/*.js` syntax checks) after UI changes.
- **Live deployment:** Run `.\build.ps1` from repo root so `hermes-gateway`'s embedded `ui/` and `bin/` stay in sync.
