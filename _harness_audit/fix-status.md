# Fix Status — `rusty-hermes` (`C:\AI\Hermes_rust`)

**Datum:** 2026-11-28 04:28:00 CET  
**Phase:** PHASE 2 abgeschlossen (Gate 2)

| ID | Schweregrad | Datei / Ort | Status | Zusammenfassung der Änderung |
|---|---|---|---|---|
| `F-01` | KRITISCH | `crates/hermes-gateway/src/gateway_server/remote_api.rs` | `BEHOBEN` | `is_valid_remote_token` & `is_valid_remote_server_url` ergänzt, `400 Bad Request` bei Verstoß, `.unwrap()` auf `Response::builder()` ersetzt, Unit-Tests ergänzt |
| `F-02` | KRITISCH | `crates/hermes-tools/src/lib.rs` | `BEHOBEN` | `kill_on_drop(true)` + explizites `child.kill().await` / `wait().await` bei Timeout in `execute_command_with_timeout`, Timeout-Test ergänzt |
| `F-03` | KRITISCH | `crates/hermes-tools/src/code_kernel.rs` | `BEHOBEN` | `kill_on_drop(true)` in `start_kernel`, `execute_code_with_timeout` mit `reset_kernel().await` bei Timeout/Fehler, Recovery-Test ergänzt |
| `F-04` | KRITISCH | `crates/hermes-tools/src/guardrails.rs` | `BEHOBEN` | `canonicalize_best_effort` (inkl. fehlender Kindpfade & `\\?\`-Bereinigung) in `path_blocked`, Traversal-/Canonical-Test ergänzt |
| `F-05` | KRITISCH | `crates/hermes-tools/src/tool_call_parser.rs` | `BEHOBEN` | `AtomicU64`, poison-sicherer Registry-Lock, `LazyLock<Option<Regex>>` ohne `.unwrap()`, Tag-Regex-Fixes (`<{ns}{tag}`, `</tool_call>`), `strip_markdown_fence` + `repair_json_args`-Fallback, 3 Unit-Tests ergänzt |
| `F-06` | HOCH | `crates/hermes-agent/src/attachments.rs`, `crates/hermes-providers/src/lib.rs` | `BEHOBEN` | Verwaistes `</think>` in `extract_think_blocks` als Reasoning extrahiert, ASCII-case-insensitives Matching in `extract_think_blocks` und `ThinkStreamSplitter`, Tests ergänzt |
| `F-07` | HOCH | `crates/hermes-tools/src/process_registry.rs` | `BEHOBEN` | `c.kill_on_drop(true)` in `ProcessRegistry::spawn` ergänzt |
| `F-08` | HOCH | `crates/hermes-gateway/src/gateway_server/files_terminal_api.rs` | `BEHOBEN` | Bounded Read (`take(1_048_576 + 4)`) statt unbegrenztem `read_to_string` in `files_read_handler` |
| `F-09` | MITTEL | `crates/hermes-gateway/src/pty_api.rs`, `crates/hermes-cli/src/ops_cli.rs`, `crates/hermes-installer/src/main.rs` | `BEHOBEN` | Cross-Platform `#[cfg(windows)]` / `#[allow(dead_code)]`-Cleanups für Linux/Windows-Parität |
| `F-10` | NIEDRIG | `Cargo.toml` | `BEHOBEN` | Ungenutzte Workspace-Dependency `tracing-subscriber` entfernt |
