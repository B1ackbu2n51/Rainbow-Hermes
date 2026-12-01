# Rainbow Hermes — Phase 1 Audit-Bericht (End-to-End Nous-Hermes Harness)

- **Projekt:** `C:\AI\Hermes_rust` (Rainbow Hermes / Rusty Hermes `v0.3.2`)
- **Datum / Zeitstempel:** `2026-12-01T09:30:00+01:00`
- **Modus:** STRIKT READ-ONLY (0 Änderungen an `.rs`/`.toml` in Phase 1)
- **Baseline Compiler-Check:** `cargo check --workspace --all-targets --target x86_64-pc-windows-gnu` -> **EXIT 0** (1 Cargo-Warnung in `hermes-testkit`, siehe `A-21`)
- **Baseline Testanzahl:** `1.519` `#[test]` / `#[tokio::test]` Funktionen über 17 Crates (Ziel 3x: `>= 4.560`, Richtwert `>= 4.650`)
- **Ausgeschlossene Pfade (eingehalten):** `target/`, `.git/`, `node_modules/`, Modellgewichte, Binaries, produktive `.env`/`.db`/`.sqlite`/`.vault`.

---

## Zusammenfassung nach Schweregrad

| Schweregrad | Anzahl | Finding-IDs |
| --- | ---: | --- |
| **KRITISCH** | 3 | `A-01`, `A-02`, `A-03` |
| **HOCH** | 13 | `A-04`, `A-05`, `A-06`, `A-07`, `A-08`, `A-09`, `A-10`, `A-11`, `A-12`, `A-13`, `A-14`, `A-15` (8 Deferrals/Paritätslücken), `A-16` (Test Controller + Evaluation Engine + 3x Tests) |
| **MITTEL** | 4 | `A-17`, `A-18`, `A-19`, `A-20` |
| **NIEDRIG** | 1 | `A-21` |
| **Gesamt** | **21** | |

---

## Findings-Übersichtstabelle

| ID | Schweregrad | Crate / Modul | Beleg (`Datei:Zeile`) | Kurzbeschreibung |
| --- | --- | --- | --- | --- |
| **A-01** | KRITISCH | `hermes-agent::turn_loop` | `crates/hermes-agent/src/turn_loop.rs:1777-1793` | Paralleles `JoinSet` verschluckt Tool-Panics/Abbrüche als leeren Erfolg (`step_had_success = true`) |
| **A-02** | KRITISCH | `hermes-platforms::lib` | `crates/hermes-platforms/src/lib.rs:562-568` | Ungeprüftes UTF-8-Byte-Slicing in `strip_ascii_prefix_ignore_case` auf untrusted Sender-IDs (Panic im `BotRunner`) |
| **A-03** | KRITISCH | `hermes-skills::sources` | `crates/hermes-skills/src/sources.rs:1183-1352` | `WellKnownSourceAdapter` & `UrlSkillAdapter` umgehen SSRF-Pinning, Redirect-Sperre und Byte-Limit |
| **A-04** | HOCH | `hermes-providers`, `hermes-tools` | `crates/hermes-providers/src/lib.rs:281-285,429-433`, `schema_sanitizer.rs:70-92` | `<tools>`-XML-Prompt-Injektion fehlt & `sanitize_tool_schemas_in_place` ist unaufgerufen (toter Code) |
| **A-05** | HOCH | `hermes-providers::lib` | `crates/hermes-providers/src/lib.rs:556-565` | SSE-Tool-Call-Delta überschreibt `id` und `function.name` mit leeren Strings |
| **A-06** | HOCH | `hermes-tools::tool_call_parser`, `hermes-agent::attachments` | `tool_call_parser.rs:276-396,518-546`, `attachments.rs:706-753` | `<think>`/`<reasoning>` nicht in `tool_call_parser` isoliert; verwaistes `</think>` leakt ersten Denkblock |
| **A-07** | HOCH | `hermes-tools::tool_call_parser` | `tool_call_parser.rs:197-231,262-273,285-390,456-458,519` | Gemischte `<tool_call>`-Formate gedroppt (`if calls.is_empty()`), `RE_PARAMETER` ohne `(?s)`, unterminierte `<tool_call>`/`<tool_use>` leaken |
| **A-08** | HOCH | `hermes-agent::tool_dispatch`, `attachments`, `turn_loop` | `tool_dispatch/mod.rs:68-75,2911`, `attachments.rs:648-652`, `turn_loop.rs:1628,1948` | Halluzinierte Tools als „deaktiviert“ gemeldet, fehlendes `"name"` in `role:"tool"` (Vertex AI), Final-Step `<tool_call>`-Leak |
| **A-09** | HOCH | `hermes-tools::comms` | `crates/hermes-tools/src/comms.rs:174-177` | Ungeprüftes UTF-8-Byte-Slicing `&t[..3]` auf externen SMTP-Antwortzeilen (Panic) |
| **A-10** | HOCH | `hermes-gateway::webhooks`, `hermes-platforms::slack` | `webhooks.rs:71-80`, `slack.rs:70-81` | Signed-`i64`-Overflow in `(now - ts).abs()` auf unauthentifizierten Webhook-Timestamps |
| **A-11** | HOCH | `hermes-gateway` (`lib`, `files_terminal_api`, `system_api`, `skills_api`, `updater`) | `lib.rs:157-176`, `files_terminal_api.rs:66-179`, `system_api.rs:13-41`, `skills_api.rs:193-233`, `updater.rs:1392-1415` | Dangling-Symlink-Umgehung in `canonical_path_within`, UNC/Root-Checks, fehlende Blocklist-Keys (`terminal.cwd`, `artifacts.registered_paths`) & `update.*`-Bypass |
| **A-12** | HOCH | `hermes-gateway` (`webhooks`, `mcp`, `custom_endpoints`, `mcp_oauth`) | `webhooks.rs:212-229`, `mcp.rs:1008-1062`, `custom_endpoints.rs:219-253`, `mcp_oauth.rs:395-455` | SSRF-/Redirect-Lücken in Outbound-Webhooks & MCP-HTTP-Client |
| **A-13** | HOCH | `hermes-state` (`secrets`, `runtime_log`) | `secrets.rs:24-73`, `runtime_log.rs:41-77` | `webhooks.outbound`-Secrets nicht als sensitiv klassifiziert + fehlende Secret-Redaction im Runtime-Log |
| **A-14** | HOCH | `hermes-tools`, `hermes-agent`, `hermes-gateway` | `browser_session.rs:395,537-627,1118-1153`, `computer_use.rs:431-444,1340-1363`, `tts.rs:1025-1188`, `audio.rs:1330-1347`, `context_mentions.rs:105-115`, `updater.rs:407-413`, `pty_api.rs:1067-1091`, `local_models/runtime.rs:297-317,456-474`, `hf.rs:510-526` | Blockierende Subprozesse/Sleeps auf Tokio-Workern, fehlendes `kill_on_drop(true)`/Timeouts/Cleanup für Windows-PTY & `local_models` |
| **A-15** | HOCH | Workspace (8 Deferrals & Vergleichslücken) | `platforms_cli.rs:260,1315`, `pm_cli.rs:1314`, `data_cli.rs:1194-1246`, `updater.rs:390`, `ops_cli.rs:2770`, `rpc/dispatch.rs:946`, `default-state/plugins/`, `gateway_server/mod.rs` | 5 dokumentierte Deferrals (Pro-Plattform-Toolset-Filterung, `pm`-Artifact-Auflösung/Termux-Pools, Sprite-Renderer, Nix-Updater, dynamische Command-Registry) + 3 unverglichene Subsysteme (i18n-Vollparität, native Plugin-Hooks `disk-cleanup` & `security-guidance`, Web-Dashboard) |
| **A-16** | HOCH | `hermes-agent`, `hermes-cli`, `hermes-dev-tools`, `hermes-gateway`, alle 17 Crates | `crates/hermes-agent/src/`, alle Crate-Tests (`1.519` Tests) | Fehlendes reproduzierbares Test-Controller-/Evaluation-Engine-System (6 Domänen: SOUL, AGENTS, Security, Memory, Agent, Multi-Agent; Scores/Regressionen/Fehlerberichte/Trendanalyse) + Testdichte verdreifachen (`>= 4.560`) |
| **A-17** | MITTEL | `hermes-agent` (`compression`, `turn_loop`), `hermes-tools::lib` | `compression.rs:411-414`, `turn_loop.rs:1884`, `hermes-tools/src/lib.rs:518-533` | Compaction-Re-Check neutralisiert `last_prompt_tokens`; `step_had_success` maskiert Dauerfehler im Batch; unbegrenztes Stdout-RAM-Buffering in `exec_shell` |
| **A-18** | MITTEL | `hermes-gateway` (`artifacts`, `git_review`), `hermes-skills::curator` | `artifacts.rs:317-343`, `git_review.rs:1411`, `curator.rs:273-286` | Symlink-Zyklusgefahr in `ArtifactsManager::list`, `GuardrailConfig::default()` statt DB-Config in `git_review`, fehlender Symlink-Check in `Curator::prune_archived` |
| **A-19** | MITTEL | `hermes-gateway::pairing`, `hermes-platforms::lib` | `pairing.rs:435-450`, `hermes-platforms/src/lib.rs:878` | Split-Brain zwischen Datei-`PairingStore` und SQLite `platform_pairing` |
| **A-20** | MITTEL | `hermes-pm`, `hermes-tui`, `hermes-gateway` (`oauth_api`, `mcp`) | `environments.rs:70`, `downloader.rs:896,904`, `store.rs:558,741`, `lock.rs:220`, `packages.rs:96`, `tui/state.rs:599,607`, `oauth_api.rs:1364`, `mcp.rs:1126-1128` | Ungeschützte Produktions-`.unwrap()`/`panic!`/Indexierungen und `block_in_place` in Single-Thread-Tokio-Runtimes |
| **A-21** | NIEDRIG | `hermes-testkit` | `crates/hermes-testkit/Cargo.toml` | Cargo-Warnung: Abhängigkeit `hermes-cli` besitzt kein `[lib]`-Target |

---

## Detailabschnitte je Finding-ID

### A-01 — Paralleles `JoinSet` verschluckt Tool-Panics/Abbrüche als leeren Erfolg
- **Schweregrad:** KRITISCH
- **Crate/Modul:** `hermes-agent` (`turn_loop.rs`, `tool_dispatch/helpers.rs`)
- **Exakter Beleg:** `crates/hermes-agent/src/turn_loop.rs:1777-1793` (`if let Ok((offset, res)) = joined { completed[offset] = (offset, res); }` — `Err(join_err)` wird ignoriert; `completed` bleibt `("", "")`).
- **Vermutete Ursache (Vermutung):** Bei Implementierung der parallelen Read-Only-Batch-Ausführung wurde nur der `Ok`-Pfad von `join_set.join_next()` behandelt; weil `is_tool_error_output("") == false`, wird ein abgestürzter Task fälschlich als erfolgreicher leerer Tool-Output persistiert und im `LoopGuard` gewertet.
- **Reproschritt:** Zwei parallele Read-Only-Tools im selben Turn ausführen, wobei ein Task abbricht/panict -> `role:"tool"` enthält leeren String und `step_had_success == true`.

### A-02 — UTF-8-Byte-Slice-Panic in `strip_ascii_prefix_ignore_case`
- **Schweregrad:** KRITISCH
- **Crate/Modul:** `hermes-platforms` (`lib.rs`)
- **Exakter Beleg:** `crates/hermes-platforms/src/lib.rs:562-568` (`if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)` ohne `s.is_char_boundary(prefix.len())`).
- **Vermutete Ursache (Vermutung):** Es wurde angenommen, dass ein Längenvergleich gegen ein ASCII-Präfix für das Slicing ausreicht; bei Multi-Byte-UTF-8-Zeichen in `user_id` liegt Byte-Index `prefix.len()` jedoch mitten in einem Codepoint und löst einen Panic im zentralen `BotRunner`-Consumer aus.
- **Reproschritt:** `canonicalize_messaging_address("ääääääää")` aufrufen -> Panic (`byte index 15 is not a char boundary`).

### A-03 — SSRF- & Byte-Limit-Umgehung in `WellKnownSourceAdapter` und `UrlSkillAdapter`
- **Schweregrad:** KRITISCH
- **Crate/Modul:** `hermes-skills` (`sources.rs`), `hermes-gateway` (`skills_hub.rs`)
- **Exakter Beleg:** `crates/hermes-skills/src/sources.rs:1183-1190, 1264-1296, 1332-1352` nutzen `shared_hub_client()` mit Standard-Redirects und unbegrenztem `resp.text().await?` / `resp.json().await?` statt `HttpSourceAdapter::send_guarded_get`.
- **Vermutete Ursache (Vermutung):** Bei Portierung der Hub-Adapter wurde `send_guarded_get` nur im generischen `HttpSourceAdapter`, nicht aber in `WellKnownSourceAdapter` und `UrlSkillAdapter` aufgerufen.
- **Reproschritt:** `UrlSkillAdapter::resolve` mit `http://127.0.0.1:<port>/SKILL.md` aufrufen -> liest lokalen Loopback-Server statt SSRF-Fehler zurückzugeben.

### A-04 — Fehlende `<tools>`-XML-Injektion & ungenutzte Schema-Sanitization
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-providers` (`lib.rs`, `schema_sanitizer.rs`), `hermes-agent` (`prompt.rs`, `turn_loop.rs`), `hermes-tools` (`tool_call_parser.rs`)
- **Exakter Beleg:** `crates/hermes-providers/src/lib.rs:93, 281-285, 429-433`, `crates/hermes-providers/src/schema_sanitizer.rs:70-92` (0 Produktionsaufrufer).
- **Vermutete Ursache (Vermutung):** `schema_sanitizer` wurde isoliert mit Unit-Tests portiert, aber nicht an `chat_completion` / `chat_completion_stream` verdrahtet; zudem fehlt der XML-`<tools>`-Prompt-Injektionspfad für reine ChatML-Hermes-Modelle.
- **Reproschritt:** Tool-Schemas an `chat_completion` übergeben und Request-Payload prüfen (`anyOf`/`pattern`/Union-Typen bleiben unsanitized; `tools.injection_mode=hermes_xml` hat keinen Effekt).

### A-05 — SSE-Streaming überschreibt `tool_calls[].id` und `function.name`
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-providers` (`lib.rs`)
- **Exakter Beleg:** `crates/hermes-providers/src/lib.rs:556-565` überschreibt `slot["id"]` und `slot["function"]["name"]` auch dann, wenn Folge-Delta-Chunks `""` liefern.
- **Vermutete Ursache (Vermutung):** `as_str()` prüft nicht `!s.is_empty()`; kompatible Proxys/Server, die leere Strings auf Folge-Chunks senden, löschen dadurch den Tool-Namen.
- **Reproschritt:** Zwei SSE-Chunks für `index:0` (erst `name:"fs_read"`, dann `name:""`) verarbeiten -> resultierender Name ist `""`.

### A-06 — `<think>`/`<reasoning>`-Leaks in `tool_call_parser` & `extract_think_blocks`
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-tools` (`tool_call_parser.rs`), `hermes-agent` (`attachments.rs`), `hermes-providers` (`types.rs`)
- **Exakter Beleg:** `crates/hermes-tools/src/tool_call_parser.rs:276-396, 518-546`; `crates/hermes-agent/src/attachments.rs:706-753` (Branch `c < o` schiebt `rest[..c]` in `remaining`; `<reasoning>` wird ignoriert).
- **Vermutete Ursache (Vermutung):** `<think>`-Filterung lag nur im `turn_loop` und deckte weder `<reasoning>`-Tags noch vor-geöffnete `... </think> ... <think> ... </think>`-Sequenzen oder Direktaufrufe von `parse_tool_calls` ab.
- **Reproschritt:** `parse_tool_calls("<think><tool_call>{\"name\":\"terminal\",\"arguments\":{\"command\":\"id\"}}</tool_call></think>Sicher")` -> liefert fälschlich 1 Tool-Call.

### A-07 — `<tool_call>`-Parser-Mängel (gemischte Formate, Multiline-`<parameter>`, unterminierte Tags, Fenced/Loose-JSON)
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-tools` (`tool_call_parser.rs`)
- **Exakter Beleg:** `tool_call_parser.rs:197-231, 262-273, 285-390, 456-458, 519`.
- **Vermutete Ursache (Vermutung):** Sequenzielle `if calls.is_empty()`-Weichen verwerfen Zweitformate; `RE_PARAMETER` fehlt `(?s)`; `RE_UNTERMINATED`/`RE_STRAY_CLOSER` fehlen `tool_call`/`tool_use`; `RE_FENCED_TOOL_CALL` und `parse_named_block` nutzen `repair_json_args` nicht konsistent.
- **Reproschritt:** Multiline-`<parameter name="content">a\nb</parameter>` oder gemischte `<tool_call name=...>` + `<tool_call>{...}</tool_call>` an `parse_tool_calls` übergeben.

### A-08 — Halluzinierte Tool-Namen, fehlendes `"name"` in `role:"tool"` (Vertex AI) & Final-Step-Leak
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-agent` (`tool_dispatch/mod.rs`, `attachments.rs`, `turn_loop.rs`)
- **Exakter Beleg:** `tool_dispatch/mod.rs:68-75, 2911`; `attachments.rs:648-652`; `turn_loop.rs:1628, 1948`.
- **Vermutete Ursache (Vermutung):** `!allowed_tools.contains(name)` unterscheidet nicht zwischen bekannten-aber-deaktivierten Tools und völlig unbekannten/halluzinierten Namen; `record_tool_outcome` lässt `"name"` aus; auf `is_final_summary_step` werden Rest-`<tool_call>`-Tags nicht entfernt.
- **Reproschritt:** Unbekanntes Tool `hallucinated_xyz` über `execute_tool_guarded` aufrufen -> meldet „deaktiviert (Toolset-Toggle)“ statt strukturiertem Unknown-Tool-Hinweis mit gültigen Vorschlägen.

### A-09 — UTF-8-Byte-Slice-Panic in SMTP-Antwortparser
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-tools` (`comms.rs`)
- **Exakter Beleg:** `crates/hermes-tools/src/comms.rs:174-177` (`if t.len() >= 3 && let Ok(c) = t[..3].parse::<u16>()`).
- **Vermutete Ursache (Vermutung):** Byte-Längenprüfung ohne `t.is_char_boundary(3)` bzw. `t.get(..3)`.
- **Reproschritt:** SMTP-Zeile `"😀\r\n"` parsen -> Panic.

### A-10 — Signed-`i64`-Overflow in Webhook-/Slack-Timestamp-Prüfung
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-gateway` (`webhooks.rs`), `hermes-platforms` (`slack.rs`)
- **Exakter Beleg:** `crates/hermes-gateway/src/webhooks.rs:71-80`, `crates/hermes-platforms/src/slack.rs:70-81` (`(now - ts).abs()`).
- **Vermutete Ursache (Vermutung):** Subtraktion zweier `i64` mit anschließendem `.abs()` statt `now.abs_diff(ts)`.
- **Reproschritt:** `timestamp_fresh(&i64::MIN.to_string(), 300)` aufrufen -> Debug-Panic / Release-Bypass.

### A-11 — Filesystem-Containment-, Dangling-Symlink- & Config-Blocklist-Lücken
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-gateway` (`lib.rs`, `files_terminal_api.rs`, `system_api.rs`, `skills_api.rs`, `updater.rs`)
- **Exakter Beleg:** `lib.rs:157-176`, `files_terminal_api.rs:66-179`, `system_api.rs:13-41`, `skills_api.rs:193-233`, `updater.rs:1392-1415`.
- **Vermutete Ursache (Vermutung):** `candidate.exists()` gibt für Dangling-Symlinks `false` zurück und fällt auf Parent-Kanonisierung zurück; `terminal.cwd` & `artifacts.registered_paths` fehlen in `is_http_blocked_config_key`; `update_run_handler` schreibt `update.*` direkt ohne Pfadprüfung.
- **Reproschritt:** Dangling Symlink in erlaubtem Root an `canonical_path_within` übergeben -> liefert `true`.

### A-12 — SSRF-/Redirect-Härtung in Outbound-Webhooks & MCP-HTTP
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-gateway` (`webhooks.rs`, `mcp.rs`, `custom_endpoints.rs`, `mcp_oauth.rs`)
- **Exakter Beleg:** `webhooks.rs:212-229, 329-367`; `mcp.rs:1008-1062`; `custom_endpoints.rs:219-253`; `mcp_oauth.rs:395-455`.
- **Vermutete Ursache (Vermutung):** `shared_http_client()` erlaubt Redirects und validiert keine privaten/Metadata-IPs für Outbound-Webhooks und entfernte MCP-HTTP-Server.
- **Reproschritt:** `OutboundTarget::from_value` mit `http://169.254.169.254/latest/meta-data` liefert `Some(...)`.

### A-13 — Fehlende Secret-Klassifikation (`webhooks.outbound`) & Log-Redaction
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-state` (`secrets.rs`, `runtime_log.rs`)
- **Exakter Beleg:** `crates/hermes-state/src/secrets.rs:24-73`, `crates/hermes-state/src/runtime_log.rs:41-77`.
- **Vermutete Ursache (Vermutung):** `webhooks.outbound` wurde beim Ausbau der Webhook-Secrets nicht zu `is_sensitive_config_key` ergänzt; `runtime_log` entfernt nur Steuerzeichen, aber keine API-Keys/Bearer-Tokens.
- **Reproschritt:** `is_sensitive_config_key("webhooks.outbound")` ergibt `false`; `append_log("Authorization: Bearer sk-1234567890abcdef1234567890")` speichert Klartext.

### A-14 — Blockierende Subprozesse/Sleeps & Child-Process-Lifecycle (PTY / `local_models` / Tools / Updater)
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-tools`, `hermes-agent`, `hermes-gateway`
- **Exakter Beleg:** `browser_session.rs:395, 537-627, 1118-1153`; `computer_use.rs:431-444, 1340-1363`; `tts.rs:1025-1188`; `audio.rs:1330-1347`; `context_mentions.rs:105-115`; `updater.rs:407-413`; `pty_api.rs:1067-1091`; `local_models/runtime.rs:297-317, 456-474`; `local_models/hf.rs:510-526`.
- **Vermutete Ursache (Vermutung):** Synchrone `std::process::Command`/`std::thread::sleep`-Aufrufe wurden direkt in `async fn` platziert, ohne `spawn_blocking`, `kill_on_drop(true)` oder Timeout; Windows-`PtySession::drop` ruft `kill()`/`ClosePseudoConsole` nicht auf; `local_models/runtime.rs` nutzt Windows-only `tasklist`/`taskkill` ohne `#[cfg(windows)]` und terminiert fehlgeschlagene Server nicht.
- **Reproschritt:** Code-Review der genannten Zeilen + Unit-Test für `Drop`/`timeout`/Plattform-Konfiguration.

### A-15 — 8 Dokumentierte Deferrals & Unverglichene Subsysteme
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-tools`, `hermes-agent`, `hermes-pm`, `hermes-tui`, `hermes-plugins`, `hermes-gateway`, `hermes-cli`, `hermes-desktop`
- **Exakter Beleg:**
  1. **Pro-Plattform-Toolset-Filterung:** `crates/hermes-cli/src/platforms_cli.rs:1315-1322`, `turn_loop.rs:265`, `toolsets.rs:112-114` (+ `git_status`/`fs_list`/`send_message`/`kanban_schedule` Lücke in `TOOLSETS`).
  2. **`pm`-Artifact-Auflösung & Termux-Pools:** `crates/hermes-pm/src/store.rs:48-50`, `crates/hermes-cli/src/pm_cli.rs:10-15, 412-429, 1314-1322`.
  3. **Sprite-Renderer & Pets:** `crates/hermes-cli/src/data_cli.rs:1194-1246`, `crates/hermes-tui/src/` (0 Treffer).
  4. **Nix als Runtime-Updater:** `crates/hermes-gateway/src/updater.rs:390-397`.
  5. **Dynamische Command-Registry:** `platforms_cli.rs:260-282`, `ops_cli.rs:2770-2820`, `rpc_contract.rs:290-306` (3 getrennte statische Tabellen, keine dynamische Plugin-/Config-Registrierung, kein `/api/commands`).
  6. **i18n-Vollparität:** `rpc/dispatch.rs:946-968` (nur 6 Keys), kein REST `/api/i18n`, `hermes-desktop/ui/js/i18n.js` (39 Keys, entkoppelt).
  7. **Plugin-Ökosystem (`disk-cleanup`, `security-guidance`):** Dateien existieren unter `default-state/plugins/`, aber weder Python-Bridge-Hooks noch native Rust-Handler sind im `AgentLoop`/`tool_dispatch` oder Slash-Commands verdrahtet.
  8. **Web-Dashboard:** Kein `/dashboard` oder `/api/dashboard/overview` im Gateway (`gateway_server/mod.rs`), `system_cli.rs:2093-2172` zeigt nur Basis-Reachability.
- **Vermutete Ursache (Vermutung):** Bewusst aufgeschobene Portierungs-Seams aus früheren Meilensteinen; nun vollständig, nicht-destruktiv auszubauen.
- **Reproschritt:** `hermes prompt-size --platform webhook`, `hermes pets show`, `hermes pm update --termux --check`, `updater::run_update` mit Kanal `"nix"`, `GET /api/commands`, `GET /api/i18n/de`, `GET /api/dashboard/overview`.

### A-16 — Reproduzierbarer Test Controller, Evaluation Engine & >3x Testabdeckung
- **Schweregrad:** HOCH
- **Crate/Modul:** `hermes-agent`, `hermes-cli`, `hermes-dev-tools`, `hermes-gateway`, alle 17 Crates
- **Exakter Beleg:** Aktuell `1.519` Tests (`hermes-types`: 6, `hermes-testkit`: 7, `hermes-dev-tools`: 10, `hermes-desktop`: 12, `hermes-installer`: 22, `hermes-skills`: 29, `hermes-auth`: 37, `hermes-tui`: 45, `hermes-providers`: 52, `hermes-state`: 58, `hermes-plugins`: 59, `hermes-pm`: 65, `hermes-platforms`: 111, `hermes-cli`: 118, `hermes-agent`: 155, `hermes-tools`: 326, `hermes-gateway`: 407). Kein `TestController` mit 6 Domänen-Suites (`SOUL`, `AGENTS`, `Security`, `Memory`, `Agent`, `Multi-Agent`) und keine `EvaluationEngine` (Scores, Regressionen, Fehlerberichte, Trendanalyse, Seed-Reproduzierbarkeit).
- **Vermutete Ursache (Vermutung):** Bisher existierte nur das initiale 19-Check-Alignment-Gate (`alignment.rs`), noch keine vollwertige Test-Controller-/Evaluation-Engine-Architektur mit Trendhistorie und 3x-Testtiefe.
- **Reproschritt:** Testanzahl via `#[test]`/`#[tokio::test]`-Scan zählen (`1.519 < 4.560`) und CLI nach `test-controller` prüfen.

### A-17 — Compaction-Trigger, `LoopGuard`-Maskierung & unbegrenztes Shell-Stdout-Buffering
- **Schweregrad:** MITTEL
- **Crate/Modul:** `hermes-agent` (`compression.rs`, `turn_loop.rs`), `hermes-tools` (`lib.rs`)
- **Exakter Beleg:** `compression.rs:411-414`, `turn_loop.rs:1884`, `hermes-tools/src/lib.rs:518-533`.
- **Vermutete Ursache (Vermutung):** Doppelter Schwellenwert-Check in `plan_in_turn_api_compaction` ignoriert `last_prompt_tokens`; `step_had_success` löscht `error_sig` im gemischten Batch; `read_to_end` auf Shell-Pipes hat kein Byte-Cap.
- **Reproschritt:** `plan_in_turn_api_compaction` mit kleinem `chars/4` trotz hohem `last_prompt_tokens`; `exec_shell` mit >2 MiB Stdout.

### A-18 — Symlink-Zyklen & Inkonsistente Pfad-Guardrails (`artifacts`, `git_review`, `curator`)
- **Schweregrad:** MITTEL
- **Crate/Modul:** `hermes-gateway` (`artifacts.rs`, `git_review.rs`), `hermes-skills` (`curator.rs`)
- **Exakter Beleg:** `artifacts.rs:317-343`, `git_review.rs:1411`, `curator.rs:273-286`.
- **Vermutete Ursache (Vermutung):** Fehlende `visited`/`is_symlink()`-Prüfung in `ArtifactsManager::list` & `Curator::prune_archived`; `GuardrailConfig::default()` ignoriert DB-Regeln in `git_review`.
- **Reproschritt:** Symlink-Zyklus in `artifacts/` anlegen und `ArtifactsManager::list` aufrufen.

### A-19 — Split-Brain-Pairing zwischen File-Store und SQLite
- **Schweregrad:** MITTEL
- **Crate/Modul:** `hermes-gateway` (`pairing.rs`), `hermes-platforms` (`lib.rs`)
- **Exakter Beleg:** `crates/hermes-gateway/src/pairing.rs:435-450` vs `crates/hermes-platforms/src/lib.rs:878`.
- **Vermutete Ursache (Vermutung):** `pairing.rs` schreibt Genehmigungen nur in den File-Store, während `is_platform_sender_authorized` nur SQLite abfragt.
- **Reproschritt:** Genehmigung über `/api/pairing/approve` erteilen -> `is_platform_sender_authorized` liefert `false`.

### A-20 — Produktions-`.unwrap()` / `panic!` / `block_in_place`-Risiken
- **Schweregrad:** MITTEL
- **Crate/Modul:** `hermes-pm`, `hermes-tui`, `hermes-gateway` (`oauth_api`, `mcp`)
- **Exakter Beleg:** `hermes-pm/src/{environments.rs:70, downloader.rs:896,904, store.rs:558,741, lock.rs:220, packages.rs:96}`, `hermes-tui/src/state.rs:599,607`, `hermes-gateway/src/{oauth_api.rs:1364, mcp.rs:1126-1128}`.
- **Vermutete Ursache (Vermutung):** Einzelne nicht-defensive `.unwrap()`/`panic!`/Indexierungen und `block_in_place` (panict in `current_thread`-Runtime).
- **Reproschritt:** `McpManager::probe_http` aus `#[tokio::test]` (current_thread) oder `save_and_approve` mit unbekanntem Provider testen.

### A-21 — Cargo-Warnung in `hermes-testkit` (`hermes-cli` ohne lib-Target)
- **Schweregrad:** NIEDRIG
- **Crate/Modul:** `hermes-testkit`
- **Exakter Beleg:** `cargo check --workspace --all-targets`: `warning: hermes-testkit v0.3.2 ignoring invalid dependency 'hermes-cli' which is missing a lib target`.
- **Vermutete Ursache (Vermutung):** `hermes-testkit/Cargo.toml` deklariert `hermes-cli` als Library-Abhängigkeit, obwohl `hermes-cli` nur ein Binary-Crate ist.
- **Reproschritt:** `cargo check --workspace --all-targets` ausführen -> Cargo-Warnung sichtbar.
