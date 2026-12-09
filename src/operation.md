# Betrieb & Konfiguration

## Build & Tests

```powershell
cargo check --workspace --all-targets          # 0 Fehler erwartet
cargo clippy --workspace --all-targets -- -D warnings # 0 Warnings (Produktion + Tests)
cargo test --workspace                         # 5.836 literale #[test]-Attribute (0 Makros)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-release-v0.4.0.ps1 # Reproduzierbare 7-Gate-Gesamtprüfung
cargo run -p hermes-dev-tools -- security-report --json reports/verification/security-regression-latest.json --markdown reports/verification/security-regression-latest.md
cargo run -p hermes-dev-tools -- test-controller --verify-repro # 6 Domänen + Reproduzierbarkeit (+ --live)
cargo run -p hermes-dev-tools -- soak --max-turns 120 --profiles 3 --concurrency 3 --restart-every 12
node crates/hermes-desktop/tests/ui_controllers_test.mjs  # Frontend-/UI-, 428-Key-i18n-, CSP-Fuzzing & DOMPurify-Audit
# Gehärtetes Sandbox-Container-Image bauen & aktivieren (ohne Git-Checkout direkt aus dem Binary):
rusty_hermes sandbox build-image --activate               # baut hermes-sandbox:dev (oder --variant minimal) + Offline-Smoke-Test
rusty_hermes sandbox status                               # zeigt aktives Backend, Image & Container-Bereitschaft
rusty_hermes sandbox test                                 # führt gehärteten Offline-RO-Smoke-Test gegen das konfigurierte Image aus
# Vollständiger Release-Orchestrator (Windows Standard+TL inkl. .old-Hot-Swap, Linux Docker Standard+TL+.deb, 7-Gate-Verify, Ed25519-Signatur & cargo clean — Details: docs/BUILD_SCRIPTS.md):
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-all.ps1 -Version patch
# Einzelne Plattform-Builds:
powershell -File .\build.ps1 -Release -Variant Standard  # Windows Standard-Build → .\bin\ + %LOCALAPPDATA%\Rusty_Hermes\bin\
powershell -File .\build-linux.ps1 -Variant Standard     # Linux Standard-Build (.deb + Installer via Docker) → .\bin\linux\
```

## Ports & Endpunkte

| Dienst | Standard | Anmerkung |
|---|---|---|
| Desktop-Host / Gateway-API | `127.0.0.1:8808` | LAN nur Opt-in (`gateway.allow_lan=true` / `HERMES_BIND_HOST`); dynamischer Port-Fallback |
| CLI-Gateway (`rusty_hermes gateway`) | `127.0.0.1:8808` | LAN nur explizit via `--host 0.0.0.0`; gleicher Fallback |
| LM Studio (Inferenz) | `http://127.0.0.1:1234/v1` | via Config `custom.endpoint.url` oder Discovery |
| Ollama (Inferenz) | `http://127.0.0.1:11434/v1` | via Discovery oder `OLLAMA_BASE_URL` |

Status-Check: `GET /api/status` → `{"status":"healthy","backend":"rusty-hermes-core",…}`.

## Umgebungsvariablen (Rust-Kern)

| Variable | Wirkung |
|---|---|
| `RUSTY_HERMES_HOME` | Überschreibt das zentrale Daten-/Installationsverzeichnis |
| `RUSTY_HERMES_PROFILE` | Aktives Profil (isolierte State-DB & Persona-Dateien) |
| `RUSTY_HERMES_NO_BROWSER` | `=1`: Browser-Fenster beim Desktop-Start überspringen |
| `HERMES_GATEWAY_TOKEN` | API-Token für Gateway-Zugriff (unset → ab `v0.3.4` automatische 256-Bit-CSPRNG-Provisionierung + `<state_root>/loopback.token`) |
| `HERMES_REQUIRE_TOKEN_ON_LOOPBACK` | `=1` / Default `gateway.require_loopback_token=true`: Gateway-Auth auch auf `127.0.0.1` (`401` Fail-Closed) |
| `HERMES_SIGNING_KEY` | Pfad zum Ed25519-Signierschlüssel beim Release-Build (`SHA256SUMS.txt.sig`) |
| `HERMES_RELEASE_SIGNING_PUBKEY` | Optionaler Build-/Runtime-Public-Key-Override (Base64 Ed25519, nur via Env) |
| `RUSTY_HERMES_TOOLSET` | Vorausgewähltes Toolset-Profil beim Start (`default`, `safe`, `hermes-webhook`, `full`) |
| `HERMES_PLUGINS_DIR` / `HERMES_SKILLS_DIR` | Verzeichnis-Overrides für Plugins/Skills |
| `HERMES_MODELS_DIR` / `HERMES_WHISPER_PYTHON` | Optionale Pfade für lokale Whisper-Modelle / Python-Venv |
| `HERMES_SOUL_PATH` / `HERMES_MEMORY_PATH` | Explizite Pfade für `SOUL.md` / `MEMORY.md` |
| `GHIDRA_INSTALL_DIR` | Optionaler Installationspfad für Ghidra |
| `HERMES_LEGACY_LM_MONITOR_DIR` | Optionaler Pfad für externen LM-Monitor-Traffic-Import |
| `HERMES_INSTALL_DIR` | Optionaler Override für bestehendes Installationsverzeichnis im Installer |
| `HERMES_ATTACHMENTS_DIR` | Laufzeit-Umgebungsvariable in Sandbox-/Code-Kernel-Prozessen: zeigt schreibgeschützt auf die Chat-Anhänge der aktiven Session (`/attachments` in Docker/Podman/`bwrap`/`wsl_bwrap`, isolierter Host-Pfad unter `<state_root>/attachments/<prof>/<sess>` bei `os`/`execute_code`; wird bei leerem Ordner geleert) |
| `HERMES_SANDBOX_DIR` | Laufzeit-Umgebungsvariable in Sandbox-/Code-Kernel-Prozessen: zeigt schreibbar auf das persistente, isolierte Session-Sandbox-Verzeichnis (`/sandbox` in Docker/Podman/`bwrap`/`wsl_bwrap`, `<state_root>/sandboxes/<prof>/<sess>` bei `os`/`execute_code`) |
| `HERMES_PARENT_SANDBOX_DIR` | Laufzeit-Umgebungsvariable für Subagenten: zeigt schreibgeschützt auf das Sandbox-Verzeichnis der authentischen Eltern-Session (`/parent-sandbox:ro`) |
| `HERMES_SHARED_DIR` | Optionale Laufzeit-Umgebungsvariable bei aktiviertem Sandbox-Immer-Mount (`terminal.sandbox_always_mount_mode = ro\|rw`): zeigt auf `/shared` bzw. den validierten Host-Ordner |
| `HERMES_SECURITY_PROFILE` | Prozessweiter Sicherheitsprofil-Override (`strict` \| `high` \| `paranoid` \| `enterprise` \| `secure`; leerer Wert fällt auf SQLite `security.profile` zurück) |
| `HERMES_SKIP_ALIGNMENT_HOOK` | `1` überspringt im Notfall den lokalen `.githooks/pre-commit` Alignment-Hook |

## 5. Automatisches 7-Säulen-Alignment-Gate & Test Controller (Commit & CI)

- Aktivierung im lokalen Git-Repo: `cargo run -p hermes-dev-tools -- install-hooks .` (setzt `core.hooksPath = .githooks`).
- Manueller Alignment-Lauf (deterministisch / offline): `rusty_hermes alignment` oder `cargo run -p hermes-dev-tools -- alignment --markdown alignment-report.md`.
- Reproduzierbarer 6-Domänen-Test-Controller (`SOUL`, `AGENTS`, `Security`, `Memory`, `Agent`, `Multi-Agent`): `rusty_hermes test-controller run --verify-repro` oder `cargo run -p hermes-dev-tools -- test-controller --verify-repro` (`rusty_hermes test-controller trends` für Verlaufsanalyse).
- Live-LLM-Evaluation & Rule-Compliance-Grading: `rusty_hermes test-controller run --live [--endpoint http://127.0.0.1:1234/v1] [--model <id>]` bzw. `rusty_hermes alignment --live [--model <id>]` (fail-closed bei Provider-/Ladefehlern).
- Langzeit-Soak-/Endurance-Test: `rusty_hermes soak --max-turns 120 --profiles 3 --concurrency 3 --restart-every 12` (parallele Profile, Fault-Injection, SQLite-WAL-Restarts, FTS5- & TurnGate-Leak-Prüfung).
