# Betrieb & Konfiguration

## Build & Tests

```powershell
cargo check --workspace --all-targets   # 0 Fehler erwartet
cargo clippy --workspace -- -D warnings # 0 Warnings erwartet
cargo test --workspace                  # vollständige Rust-Testsuite (alle 17 Crates)
node crates/hermes-desktop/tests/ui_controllers_test.mjs  # 32 Frontend-/UI-Tests
powershell -File .\build.ps1            # Windows Release-Build → .\bin\ + %LOCALAPPDATA%\rusty-hermes\bin\
powershell -File .\build-linux.ps1      # Linux Release-Build (.deb + Binaries via Docker) → .\bin\linux\
```

## Ports & Endpunkte

| Dienst | Standard | Anmerkung |
|---|---|---|
| Desktop-Host / Gateway-API | `0.0.0.0:8808` | dynamischer Port-Fallback, wenn belegt |
| CLI-Gateway (`hermes gateway`) | `127.0.0.1:8808` | LAN nur explizit via `--host 0.0.0.0`; gleicher Fallback |
| LM Studio (Inferenz) | `http://127.0.0.1:1234/v1` | via Config `custom.endpoint.url` oder Discovery |
| Ollama (Inferenz) | `http://127.0.0.1:11434/v1` | via Discovery oder `OLLAMA_BASE_URL` |

Status-Check: `GET /api/status` → `{"status":"healthy","backend":"rusty-hermes-core",…}`.

## Umgebungsvariablen (Rust-Kern)

| Variable | Wirkung |
|---|---|
| `RUSTY_HERMES_HOME` | Überschreibt das zentrale Daten-/Installationsverzeichnis |
| `RUSTY_HERMES_PROFILE` | Aktives Profil (isolierte State-DB & Persona-Dateien) |
| `RUSTY_HERMES_NO_BROWSER` | `=1`: Browser-Fenster beim Desktop-Start überspringen |
| `HERMES_GATEWAY_TOKEN` | API-Token für LAN/Remote-Zugriff (unset → Auto-Generierung bei Non-Loopback-Bind) |
| `HERMES_PLUGINS_DIR` / `HERMES_SKILLS_DIR` | Verzeichnis-Overrides für Plugins/Skills |
| `HERMES_MODELS_DIR` / `HERMES_WHISPER_PYTHON` | Optionale Pfade für lokale Whisper-Modelle / Python-Venv |
| `HERMES_SOUL_PATH` / `HERMES_MEMORY_PATH` | Explizite Pfade für `SOUL.md` / `MEMORY.md` |
| `GHIDRA_INSTALL_DIR` | Optionaler Installationspfad für Ghidra |
| `HERMES_LEGACY_LM_MONITOR_DIR` | Optionaler Pfad für externen LM-Monitor-Traffic-Import |
