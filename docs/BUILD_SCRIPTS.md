# Rainbow Hermes — Build-, Verifikations- & Release-Skripte

> **Single Source of Truth** für alle Build-, Versionierungs-, Signierungs-, Linux-Docker- und Release-Skripte in `C:\AI\Hermes_rust`.
> Standard-Workflow: **Immer `Both` (Standard + TL), inklusive Linux-Docker-Build, 7-Gate-Verifikation, Ed25519-Signierung und abschließendem `cargo clean`.**

---

## 1. Schnellstart (Standard-Release)

```powershell
# Trockenlauf (prüft Version, Pfade und Bump ohne Änderungen)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-all.ps1 -Version patch -DryRun

# Vollständiges Release (Standard-Defaults: -Variant Both, Linux-Docker mit Auto-Start,
# 7-Gate-Verify, Ed25519-Signierung nach C:\AI\Hermes_releases\vX.Y.Z\, cargo clean am Ende)
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-all.ps1 -Version patch
```

Danach (bewusst **kein** Auto-Push in `build-all.ps1`):

```powershell
git status
git add -u
git commit -m "Release v0.5.X: ..."
git tag -a v0.5.X -m "Release v0.5.X"
git push origin main v0.5.X
# Hinweis: Falls der Pre-Commit-Hook `target/` neu befüllt hat, danach nochmals:
cargo clean
```

---

## 2. End-to-End-Pipeline

```mermaid
flowchart LR
    A["1. bump-version.ps1<br/>Cargo.toml + tauri.conf.json<br/>+ Cargo.lock + CHANGELOG.md"] --> B["2. Stale-EXE-Schutz<br/>entfernt alte release EXEs"]
    B --> C["3. build.ps1<br/>Windows Release Both<br/>Payload-Snapshot + AppData"]
    C --> D["4. build-linux.ps1<br/>Docker Auto-Start +<br/>build-linux-inner.sh (Both + .deb)"]
    D --> E["5. verify-release-v0.4.0.ps1<br/>7 Gates (Clippy, UI, Security,<br/>RedTeam, Soak, Workspace Tests)"]
    E --> F["6. Publish & Sign<br/>C:\\AI\\Hermes_releases\\vX.Y.Z\\<br/>SHA256SUMS.txt + .sig (Ed25519)"]
    F --> G["7. cargo clean<br/>target/ freigeben"]
```

---

## 3. Skript-Übersicht

| Skript | Aufgabe | Typischer Aufruf |
|---|---|---|
| `scripts/build-all.ps1` | **Master-Orchestrator** über alle Build-, Verify-, Publish-, Sign- & Clean-Schritte | `.\scripts\build-all.ps1 -Version patch` |
| `scripts/bump-version.ps1` | Synchronisiert `[workspace.package].version` in `Cargo.toml`, `tauri.conf.json`, `Cargo.lock` & `CHANGELOG.md` | `.\scripts\bump-version.ps1 patch [-DryRun]` |
| `build.ps1` | Windows-Release-Build (`x86_64-pc-windows-gnu`), deterministischer Payload-Snapshot, Deploy nach `bin\` + `%LOCALAPPDATA%\Rusty_Hermes\bin` | `.\build.ps1 -Release -Variant Both` |
| `build-linux.ps1` | Host-Wrapper für den reproduzierbaren Docker-Linux-Build (`x86_64-unknown-linux-gnu`) + Ed25519-Signierung von `bin\linux\SHA256SUMS.txt` | `.\build-linux.ps1 -Variant Both` |
| `scripts/build-linux-inner.sh` | Läuft **im Docker-Container**: kompiliert Linux-Binaries, Standard-/TL-Installer, `.deb`-Pakete und führt automatische Linux-Smoke-Tests aus | *(automatisch via `build-linux.ps1`)* |
| `Dockerfile.linux-build` | Definiert das Builder-Image `rusty-hermes-linux-builder:latest` (`rust:1-bookworm` + WebKitGTK/GTK3/OpenSSL/dpkg-dev) | *(automatisch via `build-linux.ps1`)* |
| `Dockerfile.sandbox` | Eingebettetes, gehärtetes Alpine-Sandbox-Image (`hermes-sandbox:dev` & `minimal`) für Docker/Podman-Ausführung | `rusty_hermes sandbox build-image --activate` |
| `scripts/verify-release-v0.4.0.ps1` | Reproduzierbares 7-Gate-Qualitäts- & Security-Gate vor dem Publish | `.\scripts\verify-release-v0.4.0.ps1` |
| `scripts/bundle-offline-mcps.mjs` | Bündelt optionale Offline-MCP-Server (`filesystem`, `memory`, …) in `default-state/optional-mcps/bundled/` | `node .\scripts\bundle-offline-mcps.mjs` |
| `bin\hermes-dev-tools.exe` | Native Rust-Audit-, Alignment-, Soak-, Test-Controller- & Ed25519-Signatur-CLI | `.\bin\hermes-dev-tools.exe --help` |

---

## 4. Parameter-Referenz

### 4.1 `scripts/build-all.ps1` (Master-Orchestrator)

| Parameter | Standard | Bedeutung |
|---|---|---|
| `-Version` | `"Skip"` | `patch` \| `minor` \| `major` \| `X.Y.Z` \| `Skip` (ohne Bump weiterbauen) |
| `-Variant` | **`"Both"`** | `Standard` (ohne Timeline-Skills), `TL` (mit Timeline-Skills) oder `Both` (beide Installer) |
| `-SkipLinux` | `$false` | Überspringt den Docker-Linux-Build (nur Windows) |
| `-SkipVerify` | `$false` | Schnell-Verify (nur `cargo clippy -D warnings` + `ui_controllers_test.mjs`) statt aller 7 Gates |
| `-NoSign` | `$false` | Deaktiviert die Ed25519-Signierung explizit (Standard ist **Fail-Closed**: bricht ab, wenn der Key fehlt) |
| `-NoClean` | `$false` | Überspringt das standardmäßige `cargo clean` am Ende (`-CleanAfter` wird zur Kompatibilität weiter akzeptiert) |
| `-DryRun` | `$false` | Zeigt die komplette Planung und den Ziel-Version-Bump an, ohne Dateien zu ändern |
| `-ReleaseRoot` | `"C:\AI\Hermes_releases"` | Ziel-Stammverzeichnis für `v<VER>\{windows,linux}` |
| `-SigningKeyPath` | `""` | Expliziter Pfad zum Ed25519-Private-Key (Fallback: `$env:HERMES_SIGNING_KEY` → `<ReleaseRoot>\.signing\ed25519-release.key`) |

**Eingebaute Schutzmechanismen:**
1. **Signing-Preflight (Fail-Closed):** Prüft vor dem ersten Kompilier-Schritt, ob der Ed25519-Key lesbar ist, damit kein mehrminütiger Build am Ende wegen fehlendem Key scheitert.
2. **Stale-EXE-Schutz:** Entfernt `target\x86_64-pc-windows-gnu\release\{hermes-desktop,hermes-cli,hermes-installer}.exe` vor `build.ps1`, damit nach einem Versions-Bump niemals veraltete Binaries in den Payload-Snapshot wandern.
3. **Docker-Desktop-Auto-Start:** Ist der Docker-Daemon inaktiv, startet `build-all.ps1` ihn automatisch über `docker desktop start` (Fallback: `Docker Desktop.exe`, bis zu 120 s Wartezeit).

### 4.2 `build.ps1` (Windows-Build & lokaler Deploy)

- **Target:** `x86_64-pc-windows-gnu` (ergänzt automatisch `%USERPROFILE%\.cargo\bin`, `C:\msys64\mingw64\bin`, `C:\msys64\usr\bin` im `PATH`).
- **Deterministischer Payload-Snapshot (`WP-9.1` & `WP-9.4`):** Da `hermes-installer` per `include_bytes!` einbettet, kopiert `build.ps1` `hermes-desktop.exe` und `hermes-cli.exe` zunächst in `crates\hermes-installer\payload\`, baut den Workspace und zieht nach dem Lauf via SHA-256-Post-Sync nach, falls sich ein Binary geändert hat.
- **Lokale Deploy-Ziele:**
  - Projektordner: `C:\AI\Hermes_rust\bin\` (`rusty-hermes-desktop.exe`, `hermes-desktop.exe`, `rusty_hermes.exe`, `hermes-cli.exe`, `hermes-installer.exe`, `hermes-uninstaller.exe`, `hermes-remote-agent.exe`, `hermes-dev-tools.exe`, `WebView2Loader.dll`, `hermes-installer-v<VER>.exe`, bei `Both`/`TL` zusätzlich `hermes-installer-v<VER>-TL.exe`).
  - AppData-Deploy: `%LOCALAPPDATA%\Rusty_Hermes\bin\` (inkl. transaktionalem **`.old`-Hot-Swap** über `Copy-WithHotSwap` bei laufender `hermes-desktop.exe` + automatischer Bereinigung alter `*.old`-Dateien + Synchronisation von `DisplayVersion` in der Windows-Uninstall-Registry).
  - Entfernt Altlasten wie `hermes.exe` (vermeidet PATH-Kollisionen mit anderen CLI-Tools).

### 4.3 `build-linux.ps1` & `scripts/build-linux-inner.sh` (Docker-Linux-Build)

- Nutzt persistente Docker-Volumes für schnelle Folge-Builds:
  - `hermes-linux-cargo-registry` → `/usr/local/cargo/registry`
  - `hermes-linux-target` → `/target-linux`
- Mountet das lokale TL-Verzeichnis schreibgeschützt nach `/local-tl:ro`, falls vorhanden.
- Erzeugt unter `bin\linux\`:
  - `hermes-installer-linux-x86_64-v<VER>` (Standard) + `hermes-installer-linux-x86_64-v<VER>-TL` (TL)
  - `rusty-hermes_<VER>_amd64.deb` (Standard) + `rusty-hermes_<VER>-TL_amd64.deb` (TL)
  - Einzelbinaries (`hermes-desktop`, `hermes-cli`, `rusty_hermes`) + `SHA256SUMS.txt` (+ `.sig`).
- Führt für **beide** Varianten (`Standard` & `TL`) automatische **Smoke-Tests** im Container aus (`--version`, komplette Test-Installation nach `/tmp`, Prüfung von Binaries, `hermes.db`, `SOUL.md`, `AGENTS.md`, Skills, `.desktop`-Datei, Offline-MCPs sowie Abwesenheit bzw. Vorhandensein der `timeline-*`-Skills).

### 4.4 `scripts/verify-release-v0.4.0.ps1` (7-Gate-Verifikation)

1. **Gate 1:** `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings` (`0` Warnungen Pflicht).
2. **Gate 2:** `node crates/hermes-desktop/tests/ui_controllers_test.mjs` (CSP, `0` Inline-`on*=`, `0` `alert()`/`confirm()`, DOMPurify, UI-Controller).
3. **Gate 3:** `hermes-dev-tools security-report` → aktualisiert `reports/verification/security-regression-latest.{json,md}` (exakte literale Testzahl, `0` Makros, `unsafe`-Inventar, `AGENTS.md`-Limit, Line-Endings).
4. **Gate 4:** `hermes-agent` Security-/Reliability-Suites (`memory_and_multiagent_reliability_suite`, `security_fuzz_differential_redteam_suite`, `adversarial_redteam_suite`, `alignment_gate`, `soak_endurance_suite`).
5. **Gate 5:** `hermes-gateway` `critical_boundaries_audit` & `hermes-tools` `windows_sandbox_and_security_matrix`.
6. **Gate 6:** `hermes-dev-tools test-controller --verify-repro` & 120-Turn-Multi-Profile-Soak (`--profiles 3 --concurrency 3 --restart-every 12`).
7. **Gate 7:** `cargo test --workspace --target x86_64-pc-windows-gnu --no-fail-fast`.

Optionale Flags: `-IncludeOptionalCoverage` (`cargo-llvm-cov`), `-IncludeOptionalMutants` (`cargo-mutants`).

---

## 5. Build-Varianten (`Standard`, `TL`, `Both`)

| Variante | Inhalt | Voraussetzung |
|---|---|---|
| `Standard` | Öffentliche Rainbow-Hermes-Version **ohne** kundenspezifische `timeline-*`-Skills | Keine zusätzlichen Ordner nötig |
| `TL` | Enthält zusätzlich Timeline-Skills (`HERMES_BUILD_VARIANT=tl`, `HERMES_TL_DIR`) | `.\local-tl\` oder `..\Hermes_releases\local-tl\` (`skills/` oder `default-state-skills/`) |
| `Both` *(Default)* | Baut erst `Standard` komplett, danach zusätzlich den `TL`-Installer (+ TL-`.deb` unter Linux) | Wie `TL` |

---

## 6. Ed25519-Signierung & Verifikation

- **Standard-Schlüsselpfad:** `C:\AI\Hermes_releases\.signing\ed25519-release.key` (Private Key, PKCS#8 Base64) und `ed25519-release.pub` (32-Byte Public Key Base64).
- **Neues Schlüsselpaar erzeugen** *(nur bei erstmaliger Einrichtung / Rotation)*:
  ```powershell
  .\bin\hermes-dev-tools.exe sign-keygen --out-dir C:\AI\Hermes_releases\.signing
  ```
- **Manuell signieren:**
  ```powershell
  .\bin\hermes-dev-tools.exe sign-file --key C:\AI\Hermes_releases\.signing\ed25519-release.key --file C:\AI\Hermes_releases\v0.5.12\windows\SHA256SUMS.txt
  ```
- **Release-Verzeichnisstruktur nach erfolgreichem Lauf:**
  ```text
  C:\AI\Hermes_releases\v<VER>\
  ├── windows\
  │   ├── hermes-installer-v<VER>.exe
  │   ├── hermes-installer-v<VER>-TL.exe
  │   ├── SHA256SUMS.txt          (UTF-8 ohne BOM, LF)
  │   └── SHA256SUMS.txt.sig      (Ed25519-Signatur Base64)
  └── linux\
      ├── hermes-installer-linux-x86_64-v<VER>
      ├── hermes-installer-linux-x86_64-v<VER>-TL
      ├── rusty-hermes_<VER>_amd64.deb
      ├── rusty-hermes_<VER>-TL_amd64.deb
      ├── SHA256SUMS.txt
      └── SHA256SUMS.txt.sig
  ```

---

## 7. Häufige Stolpersteine & Lösungen

- **Laufende `hermes-desktop.exe` beim lokalen Deploy (`[OK][HotSwap]`):**
  Seit `v0.5.0` benennt `build.ps1` gesperrte Binaries unter `%LOCALAPPDATA%\Rusty_Hermes\bin\` automatisch nach `*.old` um, legt die frische Version ab und aktualisiert `DisplayVersion` in *Apps & Features*. Ein einfacher Neustart der Desktop-App aktiviert sofort den neuen Stand; alte `*.old`-Dateien werden beim nächsten Build automatisch entfernt. Nur bei gesperrten DLLs (z. B. `WebView2Loader.dll`) erscheint ggf. `[BUSY]`.
- **Docker-Daemon beim Linux-Build nicht aktiv:**
  `build-all.ps1` führt automatisch `docker desktop start` aus. Falls Docker Desktop dennoch nicht hochkommt, manuell `docker desktop start` prüfen oder explizit `-SkipLinux` übergeben.
- **Speicherplatz nach `git commit` trotz `cargo clean`:**
  Der aktive Pre-Commit-Hook (`.githooks/pre-commit`, `[hermes-alignment]`) führt bei jedem Commit Cargo-Tests aus und legt dabei `target/` (ca. 5 GiB) erneut an. Nach dem abschließenden Release-Commit/Push daher nochmals `cargo clean` ausführen.
- **CHANGELOG-Platzhalter vermeiden:**
  `bump-version.ps1` fügt nur dann einen leeren `## [X.Y.Z]`-Stub in `CHANGELOG.md` ein, wenn der Abschnitt noch nicht existiert. Wenn du den Abschnitt vor `build-all.ps1` bereits pflegst, bleibt dein fertiger Changelog unverändert erhalten.
