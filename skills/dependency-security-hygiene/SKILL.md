---
name: dependency-security-hygiene
description: "Prüft Laufzeitumgebungen, Paket-Abhängigkeiten und vendored Libraries auf aktuelle stabile/LTS-Versionen und bekannte Sicherheitslücken (CVEs/RUSTSECs via OSV.dev, npm audit, pip-audit, dotnet), wägt Konsequenzen ab und fragt vor Updates nach (kein Auto-Patching). Aufruf bei neuen Projekten, Installer-/Dockerfile-Pins, Paket-Updates oder Sicherheits-Audits."
---

# /dependency-security-hygiene

Verbindlicher Leitfaden, um niemals veraltete Versionsnummern aus dem Trainings-Cutoff zu übernehmen und Sicherheitslücken (CVEs / RUSTSECs / GHSAs) frühzeitig zu erkennen — **ohne jemals ungefragt bestehende Abhängigkeiten zu patchen**.

## Regel 1 — Aktuelle Stable-/LTS-Versionen live prüfen

Verlasse dich bei Versionsnummern **nie** allein auf Erinnerung. Prüfe vor dem Pinnen die offizielle Registry:

- **Python:**
  - Aktuelle Stable-Schiene über `https://www.python.org/ftp/python/` oder `winget search Python.Python` prüfen.
  - Bei nativen Paketen (`faster-whisper`, `ctranslate2`, `av`, `torch`, `graphifyy`) vor einem Python-Minor-Bump über `https://pypi.org/pypi/<pkg>/json` prüfen, ob `Requires-Python` und binäre Wheels für die Ziel-Python-Version existieren.
- **Node.js:**
  - Aktives LTS-Release über `https://nodejs.org/dist/index.json` ermitteln (neuester Eintrag mit `lts !== false`).
- **Rust (`Cargo.toml` / `Cargo.lock`):**
  - Neueste nicht-yanked Crate-Version über `https://crates.io/api/v1/crates/<crate>` prüfen (`not v['yanked']`).
- **npm / Frontend / Vendored JS:**
  - `npm view <pkg> version` oder `https://registry.npmjs.org/<pkg>/latest`.
  - Bei vendored Dateien (z. B. `purify.min.js`, `marked.min.js`) immer `dist.integrity` (SHA-512) prüfen, heruntergeladene Datei gegen Hash verifizieren und Syntax-Smoke-Test (`node -e "new (require('vm').Script)(...)"`) ausführen.
- **.NET / NuGet:**
  - `dotnet list package --outdated` und aktuelle LTS-SDK-Schiene prüfen.
- **Docker Base Images:**
  - Nur aktiv unterstützte Stable-/LTS-Tags verwenden (z. B. `rust:1-bookworm`, aktuelle Debian/Alpine/Node-LTS-Tags), keine EOL-Distributionen.

## Regel 2 — Pflicht-CVE- & Advisory-Audit

Nach jeder Lockfile-Änderung, Paket-Installation oder bei Audits den passenden Scan fahren:

- **Rust (`Cargo.lock`) via OSV.dev-Batch-API** (funktioniert ohne extra CLI-Binary):
  ```python
  import re, json, urllib.request
  txt = open("Cargo.lock", encoding="utf-8").read()
  pkgs = [
      (re.search(r'^name = "([^"]+)"', b, re.M).group(1),
       re.search(r'^version = "([^"]+)"', b, re.M).group(1))
      for b in txt.split("[[package]]")[1:]
      if re.search(r'^name = "', b, re.M) and re.search(r'^version = "', b, re.M)
  ]
  for i in range(0, len(pkgs), 200):
      chunk = pkgs[i:i+200]
      body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "crates.io"}, "version": v} for n, v in chunk]}).encode()
      req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body, headers={"Content-Type": "application/json"})
      res = json.load(urllib.request.urlopen(req, timeout=30))["results"]
      for (n, v), item in zip(chunk, res):
          if item.get("vulns"):
              print(n, v, [x["id"] for x in item["vulns"]])
  ```
  (Alternativ `cargo audit`, falls installiert.)
- **Python:** Audit via `pip-audit` oder OSV.dev (`ecosystem: "PyPI"`).
- **Node / JS:** `npm audit` / `pnpm audit`.
- **.NET:** `dotnet list package --vulnerable --include-transitive`.

## Regel 3 — NIEMALS automatisch patchen: Immer hinweisen, abwägen & nachfragen

Bestehende Abhängigkeiten, `Cargo.toml`/`Cargo.lock`, `package.json`, `requirements.txt`, Installer-Pins oder Vendor-Dateien dürfen **NIEMALS ungefragt** gepatcht werden.

Wenn veraltete Versionen oder CVEs gefunden werden, **immer** zuerst dieses 3-Punkte-Schema ausgeben und auf die Entscheidung des Nutzers warten:

1. **Befund (Hinweisen):**
   - Betroffene Pakete mit **Ist-Version → mögliche Zielversion**, **CVE-/RUSTSEC-/GHSA-IDs** und **Schweregrad**.
   - **Echte ausnutzbare CVEs** sauber trennen von reinen `unmaintained`- oder indirekten Upstream-Hinweisen.
2. **Konsequenzen-Abwägung:**
   - **Risiko ohne Update:** Was ist im konkreten Projekt tatsächlich erreichbar/ausnutzbar (z. B. nur Dev/TUI vs. Netz/Parser/Frontend)?
   - **Risiko mit Update:** Drohen Major-Breaking-Changes, API-Anpassungen, fehlende Python-Wheels, Toolchain-/OS-Inkompatibilitäten oder größerer Build-/Test-Aufwand?
3. **Empfehlung & Rückfrage:**
   - Klare Empfehlung (z. B. *„Patch-Updates A+B sind risikofrei, Major-Update C erfordert Code-Anpassungen — soll ich A+B (oder alles) jetzt aktualisieren?“*) und **explizit nachfragen**, bevor Dateien geändert werden.

## Regel 4 — Erst nach Nutzer-Freigabe patchen & verifizieren

1. Nur die vom Nutzer freigegebenen Updates einspielen.
2. **Alle relevanten Tests & Builds** ausführen (`cargo test`, `cargo clippy`, `npm test`, `pytest`, `dotnet test`).
3. Den CVE-Scan **nach** den Upgrades erneut ausführen und einen ehrlichen **Vorher/Nachher-Bericht** liefern (inkl. eventueller verbleibender `unmaintained`/Upstream-Hinweise).
