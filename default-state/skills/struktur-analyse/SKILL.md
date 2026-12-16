---
name: struktur-analyse
tags: [graphify, strukturanalyse, strukturbericht, knowledge-graph]
description: "Erzeugt aus einem bestehenden graphify-Knowledge-Graph (graphify-out/graph.json) eine maschinenlesbare Strukturanalyse (Strukturanalyse.md, Teilberichte, Fork-/Vererbungsbericht, CSV-Kataloge). NUR verwenden, wenn graphify-out/graph.json existiert oder ausdrücklich eine Strukturanalyse/Projektstruktur aus dem Graph angefragt wird (NICHT für allgemeine Code-Audits oder Änderungspläne!)."
---

# /struktur-analyse

Erstellt aus dem graphify-Graph eines Projekts die vollständige Strukturdokumentation —
maschinenlesbar für Sprachmodelle (klare Leseregeln, CSV-Appendices):

```
<pfad>\Strukturanalyse.md                        <- Hauptreport (Methodik, Schichten, God Nodes, Kopplung, Signale)
<pfad>\Strukturanalyse_Teile\01_<Bereich>.md ... <- Teilberichte pro Top-Bereich
<pfad>\Strukturanalyse_Teile\Forkmuster_Vererbung.md  <- Fork-/Duplikat- & Vererbungsanalyse (alle erkannten Präfixe)
<pfad>\Strukturanalyse_Teile\Katalog_Klassen.csv      <- ALLE Klassen (Eltern, Interfaces, Bereich, Degree)
<pfad>\Strukturanalyse_Teile\Katalog_Funktionen.csv   <- ALLE Funktionen (Eigentümer, Bereich, Degree)
<pfad>\Strukturanalyse_Teile\Katalog_Verbundenheiten.csv <- alle inherits- + implements-Kanten
<pfad>\Strukturanalyse_Teile\Katalog_Kanten_aggregiert.csv <- calls/references als aggregierte Paare
```

## Workflow (in dieser Reihenfolge, nichts überspringen)

### Schritt 1 — Pfad erfragen & Status prüfen (read-only)

- Wurde beim Aufruf ein Pfad mitgegeben -> diesen verwenden.
- Sonst: `clarify` mit Freitext-Frage: "Welchen Projektordner soll analysiert werden?"
  (bekannte Projekte aus dem Verlauf als Beispiel nennen, z. B. `D:\TL\tl\13.0`).
- Danach read-only prüfen und dem Nutzer berichten:
  - Ordner existiert? Grobe Größe (Top-Level + Hauptunterverzeichnisse zählen; bei sehr großen Projekten NICHT rekursiv alles).
  - `<pfad>\graphify-out\graph.json`: vorhanden? Größe + Datum.
  - `<pfad>\Strukturanalyse.md` (bzw. der gewählte `--name`): existiert bereits? -> wird in Schritt 4 **überschrieben** — dem Nutzer vorher sagen!

### Schritt 2 — Scan-Modus erfragen (diese Antwort ist die Approvations-Gate für jeden state-changing graphify-Lauf)

`clarify` mit je nach Befund aus Schritt 1 passenden Optionen (erste Option = Empfehlung):

| Befund | Optionen |
|---|---|
| Graph fehlt komplett | "Vollständiger Neuscan (`graphify <pfad>`)" / "Abbrechen" |
| Graph vorhanden, aktuell (mtime ~ neueste Quelldatei) | **"Bestehenden Graph nutzen (kein Lauf, am schnellsten)"** / "Inkrementell aktualisieren (`graphify --update <pfad>`)" / "Vollständiger Neuscan" |
| Graph vorhanden, aber veraltet (Quelldateien neuer als graph.json) | **"Inkrementell aktualisieren"** / "Bestand nutzen trotz Alterung" / "Neuscan" |
| Graph vorhanden, aber ohne Communities/Report (`GRAPH_REPORT.md` fehlt oder `no_cluster`) | **"Nur neu clustern (`graphify cluster-only <pfad> --no-viz)`)"** / "Inkrementell + Clustering" |

### Schritt 3 — graphify ausführen (nur wenn in Schritt 2 ein Lauf gewählt wurde)

- graphify muss im PATH sein (z. B. via `pip`/`conda` im aktiven Python-Environment, typisch `<env>\Scripts\graphify.exe` unter Windows bzw. `graphify` unter Linux/macOS).
- **Große Projekte (> ~10.000 Dateien):** `terminal_exec` mit `background=true`, dann `process_manage action=wait/poll`.
- ⚠️ **PowerShell-Falle:** Der Lauf beendet sich oft mit Exit-Code 1, weil PowerShell die stderr-Warnung
  `[graphify label] no LLM backend configured; keeping Community N placeholders` als `NativeCommandError` markiert.
  Das ist **harmlos** (nur fehlende semantische Community-Namen). Erfolg = Zeile im Log:
  `Done - N communities` bzw. `graph.json updated`. Nach dem Lauf `process_manage action=log` prüfen, nicht den Exit-Code.

### Schritt 4 — Berichte generieren

```powershell
python <skill_dir>\scripts\generate_structure_reports.py "<pfad>\graphify-out\graph.json" "<pfad>" --note "Scan-Modus: ..."
```

Optionen:
- `--name NAME` — Report-Basisname (Default `Strukturanalyse`; z. B. `Strukturanalyse13`).
- `--prefixes wnd,bus,ds` — Klassen-Präfixe für die Fork-/Vererbungsanalyse (leer = Auto-Erkennung der häufigsten Präfixe unter duplizierten Klassennamen).
- `--top N` — Top-N Listen im Hauptreport (Default 30).
- `--areas N` — Anzahl Teilberichte pro Bereich (Default 6).

Das Skript ist read-only gegenüber dem Projektcode; es schreibt **nur** die Report-Dateien nach `<pfad>` bzw. `<pfad>\<name>_Teile\`.
Bei sehr großen Graphen (> ~500 MB JSON) ggf. mit `background=true` ausführen (Laden + Generierung kann > 60 s dauern).

### Schritt 5 — Zusammenfassung im Chat (deutsch, kompakt)

1. Datenbasis: Nodes/Kanten/Communities + der gelaufene Scan-Modus.
2. Top-God-Nodes (Klassen & Funktionen) mit Bereich.
3. Stärkste Kopplung zwischen Bereichen.
4. Wichtigste Fork-/Duplikat-Muster.
5. Dateiliste aller erzeugten Reports mit Größen.

## Hinweise

- **Kein LLM-Backend nötig:** Clustering + alle Berichte laufen rein lokal/AST-basiert; Community-Namen bleiben Platzhalter ("Community N"), das ist unkritisch.
- **Bestehende Teilberichte** aus früheren manuellen Läufen (z. B. `01_Framework_Core.md`) bleiben unangetastet — die auto-generierten Dateien haben andere Namen (`01_<Bereich>.md`, `Katalog_*.csv`). Nur `<name>.md` wird überschrieben (vorher ankündigen).
- **CSV-Schema:** Semikolon-getrennt, erste Zeile Header. `Katalog_Verbundenheiten.csv`: `relation;quelle;ziel;bereich_quelle;bereich_ziel`. `Katalog_Kanten_aggregiert.csv`: `relation;art_quelle;quelle;art_ziel;ziel;anzahl` (K=Klasse, M=Methode).
- **Präfix-Match** in Forkmuster_Vererbung.md ist case-insensitiv (`bus` trifft auch `Bus*`).
