# TimeLine Skill-Suite — DataContract (V13 & V15)

Verbindlicher Daten-, Schnittstellen- und Änderungsvertrag für alle `timeline-*`-Skills, Hilfsskripte und TimeLine-Artefakte (V13 & V15).

---

## 1. Zentrale Pfad-Konfiguration (`timeline-paths.json`)

- **Speicherort:** `<skills_root>\timeline-paths.json` (UTF-8 ohne BOM, gültiges JSON-Objekt)
- **Schreibregel:** Nur nach expliziter Nutzer-Angabe/-Bestätigung beim ersten Lauf oder auf Nutzer-Anweisung aktualisieren. Niemals unbestätigte Pfade erraten und persistieren.

### Schema (v1)
```json
{
  "msbuild": "string | null (absoluter Pfad zu MSBuild.exe)",
  "versions": {
    "v13": {
      "root": "string (absoluter Pfad zum V13-Projektroot)",
      "report_name": "string (Default: Strukturanalyse13)",
      "prefixes": "string (kommagetrennt, Default: wnd,bus,ds)"
    },
    "v15": {
      "root": "string (absoluter Pfad zum V15-Projektroot)",
      "report_name": "string (Default: Strukturanalyse15)",
      "prefixes": "string (kommagetrennt, Default: wnd,bus,ds)"
    }
  },
  "customers": {
    "<KundenName>": {
      "version": "v13 | v15",
      "custom_path": "string (absoluter Pfad — darf beliebig außerhalb von <root>\\Custom liegen)",
      "deploy_path": "string | null (typisch <custom_path>\\Deploy)",
      "extra_paths": ["string (weitere optionale Kunden-Ordner)"],
      "tl_ini": "string | null (Pfad zur TL.ini)",
      "notes": "string | null"
    }
  }
}
```

---

## 2. Knowledgebase- & Graph-Artefakte

- **Graph-Quelle:** `<root>\graphify-out\graph.json` (+ `GRAPH_REPORT.md`)
  - **Zugriff:** Read-only für Abfragen (`graphify query/path/explain`, `generate_structure_reports.py`). Schreibzugriff **ausschließlich** über `timeline-graph-update` nach Nutzer-Freigabe.
- **CSV-Kataloge (`<root>\<report_name>_Teile\`):**
  - Encoding: UTF-8 (Leser müssen `utf-8-sig` tolerieren), Delimiter: `;`, Listen-Felder: `|`, Zeile 1 = Header.
  - **Kontext-Vertrag:** `Katalog_Funktionen.csv` und `Katalog_Kanten_aggregiert.csv` werden **niemals vollständig** in den Kontext geladen — immer gefiltert über `kb_query.py` oder gezielte Filter.

| Datei (Standard / Altname) | Pflicht-Header |
|---|---|
| `Katalog_Klassen.csv` / `09a_Klassen.csv` | `klasse;elternklassen;interfaces;bereich;degree` |
| `Katalog_Funktionen.csv` / `09b_Funktionen.csv` | `eigentuemer;funktion;bereich;degree` |
| `Katalog_Verbundenheiten.csv` / `09c_Verbundenheiten.csv` | `relation;quelle;ziel;bereich_quelle;bereich_ziel` |
| `Katalog_Kanten_aggregiert.csv` / `09d_Kanten_aggregiert.csv` | `relation;art_quelle;quelle;art_ziel;ziel;anzahl` (`K`=Klasse, `M`=Methode) |

---

## 3. CLI- & Skript-Verträge (strikt read-only gegenüber Quellcode)

Keines der Abfrage-/Prüfskripte darf Quellcode, XAML, Projektdateien oder Datenbanken verändern.

| Skript | Aufgabe | Exit-Codes |
|---|---|---|
| `timeline-graph-update/scripts/kb_query.py` | KB-/Modul-/Tabellen-/Fork-Abfrage (`--v13`/`--v15`, `--module`, `--table`, `--forks`, `--top`, `--status`) | `0` = OK, `1` = Nutzungsfehler, `2` = Pfad fehlt in `timeline-paths.json` |
| `timeline-ui-design/scripts/tl_slice.py` | Outline / Zeilen-Ausschnitt für große `.cs`- & `.xaml`-Dateien (`--filter`, `--lines`) | `0` = OK, `1` = Datei fehlt, `2` = ungültiger Bereich |
| `timeline-ui-design/scripts/check_xaml.py` | Offline-XAML-Check (XML, Uids, Names, Farben, `StringFormat`, `wnd*.cs`) & `--guid [N]` | `0` = fehlerfrei (evtl. Warnungen), `1` = XML-/Uid-/Name-Fehler |
| `struktur-analyse/scripts/generate_structure_reports.py` | Erzeugt ausschließlich `<report_name>.md` + `<report_name>_Teile\*` aus `graph.json` | `0` = OK |

---

## 4. TimeLine-ERP-Schnittstellenvertrag (V13 & V15)

### 4.1 Modul-Auflösungskette
`TLMenu*.xml` (`Shortcut`, `Header`, `Module`) → `TLAppContent.xml` (`<Module ID, XAML, WHO>` → `<WHO ID, DLL, Class>` → `<BO ID, DLL, Class>`) → `wnd*.xaml` + generiertes `wnd*.cs` + `wnd*.xaml.cs` → `bus*.cs` → DataSet (`*.dsd` in V13 / `*.dataset` in V15) → SAP SQL Anywhere.

### 4.2 Schichten- & Transaktionsvertrag

| Aspekt | TimeLine V13 | TimeLine V15 |
|---|---|---|
| Runtime / C# | `.NET Framework 4.6.1`, `LangVersion 5`, `TreatWarningsAsErrors=true` | `.NET Framework 4.8`, `LangVersion 7.3` |
| BO-Konstruktor & Save | `public` parameterlos (`new()`), `int Save()` / `int Retrieve()` | `public virtual void Save()` / `void Retrieve()` |
| WHO-Transaktion & Save | `TransactionCreate = true` setzen; `OnPreSave` → `OnSave` → `OnPostSave` → `Commit` | `TransactionCreate = true` Default; `UseInteractiveLocking = true`; `DataRetrieveTransition` / `DataSaveTransition` |
| Logging | `LoggerSink.PushMessage(this, l.Translate(...), Severity.*)` | `Log.Info/Warn/Error/Success/Debug(...)` |
| Datenbank & Migration | SAP SQL Anywhere, Protec-DB + `DBRepository.xml`, `*.dsd` | SAP SQL Anywhere, `Sql\<nr>.sql` (`$START ... $ENDE`), `*.dataset` |
| UI-Eingabeformat | `BindingFormat` (`Date` für `+12M`, `Quantity`, `Price`, …), nie `StringFormat` | `BindingFormat` (`Date` für `+12M`, `Quantity`, `Price`, …), nie `StringFormat` |

### 4.3 RowState-Vertrag (DataSets)
- `NewRow → Werte setzen → AddRow` ergibt `RowState.New` (**wird bei `Save()` ignoriert**).
- `NewRow → AddRow → Werte setzen` ergibt `RowState.EditingNew` (**wird als `INSERT` gespeichert**).
- Tabellenreihenfolge im DataSet-Editor = `INSERT`-Reihenfolge; `DELETE` erfolgt exakt rückwärts.

---

## 5. Änderungs-, Vererbungs- & Freigabevertrag (bindend)

1. **Keine Änderung ohne Anweisung oder Rückfrage:** Nichts ungefragt editieren, formatieren, aufräumen oder „nebenbei“ fixen.
2. **Minimal Changes:** Jede beauftragte Änderung bleibt streng auf den minimal nötigen Scope beschränkt; bestehende Einrückung und Zeilenenden (`CRLF`/`LF`) unverändert lassen.
3. **Standard vs. Custom:** Im `Custom`-Modus bleibt `Source\` strikt read-only.
4. **Vererbungs-Schutz:** Nichts direkt ändern, wovon irgendwo geerbt wird (`Davon erben:` > 0) — stattdessen ableiten und per `override` erweitern (direkte Basis-Änderung nur nach Freigabe-Gate).
5. **Minimal-Dependencies:** Keine neuen Fremd-Packages, DLLs oder Tools ohne zwingenden Grund und vorherige Nutzer-Freigabe.
6. **Bug- & Konflikt-Meldepflicht:** Mögliche Bugs, Konflikte, Architekturentscheidungen oder Installationen sauber beschreiben (Ort, Ursache, Auswirkung) und per Rückfrage (**Optionen inkl. Empfehlung + Freitext**) abstimmen.
