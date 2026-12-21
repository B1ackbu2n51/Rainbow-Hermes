---
name: weather-visualizer
description: >
  Baut bei jeder Wetteranfrage (heute/morgen/7 Tage, beliebiger Ort) automatisch eine interaktive
  HTML-Visualisierung und öffnet sie im Preview-Fenster. Auslöser: "wie wird das wetter", "wetter morgen",
  "wetter in <Ort>", "weather forecast", "Regen/Wind/Schnee für <Ort>", "Wetter visualisieren/anzeigen".
  Immer wenn der Nutzer Wetter für einen Ort wissen will, NICHT nur Text antworten – immer die
  interaktive HTML bauen (Template: template.html im Skill-Ordner).
---

# Weather Visualizer — Interaktive Wetter-Dashboards

Bei jeder Wetteranfrage wird eine **interaktive, selbstständige HTML-Seite** gebaut, im
Preview-Fenster geöffnet (`desktop_preview`) und per `::preview{file="..."}` direkt im Chat
eingebettet. Niemals nur Textantworten ohne Visualisierung.

**WICHTIG FÜR SPEED & KONTEXT:**
- Datenabruf, Berechnung und HTML-Befüllung in **einem einzigen** `execute_code`-Lauf in Python erledigen (bei mehreren Orten alle Orte in derselben Schleife bauen).
- **`template.html` NICHT per `fs_read` einlesen** — alle Marker, HTML-Klassen und IDs stehen vollständig unten!
- **Kätzchen-Mascot: NUR LADEN, nie neu generieren!** Das fertige Asset `cat-widget.js` (im Skill-Ordner) wird im Python-Skript eingelesen und vor `</body>` injiziert. Der Generator (`cat-generator.mjs`) läuft nur bei bewusster Modell-/Designänderung — dann: `node cat-generator.mjs`.
- Keine rohen Multi-KB-JSONs per `web_extract` laden und nicht bei `web_search` hängen bleiben.

## Workflow (3 schnelle Schritte)

### Schritt 1 & 2: Daten holen & `template.html` in Python (`execute_code`) befüllen
Nutze `urllib.request` in Python gegen Open-Meteo (kostenlos, ohne API-Key, DWD-ICON/ECMWF):
1. **Geocoding:** `https://geocoding-api.open-meteo.com/v1/search?name=<Ort>&count=1&language=de&format=json` → `latitude`, `longitude`, `timezone`.
2. **Vorhersage (7 Tage stündlich + täglich + aktuell):**
   `https://api.open-meteo.com/v1/forecast?latitude=...&longitude=...&hourly=temperature_2m,precipitation_probability,precipitation,wind_speed_10m,wind_direction_10m,wind_gusts_10m,weather_code,surface_pressure&daily=temperature_2m_max,temperature_2m_min,precipitation_sum,wind_gusts_10m_max,weather_code&current=temperature_2m,surface_pressure,weather_code&forecast_days=7&timezone=auto`
3. **Zieltag wählen:** Bei „heute“ → Tagesindex `0` (`hourly[0:24]`, `daily[0]`); bei „morgen“ → Tagesindex `1` (`hourly[24:48]`, `daily[1]`). **`HOURS` enthält immer genau 24 Einträge (`0..24`)** für den Zieltag (niemals 168h über 7 Tage in `HOURS` stopfen!).
4. **Template direkt in Python kopieren & Marker ersetzen** (Quelle: `<skill_dir>/template.html` im Ordner dieses Skills, Ziel: `output_dir = os.environ.get("HERMES_SANDBOX_DIR") or tempfile.gettempdir()`, Datei: `wetter-<ort-slug>.html` — wenn `HERMES_SANDBOX_DIR` gesetzt ist, passt der virtuelle Pfad `/sandbox/wetter-<ort-slug>.html` exakt zu `desktop_preview` und `::preview`!):
   - `<title>__TITLE__</title>`, `<h1>__H1__</h1>`
   - Datenblöcke per Regex zwischen den Kommentarmarkern ersetzen (genau doppelter Unterstrich `__`, z. B. `re.sub(r'/\*__DATA_HOURS_START__\*/.*?/\*__DATA_HOURS_END__\*/', '\n' + hours_js + '\n', html, flags=re.S)`):
     - `/*__DATA_HOURS_START__*/` … `/*__DATA_HOURS_END__*/` → `const HOURS=[{h,t,risk,p,w,d,dir}, ...];` (genau 24 Stunden `h:0..23`, `dir` aus Grad via 8er-Kompass, `d` über WMO-Code-Dict)
     - `/*__DATA_DAYS_START__*/` … `/*__DATA_DAYS_END__*/` → `const DAYS=[{dow,date,tmax,tmin,p,note,flag?}, ...];`
     - `/*__HERO_START__*/` … `/*__HERO_END__*/` → `const HERO=[["🌡️","... °C","Temperatur (H/T)"],["☔","... %","Regenrisiko"],["💧","... l/m²","Niederschlag"],["💨","... km/h","Böen max."],["⏱️","... hPa","Luftdruck"]];`
   - **Exakte HTML-Marker im Template (kein `fs_read` nötig):**
     - **Warnbanner:** `<div class="warn-banner" id="warnBanner" onclick="this.classList.toggle('open')">` mit `<span class="wb-when">⚠️ <b>AMTLICHE WARNUNG</b> – ...</span>` und `<span class="wb-detail">...</span>`. Ohne Warnung auf `class="warn-banner ok"` stellen und den gesamten Inhalt von `<span class="wb-when">...</span>` auf `✅ <b>KEINE WARNUNG</b> – Keine amtlichen Wetterwarnungen aktiv.` ersetzen (so bleibt niemals ein altes `⚠️ AMTLICHE WARNUNG` vor `✅ KEINE WARNUNG` stehen!).
     - **Tab-Name & Start-Tab:** Die Tab-Buttons haben feste IDs `id="tab-btn-morgen"`, `id="tab-btn-woche"`, `id="tab-btn-tipps"`. Bei „heute“: `tab-btn-morgen` Text → `📅 Heute (stündlich)` und `<h2>Heute im Detail – stündlich</h2>`. Bei expliziten „7 Tage / Woche“-Anfragen: `class="active"` von `#tab-btn-morgen`/`#tab-morgen` entfernen und auf `#tab-btn-woche`/`#tab-woche` setzen.
     - **Untertitel:** Direkt nach `<!-- __SUB_MORGEN__ -->` und `<!-- __SUB_WOCHE__ -->` steht jeweils `<div class="sub">...</div>`.
     - **Tipps:** Direkt nach `<!-- __TIPS__ -->` steht `<ul class="tips">...</ul>` mit 5 `<li>`-Punkten (`<li class="warn">` für kritischen Tipp 1).
     - **Footer:** `Datenstand: Quelle + Modell eintragen` ersetzen.
   - **Kätzchen-Mascot injizieren (statisches Asset):** `cat-widget.js` aus dem Skill-Ordner einlesen und vor `</body>` als `<script>{inhalt}</script>` einbauen. Das Widget ist eine self-contained IIFE: es injiziert selbst sein CSS, baut die Karte nach `#hero`, patcht `selectDay` (Tag anklicken = Umziehen) und kleidet beim Laden für den Zieltag um — **null Namenskonflikte** mit dem Template, kein Rename nötig. Fehlt das Asset → Dashboard ohne Kätzchen bauen (nicht abbrechen).
   - Am Skript-Ende nur kurze Statuszeilen (`OK <Ort> -> <Pfad> | H/T ...`) printen.

### Schritt 3: Öffnen, einbetten & kurz zusammenfassen
1. Für jede erstellte Datei `desktop_preview` mit `action="open"` (`url="/sandbox/wetter-<ort-slug>.html"` bei `HERMES_SANDBOX_DIR`, sonst exakter geschriebener Pfad; `label="Wetter <Ort> (interaktiv)"`) aufrufen. Bei Bedarf kurz per `desktop_preview` `action="read"` oder `action="screenshot"` prüfen.
2. In der Chat-Antwort auf Deutsch:
   - Kompakte Hero-Tabelle + wichtigster Hinweis (keine 24h-Tabellen abtippen!).
   - Pro Datei als eigene Zeile (Pfad muss exakt zur geschriebenen Datei passen!):
     `::preview{file="/sandbox/wetter-<ort-slug>.html" title="Wetter <Ort> (interaktiv)"}`

## Qualitätsregeln
- **Keine erfundenen Zahlen:** Nur Werte direkt aus der API; fehlende Felder als `null`.
- Deutsche Dezimalkomma-Darstellung (`16,8 l/m²`) im Text/Hero; in JS-Objekten Zahlen mit Punkt (`16.8`).
- Bei Frost (`tmin < 0`) `flag: "Frost"` setzen; bei Böen ≥ 60 km/h oder Niederschlag ≥ 20 l/m² Warnhinweis + `flag: "Sturm / Starkregen"`.
