//! Phase 1: Dokument-Extraktion für `fs_read` (Port des Original-Kernsatzes aus `read_extract.py`).
//!
//! Nativ extrahierbar: `.ipynb`, `.docx`, `.xlsx`, `.db/.sqlite/.sqlite3`.
//! PDF/legacy Office/OpenDocument/RTF/EPUB sind im Original optional via `anydoc` —
//! hier bewusst nicht nativ unterstützt (bleiben Binär-Handling, wie Original ohne anydoc).

use roxmltree::Node;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Extrahierbare Erweiterungen (ohne Punkt, lowercase).
pub const EXTRACTABLE_EXTENSIONS: &[&str] = &["ipynb", "docx", "xlsx", "db", "sqlite", "sqlite3"];

const MAX_OUTPUT_CHARS: usize = 20_000; // pro Notebook-Code-Zelle
const MAX_XLSX_ROWS_PER_SHEET: usize = 5000;
const MAX_XLSX_COLS: usize = 256;
const SQLITE_PREVIEW_ROWS: usize = 5;
const SQLITE_MAX_TABLES: usize = 200;
const SQLITE_CELL_CHARS: usize = 80;

static ANSI_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"\x1b\[[0-9;?]*[a-zA-Z]").unwrap());

/// Prüft, ob der Pfad eine nativ extrahierbare Dokument-Erweiterung hat.
pub fn is_extractable_document(path: &str) -> bool {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());
    matches!(ext.as_deref(), Some(e) if EXTRACTABLE_EXTENSIONS.contains(&e))
}

/// Extrahiert den Dokumentinhalt als Text. Fehler = `Err` (read_file meldet dann die Ursache).
pub fn extract_document_text(path: &str) -> Result<String, String> {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());
    match ext.as_deref() {
        Some("ipynb") => extract_notebook(path),
        Some("docx") => extract_docx(path),
        Some("xlsx") => extract_xlsx(path),
        Some("db" | "sqlite" | "sqlite3") => extract_sqlite(path),
        _ => Err(format!("Nicht unterstützter Dokumenttyp: {}", path)),
    }
}

// ── Gemeinsame Helfer ────────────────────────────────────────────────────

/// Join wie im Original: einzelne Zeilenumbrüche, ein trailing Newline; leer → Fehler.
fn joined(lines: &[String], empty_error: &str) -> Result<String, String> {
    if !lines.iter().any(|l| !l.trim().is_empty()) {
        return Err(empty_error.to_string());
    }
    Ok(format!("{}\n", lines.join("\n").trim_end_matches('\n')))
}

/// Notebook-Source-Feld: String oder Liste von String-Fragmenten.
fn source_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_str())
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn human_size(n: usize) -> String {
    if n >= 1024 {
        format!("{} KB", n / 1024)
    } else {
        format!("{} B", n)
    }
}

/// Approximierte dekodierte Größe eines Base64-Payloads (Whitespace ignoriert).
fn base64_bytes(payload: &str) -> usize {
    let clean: String = payload
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    if clean.is_empty() {
        return 0;
    }
    let padding = clean.len() - clean.trim_end_matches('=').len();
    ((clean.len() * 3) / 4).saturating_sub(padding.min(2))
}

/// ANSI-Escapes entfernen; pro Zeile nur das letzte `\r`-Frame behalten (tqdm-Redraws).
fn clean_stream_text(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    let stripped = ANSI_RE.replace_all(&normalized, "");
    stripped
        .lines()
        .map(|line| {
            line.rsplit('\r')
                .find(|f| !f.is_empty())
                .unwrap_or("")
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Local Name eines XML-Elements (Prefix ignorieren, z. B. `w:p` → `p`).
fn local_name<'a, 'i>(el: &Node<'a, 'i>) -> &'i str {
    el.tag_name().name()
}

// ── Jupyter Notebook (.ipynb) ────────────────────────────────────────────

/// Ein Notebook-Output als kompakter Text (v4 + legacy v3 Shapes).
fn notebook_output_text(output: &Value) -> String {
    let obj = match output.as_object() {
        Some(o) => o,
        None => return String::new(),
    };
    let otype = obj
        .get("output_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if otype == "stream" {
        let body = clean_stream_text(&source_text(obj.get("text")));
        return if body.trim().is_empty() {
            String::new()
        } else {
            body
        };
    }
    if matches!(otype, "error" | "pyerr") {
        let tb = obj
            .get("traceback")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|l| l.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let header = format!(
            "Error: {}: {}",
            obj.get("ename").and_then(|v| v.as_str()).unwrap_or(""),
            obj.get("evalue").and_then(|v| v.as_str()).unwrap_or("")
        )
        .trim_end_matches([':', ' '])
        .to_string();
        return format!("{}\n{}", header, clean_stream_text(&tb))
            .trim_end()
            .to_string();
    }
    if !matches!(otype, "execute_result" | "display_data" | "pyout") {
        return String::new();
    }

    let data: Map<String, Value> = match obj.get("data").and_then(|v| v.as_object()) {
        Some(d) => d.clone(),
        None => {
            // legacy v3: MIME-Payloads liegen flach im Output-Objekt
            let mut m = Map::new();
            let t = source_text(obj.get("text"));
            if !t.is_empty() {
                m.insert("text/plain".into(), Value::String(t));
            }
            for (k, mime) in [
                ("png", "image/png"),
                ("jpeg", "image/jpeg"),
                ("svg", "image/svg+xml"),
                ("html", "text/html"),
            ] {
                let v = source_text(obj.get(k));
                if !v.is_empty() {
                    m.insert(mime.into(), Value::String(v));
                }
            }
            m
        }
    };

    if data.contains_key("application/vnd.jupyter.widget-view+json") {
        return "[interactive widget — omitted]".to_string();
    }
    for mime in ["text/plain", "text/markdown"] {
        let body = data
            .get(mime)
            .map(|v| clean_stream_text(&source_text(Some(v))))
            .filter(|b| !b.trim().is_empty());
        if let Some(b) = body {
            return b;
        }
    }
    for (mime, value) in &data {
        if mime.starts_with("image/") {
            return format!(
                "[{} output — {}, omitted]",
                mime,
                human_size(base64_bytes(&source_text(Some(value))))
            );
        }
    }
    if let Some(html) = data.get("text/html") {
        return format!(
            "[text/html output — {} chars, omitted]",
            source_text(Some(html)).len()
        );
    }
    let mimes: Vec<String> = data.keys().cloned().collect();
    format!(
        "[{} output — omitted]",
        if mimes.is_empty() {
            "unknown".to_string()
        } else {
            mimes.join(", ")
        }
    )
}

const MAX_ZIP_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_NOTEBOOK_BYTES: u64 = 64 * 1024 * 1024;

fn read_notebook_bounded(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("Not a valid notebook: {}", e))?;
    let mut raw = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("Not a valid notebook: {}", e))?;
    if (raw.len() as u64) > limit {
        return Err(format!(
            "Notebook too large (> {} bytes, limit {} bytes)",
            limit, limit
        ));
    }
    Ok(raw)
}

fn extract_notebook(path: &str) -> Result<String, String> {
    let raw = read_notebook_bounded(path, MAX_NOTEBOOK_BYTES)?;
    // utf-8-sig + errors=replace wie im Original
    let text = String::from_utf8_lossy(&raw);
    let nb: Value = serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text))
        .map_err(|e| format!("Not a valid notebook: {}", e))?;
    if !nb.is_object() {
        return Err("Notebook root is not an object".to_string());
    }

    // v4: cells[] · v3: worksheets[].cells[]
    let mut cells: Vec<Value> = vec![];
    if let Some(list) = nb.get("cells").and_then(|v| v.as_array()) {
        cells.extend(list.iter().cloned());
    } else if let Some(ws_list) = nb.get("worksheets").and_then(|v| v.as_array()) {
        for ws in ws_list.iter().filter_map(|w| w.as_object()) {
            if let Some(cl) = ws.get("cells").and_then(|v| v.as_array()) {
                cells.extend(cl.iter().cloned());
            }
        }
    }
    if cells.is_empty() {
        return Err("Notebook contains no cells".to_string());
    }

    const LABELS: [(&str, &str); 3] = [("markdown", "Markdown"), ("code", "Code"), ("raw", "Raw")];
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut out: Vec<String> = vec![];

    for cell in cells.iter().filter_map(|c| c.as_object()) {
        let typ = cell.get("cell_type").and_then(|v| v.as_str()).unwrap_or("");
        let label = match LABELS.iter().find(|(t, _)| *t == typ) {
            Some((_, l)) => *l,
            None => continue,
        };
        counts.insert(typ, counts.get(typ).copied().unwrap_or(0) + 1);
        let n = counts[typ];
        let suffix = if typ != "raw" {
            format!(" {}", n)
        } else {
            String::new()
        };
        let source = source_text(cell.get("source"))
            .trim_end_matches('\n')
            .to_string();
        out.push(format!("# ── {} cell{} ──", label, suffix));
        out.push(source);
        out.push(String::new());

        if typ == "code" {
            let rendered = notebook_outputs(cell);
            if !rendered.is_empty() {
                out.push(format!("# ── Output (cell {}) ──", n));
                out.push(rendered.trim_end_matches('\n').to_string());
                out.push(String::new());
            }
        }
    }
    joined(&out, "Notebook contains no readable cells")
}

/// Alle Outputs einer Code-Zelle; pro Zelle auf MAX_OUTPUT_CHARS gekappt.
fn notebook_outputs(cell: &Map<String, Value>) -> String {
    let outputs = match cell.get("outputs").and_then(|v| v.as_array()) {
        Some(o) => o,
        None => return String::new(),
    };
    let joined_text = outputs
        .iter()
        .map(notebook_output_text)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if joined_text.len() <= MAX_OUTPUT_CHARS {
        return joined_text;
    }
    let omitted = joined_text.len() - MAX_OUTPUT_CHARS;
    format!(
        "{}\n… [{} output chars truncated]",
        joined_text
            .chars()
            .take(MAX_OUTPUT_CHARS)
            .collect::<String>(),
        omitted
    )
}

// ── DOCX ─────────────────────────────────────────────────────────────────

fn read_zip_entry(zf: &mut zip::ZipArchive<std::fs::File>, name: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let f = zf.by_name(name).ok()?;
    let mut limited = f.take((MAX_ZIP_ENTRY_BYTES + 1) as u64);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_ZIP_ENTRY_BYTES {
        return None;
    }
    Some(buf)
}

const MAX_DEPTH: usize = 64;

/// Paragraph-Text: w:t → Text, w:tab/w:br/w:cr → Trenner; Ruby-Guides (w:rt) werden übersprungen.
fn collect_para_text(el: &Node, out: &mut String, depth: usize) {
    if depth >= MAX_DEPTH || local_name(el) == "rt" {
        return;
    } // Tiefe begrenzt / phonetische Annotation, kein Text
    match local_name(el) {
        "t" => out.push_str(el.text().unwrap_or("")),
        "tab" => out.push('\t'),
        "br" | "cr" => out.push('\n'),
        _ => {}
    }
    for child in el.children() {
        collect_para_text(&child, out, depth + 1);
    }
}

fn extract_docx(path: &str) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut zf = zip::ZipArchive::new(file).map_err(|e| format!("Not a valid DOCX: {}", e))?;
    let doc_bytes =
        read_zip_entry(&mut zf, "word/document.xml").ok_or("Missing word/document.xml")?;
    let xml = parse_xml(&doc_bytes, "word/document.xml")?;

    let mut lines: Vec<String> = vec![];
    for para in xml.descendants().filter(|e| local_name(e) == "p") {
        let mut text = String::new();
        collect_para_text(&para, &mut text, 0);
        for line in text.split('\n') {
            lines.push(line.to_string());
        }
    }
    joined(&lines, "DOCX contains no extractable text")
}

fn parse_xml<'a>(bytes: &'a [u8], name: &str) -> Result<roxmltree::Document<'a>, String> {
    // roxmltree arbeitet auf &str; OOXML-Parts sind UTF-8 (Lossy als Fallback wie errors=replace)
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("Malformed XML in {}: not valid UTF-8 ({})", name, e))?;
    roxmltree::Document::parse(text).map_err(|e| format!("Malformed XML in {}: {}", name, e))
}

// ── XLSX ─────────────────────────────────────────────────────────────────

/// Basis-Text eines si/is: w:t direkt + w:r → erstes w:t (rPh-Annotationen ausgeschlossen).
fn xlsx_string_text(item: &Node) -> String {
    item.children()
        .filter(|c| matches!(local_name(c), "t" | "r"))
        .map(|c| {
            if local_name(&c) == "t" {
                c.text().unwrap_or("").to_string()
            } else {
                c.descendants()
                    .find(|e| local_name(e) == "t")
                    .and_then(|e| e.text())
                    .unwrap_or("")
                    .to_string()
            }
        })
        .collect()
}

/// 0-basierte Spalte einer Zell-Referenz: `A1` → 0, `AB7` → 27 (bijektives Base-26).
fn col_index(ref_str: &str) -> usize {
    let mut idx: i64 = 0;
    for ch in ref_str.chars() {
        if ch.is_ascii_alphabetic() {
            idx = idx * 26 + (ch.to_ascii_uppercase() as i64 - 'A' as i64 + 1);
        } else {
            break;
        }
    }
    ((idx.saturating_sub(1)).max(0)) as usize
}

fn cell_value(cell: &Node, shared: &[String]) -> String {
    let value = cell
        .descendants()
        .find(|e| local_name(e) == "v")
        .and_then(|e| e.text())
        .unwrap_or("")
        .to_string();
    match cell.attribute("t").unwrap_or("") {
        "s" => value
            .parse::<usize>()
            .ok()
            .and_then(|i| shared.get(i).cloned())
            .unwrap_or_default(),
        "inlineStr" => cell
            .descendants()
            .find(|e| local_name(e) == "is")
            .map(|e| xlsx_string_text(&e))
            .unwrap_or_default(),
        "b" => {
            if ["1", "true", "TRUE"].contains(&value.trim()) {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }
        "e" => {
            if value.is_empty() {
                "#ERROR".to_string()
            } else {
                value
            }
        }
        _ => value,
    }
}

fn sheet_rows(doc: &roxmltree::Document, shared: &[String]) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = vec![];
    for row in doc
        .descendants()
        .filter(|e| local_name(e) == "row")
        .take(MAX_XLSX_ROWS_PER_SHEET)
    {
        let mut cells: HashMap<usize, String> = HashMap::new();
        let mut max_col: i64 = -1;
        for cell in row.descendants().filter(|e| local_name(e) == "c") {
            let col = match cell.attribute("r") {
                Some(r) => col_index(r),
                None => (max_col + 1) as usize,
            };
            if col < MAX_XLSX_COLS {
                cells.insert(col, cell_value(&cell, shared));
                max_col = max_col.max(col as i64);
            }
        }
        rows.push(
            (0..=max_col.max(0))
                .map(|i| cells.get(&(i as usize)).cloned().unwrap_or_default())
                .collect(),
        );
    }
    while let Some(last) = rows.last() {
        if last.iter().any(|v| !v.trim().is_empty()) {
            break;
        }
        rows.pop();
    }
    rows
}

/// posixpath.normpath-Äquivalent für OOXML-Part-Pfade.
fn norm_path(p: &str) -> String {
    let mut parts: Vec<&str> = vec![];
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn extract_xlsx(path: &str) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut zf = zip::ZipArchive::new(file).map_err(|e| format!("Not a valid XLSX: {}", e))?;
    let names: std::collections::HashSet<String> = zf
        .file_names()
        .filter_map(|r| r.ok().map(|s| s.into_owned()))
        .collect();

    // Shared Strings (optional)
    let mut shared: Vec<String> = vec![];
    if let Some(bytes) = read_zip_entry(&mut zf, "xl/sharedStrings.xml")
        && let Ok(doc) = parse_xml(&bytes, "xl/sharedStrings.xml")
    {
        for si in doc.descendants().filter(|e| local_name(e) == "si") {
            shared.push(xlsx_string_text(&si));
        }
    }
    // Relationships (optional)
    let mut rels: HashMap<String, String> = HashMap::new();
    if let Some(bytes) = read_zip_entry(&mut zf, "xl/_rels/workbook.xml.rels")
        && let Ok(doc) = parse_xml(&bytes, "xl/_rels/workbook.xml.rels")
    {
        for rel in doc
            .descendants()
            .filter(|e| local_name(e) == "Relationship")
        {
            if let (Some(id), Some(target)) = (rel.attribute("Id"), rel.attribute("Target")) {
                rels.insert(id.to_string(), target.to_string());
            }
        }
    }
    // Workbook (Pflicht)
    let wb_bytes = read_zip_entry(&mut zf, "xl/workbook.xml").ok_or("Missing xl/workbook.xml")?;
    let wb = parse_xml(&wb_bytes, "xl/workbook.xml")?;

    let mut out: Vec<String> = vec![];
    for sheet in wb.descendants().filter(|e| local_name(e) == "sheet") {
        // r:id-Attribut (Prefix kann variieren → Fallback auf Local Name "id")
        let rid = sheet
            .attribute("r:id")
            .map(str::to_string)
            .or_else(|| {
                sheet
                    .attributes()
                    .find(|a| a.name().rsplit(':').next() == Some("id"))
                    .map(|a| a.value().to_string())
            })
            .unwrap_or_default();
        let target = rels.get(rid.as_str()).cloned().unwrap_or_default();
        let part = if target.starts_with("xl/") {
            norm_path(&target)
        } else {
            norm_path(&format!("xl/{}", target))
        };
        let state = sheet.attribute("state").unwrap_or("visible");
        if matches!(state, "hidden" | "veryHidden") || !names.contains(&part) {
            continue;
        }

        // Parse-Fehler → Sheet überspringen (wie im Original: suppress ET.ParseError)
        let Some(sheet_bytes) = read_zip_entry(&mut zf, &part) else {
            continue;
        };
        let Ok(doc) = parse_xml(&sheet_bytes, &part) else {
            continue;
        };

        let rows = sheet_rows(&doc, &shared);
        out.push(format!(
            "# ── Sheet: {} ──",
            sheet.attribute("name").unwrap_or("Sheet")
        ));
        if rows.is_empty() {
            out.push("(empty)".to_string());
        } else {
            for row in &rows {
                out.push(row.join("\t"));
            }
        }
        out.push(String::new());
    }
    joined(&out, "XLSX has no visible sheets with content")
}

// ── SQLite (.db / .sqlite / .sqlite3) ────────────────────────────────────

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

fn sqlite_cell(value: &rusqlite::types::Value) -> String {
    let text = match value {
        rusqlite::types::Value::Null => return "NULL".to_string(),
        rusqlite::types::Value::Blob(b) => return format!("<blob {} bytes>", b.len()),
        rusqlite::types::Value::Integer(i) => i.to_string(),
        rusqlite::types::Value::Real(f) => f.to_string(),
        rusqlite::types::Value::Text(s) => s.clone(),
    };
    let text = text.replace('|', "\\|").replace('\n', " ");
    if text.chars().count() <= SQLITE_CELL_CHARS {
        text
    } else {
        format!(
            "{}…",
            text.chars().take(SQLITE_CELL_CHARS - 1).collect::<String>()
        )
    }
}

fn extract_sqlite(path: &str) -> Result<String, String> {
    // Magic-Bytes prüfen, damit ein .db ohne SQLite-Inhalt die echte Ursache meldet
    let mut fh = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut magic = [0u8; SQLITE_MAGIC.len()];
    std::io::Read::read_exact(&mut fh, &mut magic).map_err(|e| e.to_string())?;
    if magic != *SQLITE_MAGIC {
        return Err("not a SQLite database (magic bytes do not match)".to_string());
    }

    // Read-only wie im Original (keine Locks auf Live-DBs). Abweichung: kein immutable=1,
    // da rusqlite 0.33 das Flag nicht exponiert — READ_ONLY reicht für den Lesezweck.
    let con =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("SQLite read failed: {}", e))?;

    let objs = con
        .prepare("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type DESC, name")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|e| format!("SQLite read failed: {}", e))?;

    let tables: Vec<(String, String)> = objs
        .iter()
        .filter(|(t, _, _)| t == "table")
        .map(|(_, n, s)| (n.clone(), s.clone()))
        .collect();
    let others: Vec<(String, String)> = objs
        .iter()
        .filter(|(t, _, _)| t != "table")
        .map(|(t, n, _)| (t.clone(), n.clone()))
        .collect();

    let mut out: Vec<String> = vec!["# SQLite database".to_string(), String::new()];
    out.push(format!(
        "{} table(s), {} index/view/trigger(s)",
        tables.len(),
        others.len()
    ));

    for (name, sql) in tables.iter().take(SQLITE_MAX_TABLES) {
        let quoted = format!("\"{}\"", name.replace('"', "\"\""));
        let count: i64 = con
            .query_row(&format!("SELECT COUNT(*) FROM {}", quoted), [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("SQLite read failed: {}", e))?;
        out.push(String::new());
        out.push(format!("## {}  ({} rows)", name, count));
        out.push(sql.trim().to_string());

        let mut stmt = con
            .prepare(&format!(
                "SELECT * FROM {} LIMIT {}",
                quoted, SQLITE_PREVIEW_ROWS
            ))
            .map_err(|e| format!("SQLite read failed: {}", e))?;
        let col_names: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        if !col_names.is_empty() {
            let rows: Vec<Vec<rusqlite::types::Value>> = stmt
                .query_map([], |r| {
                    (0..col_names.len())
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .map_err(|e| format!("SQLite read failed: {}", e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("SQLite read failed: {}", e))?;

            if !rows.is_empty() {
                out.push(format!("| {} |", col_names.join(" | ")));
                out.push(format!("|{}|", vec!["---"; col_names.len()].join("|")));
                for row in &rows {
                    let cells: Vec<String> = row.iter().map(sqlite_cell).collect();
                    out.push(format!("| {} |", cells.join(" | ")));
                }
            }
        }
    }
    if tables.len() > SQLITE_MAX_TABLES {
        out.push(format!(
            "\n... {} more tables omitted",
            tables.len() - SQLITE_MAX_TABLES
        ));
    }
    if !others.is_empty() {
        out.push(String::new());
        out.push("## Indexes / views / triggers".to_string());
        for (t, n) in &others {
            out.push(format!("- {} {}", t, n));
        }
    }
    out.push(String::new());
    out.push(format!(
        "Query it with the terminal: sqlite3 {} 'SELECT ...'  (or Python's sqlite3 module).",
        path
    ));
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("doc_extract_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_is_extractable() {
        assert!(is_extractable_document("a/b/notebook.ipynb"));
        assert!(is_extractable_document("DOC.DOCX")); // case-insensitiv
        assert!(is_extractable_document("data.sqlite3"));
        assert!(!is_extractable_document("file.pdf"));
        assert!(!is_extractable_document("noext"));
    }

    #[test]
    fn test_notebook_extraction() {
        let dir = tmp_dir();
        let path = dir.join("nb.ipynb");
        std::fs::write(&path, r##"{
            "cells": [
                {"cell_type": "markdown", "source": ["# Titel\n", "Text"]},
                {"cell_type": "code", "source": "print('hallo')\n", "outputs": [
                    {"output_type": "stream", "text": ["hallo\r\n"]}
                ]},
                {"cell_type": "code", "source": "1/0", "outputs": [
                    {"output_type": "error", "ename": "ZeroDivisionError", "evalue": "division by zero", "traceback": ["Traceback ...", "ZeroDivisionError: division by zero"]}
                ]}
            ],
            "metadata": {}
        }"##).unwrap();

        let out = extract_document_text(path.to_str().unwrap()).unwrap();
        assert!(out.contains("# ── Markdown cell 1 ──"), "{}", out);
        assert!(out.contains("# Titel\nText"), "{}", out);
        assert!(out.contains("# ── Code cell 1 ──"), "{}", out);
        assert!(out.contains("hallo"), "{}", out);
        assert!(
            out.contains("Error: ZeroDivisionError: division by zero"),
            "{}",
            out
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sqlite_extraction() {
        let dir = tmp_dir();
        let path = dir.join("test.db");
        {
            let con = rusqlite::Connection::open(&path).unwrap();
            con.execute_batch(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
                 INSERT INTO users (name) VALUES ('alice'), ('bob');
                 CREATE INDEX idx_users_name ON users(name);",
            )
            .unwrap();
        }

        let out = extract_document_text(path.to_str().unwrap()).unwrap();
        assert!(out.contains("# SQLite database"), "{}", out);
        assert!(
            out.contains("1 table(s), 1 index/view/trigger(s)"),
            "{}",
            out
        );
        assert!(out.contains("## users  (2 rows)"), "{}", out);
        assert!(out.contains("| id | name |"), "{}", out);
        assert!(out.contains("| 1 | alice |"), "{}", out);
        assert!(out.contains("- index idx_users_name"), "{}", out);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sqlite_magic_mismatch() {
        let dir = tmp_dir();
        let path = dir.join("fake.db");
        std::fs::write(&path, b"definitely not sqlite").unwrap();
        assert!(extract_document_text(path.to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_docx_extraction() {
        let dir = tmp_dir();
        let path = dir.join("doc.docx");
        {
            use std::io::Write;
            let file = std::fs::File::create(&path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file(
                "[Content_Types].xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>").unwrap();
            zip.start_file(
                "word/document.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Erste Zeile</w:t></w:r></w:p><w:p><w:r><w:t>Zweite</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t>mit Tab</w:t></w:r></w:p></w:body></w:document>").unwrap();
            zip.finish().unwrap();
        }

        let out = extract_document_text(path.to_str().unwrap()).unwrap();
        assert!(out.contains("Erste Zeile"), "{}", out);
        assert!(out.contains("Zweite\tmit Tab"), "{}", out);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_xlsx_extraction() {
        let dir = tmp_dir();
        let path = dir.join("data.xlsx");
        {
            use std::io::Write;
            let file = std::fs::File::create(&path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file(
                "[Content_Types].xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>").unwrap();
            zip.start_file("xl/workbook.xml", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Daten\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>").unwrap();
            zip.start_file(
                "xl/_rels/workbook.xml.rels",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"x\" Target=\"worksheets/sheet1.xml\"/></Relationships>").unwrap();
            zip.start_file(
                "xl/sharedStrings.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" count=\"2\"><si><t>name</t></si><si><t>wert</t></si></sst>").unwrap();
            zip.start_file(
                "xl/worksheets/sheet1.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(b"<?xml version=\"1.0\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData><row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\" t=\"s\"><v>1</v></c></row><row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>alice</t></is></c><c r=\"B2\"><v>42</v></c></row></sheetData></worksheet>").unwrap();
            zip.finish().unwrap();
        }

        let out = extract_document_text(path.to_str().unwrap()).unwrap();
        assert!(out.contains("# ── Sheet: Daten ──"), "{}", out);
        assert!(out.contains("name\twert"), "{}", out);
        assert!(out.contains("alice\t42"), "{}", out);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doc_extract_rejects_malformed_zip_and_missing_files() {
        let dir = tmp_dir();
        let bad_docx = dir.join("corrupt.docx");
        let bad_xlsx = dir.join("corrupt.xlsx");
        let bad_nb = dir.join("corrupt.ipynb");
        std::fs::write(&bad_docx, b"not a zip").unwrap();
        std::fs::write(&bad_xlsx, b"PK\x03\x04truncated").unwrap();
        std::fs::write(&bad_nb, b"{broken json").unwrap();

        assert!(extract_document_text(bad_docx.to_str().unwrap()).is_err());
        assert!(extract_document_text(bad_xlsx.to_str().unwrap()).is_err());
        assert!(extract_document_text(bad_nb.to_str().unwrap()).is_err());
        assert!(extract_document_text(dir.join("missing.db").to_str().unwrap()).is_err());

        let over = dir.join("oversized.ipynb");
        std::fs::write(&over, vec![b'x'; 300]).unwrap();
        let err = read_notebook_bounded(over.to_str().unwrap(), 200).unwrap_err();
        assert!(err.contains("Notebook too large"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
