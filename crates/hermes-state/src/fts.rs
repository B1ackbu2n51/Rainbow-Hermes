use crate::{StateDb, current_scoped_profile_db};
use crate::types::*;
use anyhow::Result;
use hermes_types::{Message, Role, ToolCall};
use rusqlite::params;
use std::path::Path;

impl StateDb {

    // ── Phase 4: Profile-Pfade (pro-Profile-Isolation) ───────────────────────────────────

    /// Wurzelverzeichnis für benannte Profiles (%LOCALAPPDATA%\rusty-hermes\profiles bzw. ~/.hermes/profiles).
    pub fn profiles_root() -> std::path::PathBuf {
        if let Ok(explicit_home) = std::env::var("RUSTY_HERMES_HOME")
            && !explicit_home.trim().is_empty()
        {
            let mut p = std::path::PathBuf::from(explicit_home.trim());
            p.push("profiles");
            return p;
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let mut p = std::path::PathBuf::from(local_app_data);
            p.push("rusty-hermes");
            p.push("profiles");
            return p;
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let mut p = std::path::PathBuf::from(home);
            p.push(".hermes");
            p.push("profiles");
            return p;
        }
        std::path::PathBuf::from("profiles")
    }

    /// DB-Pfad eines benannten Profiles (eigene Insel: eigener hermes.db).
    pub fn profile_db_path(name: &str) -> std::path::PathBuf {
        let mut p = Self::profiles_root();
        p.push(Self::sanitize_profile_name(name));
        p.push("hermes.db");
        p
    }

    /// Sanisiert einen Profil-Namen für die Verwendung als Verzeichnisname (alphanumerisch, -, _).
    pub fn sanitize_profile_name(name: &str) -> String {
        let mut out = String::new();
        for c in name.trim().chars() {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                out.push(c);
            } else {
                out.push('_');
            }
        }
        let out: String = out.chars().take(64).collect();
        if out.is_empty() {
            "profile".to_string()
        } else {
            out
        }
    }

    /// Löst eine profilspezifische Datei ausschließlich für diese `StateDb`-Instanz auf
    /// (ohne Rückgriff auf `active_profile_file` — verhindert jede wechselseitige Rekursion).
    fn own_profile_file(&self, fname: &str) -> Option<std::path::PathBuf> {
        {
            let conn = self.read_conn();
            if let Some(raw_path) = conn.path()
                && !raw_path.is_empty()
                && let Some(db_dir) = Path::new(raw_path).parent()
                && let Some(profiles_parent) = db_dir.parent()
                && profiles_parent.file_name().and_then(|s| s.to_str()) == Some("profiles")
            {
                return Some(db_dir.join(fname));
            }
        }
        if !self.profile_name.eq_ignore_ascii_case("default") && !self.profile_name.trim().is_empty() {
            return Some(
                Self::profiles_root()
                    .join(Self::sanitize_profile_name(&self.profile_name))
                    .join(fname),
            );
        }
        None
    }

    /// Fallback-Auflösung über `RUSTY_HERMES_PROFILE` (nur wenn kein task-lokaler DB-Scope aktiv ist).
    fn env_profile_file(fname: &str) -> Option<std::path::PathBuf> {
        let profile = std::env::var("RUSTY_HERMES_PROFILE").ok()?;
        if profile.trim().is_empty() || profile.eq_ignore_ascii_case("default") {
            return None;
        }
        Some(
            Self::profiles_root()
                .join(Self::sanitize_profile_name(&profile))
                .join(fname),
        )
    }

    /// Datei dieser konkreten Profil-DB (`profiles/<active>/<fname>`); respektiert einen aktiven
    /// task-lokalen Profil-DB-Scope vor `RUSTY_HERMES_PROFILE` ohne wechselseitige Rekursion.
    pub fn profile_file(&self, fname: &str) -> Option<std::path::PathBuf> {
        if let Some(own) = self.own_profile_file(fname) {
            return Some(own);
        }
        if let Some(scoped) = current_scoped_profile_db() {
            return scoped.own_profile_file(fname);
        }
        Self::env_profile_file(fname)
    }

    /// Datei des aktuell aktiven Profils (`profiles/<active>/<fname>`) — `None` für Default-Profil.
    pub fn active_profile_file(fname: &str) -> Option<std::path::PathBuf> {
        if let Some(scoped) = current_scoped_profile_db() {
            return scoped.own_profile_file(fname);
        }
        Self::env_profile_file(fname)
    }

    /// Baut den FTS5-Index (`messages_fts`) neu auf.
    /// Schlägt der schnelle `VALUES('rebuild')`-Pfad wegen korrupter FTS5-Schattentabellen fehl
    /// (z. B. `fts5: corruption found reading blob ...` nach unsauberem Herunterfahren), werden
    /// View, FTS5-Tabelle und Trigger atomar neu erzeugt und aus der intakten `messages`-Tabelle
    /// vollständig neu befüllt (kein Datenverlust).
    pub fn reindex_messages_fts(&self) -> Result<()> {
        let conn = self.conn.lock();
        if conn
            .execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')", [])
            .is_ok()
        {
            return Ok(());
        }
        Self::recreate_messages_fts_locked(&conn)
    }

    fn recreate_messages_fts_locked(conn: &rusqlite::Connection) -> Result<()> {
        conn.execute_batch(
            r#"
            BEGIN IMMEDIATE;
            DROP TRIGGER IF EXISTS messages_fts_insert;
            DROP TRIGGER IF EXISTS messages_fts_delete;
            DROP TRIGGER IF EXISTS messages_fts_update;
            DROP TABLE IF EXISTS messages_fts;
            DROP VIEW IF EXISTS messages_fts_src;

            CREATE VIEW messages_fts_src AS
                SELECT id,
                       CASE WHEN role = 'tool'
                            THEN substr(COALESCE(content, ''), 1, 8192)
                            ELSE content END AS content,
                       tool_name, tool_calls
                FROM messages;

            CREATE VIRTUAL TABLE messages_fts USING fts5(
                content,
                tool_name,
                tool_calls,
                content='messages_fts_src',
                content_rowid='id'
            );

            CREATE TRIGGER messages_fts_insert AFTER INSERT ON messages
            BEGIN
                INSERT INTO messages_fts(rowid, content, tool_name, tool_calls)
                VALUES (new.id,
                        CASE WHEN new.role = 'tool' THEN substr(COALESCE(new.content, ''), 1, 8192) ELSE new.content END,
                        new.tool_name, new.tool_calls);
            END;

            CREATE TRIGGER messages_fts_delete AFTER DELETE ON messages
            BEGIN
                INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls)
                VALUES ('delete', old.id,
                        CASE WHEN old.role = 'tool' THEN substr(COALESCE(old.content, ''), 1, 8192) ELSE old.content END,
                        old.tool_name, old.tool_calls);
            END;

            CREATE TRIGGER messages_fts_update AFTER UPDATE OF content, tool_name, tool_calls, role ON messages
            WHEN (old.content IS NOT new.content
                OR old.tool_name IS NOT new.tool_name
                OR old.tool_calls IS NOT new.tool_calls
                OR old.role IS NOT new.role)
            BEGIN
                INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls)
                VALUES ('delete', old.id,
                        CASE WHEN old.role = 'tool' THEN substr(COALESCE(old.content, ''), 1, 8192) ELSE old.content END,
                        old.tool_name, old.tool_calls);
                INSERT INTO messages_fts(rowid, content, tool_name, tool_calls)
                VALUES (new.id,
                        CASE WHEN new.role = 'tool' THEN substr(COALESCE(new.content, ''), 1, 8192) ELSE new.content END,
                        new.tool_name, new.tool_calls);
            END;

            INSERT INTO messages_fts(messages_fts) VALUES('rebuild');
            COMMIT;
            "#,
        )
        .inspect_err(|_| {
            let _ = conn.execute_batch("ROLLBACK;");
        })?;
        Ok(())
    }

    fn quote_fts5_term(token: &str) -> String {
        format!("\"{}\"", token.replace('"', "\"\""))
    }

    fn needs_fts5_quoting(token: &str) -> bool {
        if token.is_empty() {
            return true;
        }
        if let Some(prefix) = token.strip_suffix('*') {
            return prefix.is_empty()
                || !prefix.chars().all(|c| c.is_alphanumeric() || c == '_');
        }
        !token.chars().all(|c| c.is_alphanumeric() || c == '_')
    }

    fn tokenize_fts5_strict(raw: &str) -> Option<Vec<(bool, String)>> {
        let mut tokens = Vec::new();
        let mut chars = raw.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            if c == '"' {
                chars.next();
                let mut phrase = String::from("\"");
                let mut closed = false;
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            phrase.push_str("\"\"");
                        } else {
                            phrase.push('"');
                            closed = true;
                            break;
                        }
                    } else {
                        phrase.push(ch);
                    }
                }
                if !closed {
                    return None;
                }
                if phrase != "\"\"" {
                    tokens.push((true, phrase));
                }
            } else {
                let mut bare = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() || ch == '"' {
                        break;
                    }
                    bare.push(ch);
                    chars.next();
                }
                if !bare.is_empty() {
                    tokens.push((false, bare));
                }
            }
        }
        Some(tokens)
    }

    /// Wandelt beliebige Suchbegriffe (Dateinamen wie `tllicense.lic`, Pfade, IPs, Bindestriche)
    /// in eine sichere FTS5-MATCH-Query um und bewahrt explizite Phrasen sowie binäre Operatoren
    /// (`AND`/`OR`/`NOT`). Unbalancierte Anführungszeichen liefern `None`.
    pub fn sanitize_fts5_query_strict(raw: &str) -> Option<String> {
        let capped: String = raw.chars().take(2048).collect();
        let tokens = Self::tokenize_fts5_strict(&capped)?;
        let is_op = |quoted: bool, s: &str| !quoted && matches!(s, "AND" | "OR" | "NOT");

        let mut out: Vec<String> = Vec::with_capacity(tokens.len());
        let mut has_prev_term = false;
        let mut prev_was_op = false;
        for (i, (quoted, tok)) in tokens.iter().enumerate() {
            if *quoted {
                out.push(tok.clone());
                has_prev_term = true;
                prev_was_op = false;
                continue;
            }
            let next_is_non_op = tokens
                .get(i + 1)
                .is_some_and(|(nq, nt)| !is_op(*nq, nt));
            if is_op(false, tok) && has_prev_term && !prev_was_op && next_is_non_op {
                out.push(tok.clone());
                has_prev_term = false;
                prev_was_op = true;
            } else if is_op(false, tok) || Self::needs_fts5_quoting(tok) {
                out.push(Self::quote_fts5_term(tok));
                has_prev_term = true;
                prev_was_op = false;
            } else {
                out.push(tok.clone());
                has_prev_term = true;
                prev_was_op = false;
            }
        }
        Some(out.join(" "))
    }

    /// Wie `sanitize_fts5_query_strict`, fällt bei unbalancierten Quotes jedoch auf einzeln
    /// gequotete Terme zurück (für `session_search` / fehlertolerante Discovery-Suche).
    pub fn sanitize_fts5_query_lenient(raw: &str) -> String {
        if let Some(s) = Self::sanitize_fts5_query_strict(raw) {
            return s;
        }
        Self::escape_all_fts5_terms(raw)
    }

    fn escape_all_fts5_terms(raw: &str) -> String {
        let capped: String = raw.chars().take(2048).collect();
        capped
            .split_whitespace()
            .filter_map(|part| {
                let cleaned = part.replace('"', "");
                if cleaned.is_empty() {
                    None
                } else {
                    Some(Self::quote_fts5_term(&cleaned))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn is_fts5_syntax_error(err: &rusqlite::Error) -> bool {
        match err {
            rusqlite::Error::SqliteFailure(inner, msg) => {
                inner.code == rusqlite::ErrorCode::Unknown
                    || msg
                        .as_deref()
                        .is_some_and(|m| m.contains("fts5") || m.contains("syntax error"))
            }
            _ => false,
        }
    }

    /// Volltextsuche über alle Nachrichten (FTS5 MATCH + bm25-Ranking).
    /// `query` ist eine FTS5-Abfrage (z. B. `"docker" OR "compose"`); Sonderzeichen wie
    /// Punkte, Schrägstriche oder Bindestriche werden automatisch sicher gequotet.
    pub fn search_messages(&self, query: &str, limit: i64) -> Result<Vec<FtsHit>> {
        self.search_messages_with_roles(query, None, limit)
    }

    /// Wie `search_messages`, beschränkt auf aktive Nachrichten (`m.active = 1`, schließt
    /// soft-deaktivierte/rewound Zweige aus; für Live-Recall & Hybrid-Suche).
    pub fn search_active_messages_with_roles(
        &self,
        query: &str,
        roles: Option<&[String]>,
        limit: i64,
    ) -> Result<Vec<FtsHit>> {
        self.search_messages_with_roles_impl(query, roles, limit, true)
    }

    /// Wie `search_messages`, mit optionalem Rollen-Filter (Whitelist: system/user/assistant/tool);
    /// bewahrt soft-deaktivierte Checkpoint-Nachrichten für Audit-Historie.
    pub fn search_messages_with_roles(
        &self,
        query: &str,
        roles: Option<&[String]>,
        limit: i64,
    ) -> Result<Vec<FtsHit>> {
        self.search_messages_with_roles_impl(query, roles, limit, false)
    }

    fn search_messages_with_roles_impl(
        &self,
        query: &str,
        roles: Option<&[String]>,
        limit: i64,
        active_only: bool,
    ) -> Result<Vec<FtsHit>> {
        // Cap auf Nutzer-Input (Original: MAX_FTS5_QUERY_CHARS = 2048)
        let raw_q: String = query.chars().take(2048).collect();
        if raw_q.trim().is_empty() {
            return Ok(Vec::new());
        }
        let q = Self::sanitize_fts5_query_strict(&raw_q).unwrap_or(raw_q);
        if q.trim().is_empty() {
            return Ok(Vec::new());
        }

        // Rollen-Whitelist (schützt das dynamische IN vor Injection)
        let allowed: Vec<String> = roles
            .map(|rs| {
                rs.iter()
                    .filter(|r| matches!(r.as_str(), "system" | "user" | "assistant" | "tool"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let conn = self.read_conn();
        let mut sql = String::from(
            r#"SELECT m.id, m.session_id, m.role, m.tool_name, m.timestamp,
                      snippet(messages_fts, 0, '[', ']', '…', 16) AS snip
               FROM messages_fts f
               JOIN messages m ON m.id = f.rowid
               WHERE messages_fts MATCH ?1"#,
        );
        if active_only {
            sql.push_str(" AND m.active = 1");
        }
        if !allowed.is_empty() {
            let placeholders: Vec<String> =
                (0..allowed.len()).map(|i| format!("?{}", i + 2)).collect();
            sql.push_str(&format!(" AND m.role IN ({})", placeholders.join(", ")));
        }
        sql.push_str(" ORDER BY bm25(messages_fts) ASC LIMIT ?");

        let mut stmt = conn.prepare(sql.as_str())?;
        let mut param_refs: Vec<&dyn rusqlite::ToSql> = vec![&q];
        for r in &allowed {
            param_refs.push(r);
        }
        param_refs.push(&limit);

        let rows = stmt.query_map(param_refs.as_slice(), |row| {
            Ok(FtsHit {
                id: row.get(0)?,
                session_id: row.get(1)?,
                role: row.get(2)?,
                tool_name: row.get(3)?,
                timestamp: row.get(4)?,
                snippet: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
            })
        })?;

        let mut hits = Vec::new();
        for r in rows {
            hits.push(r?);
        }
        Ok(hits)
    }

    // ── WP-1.2: session_search support (upstream parity, additive) ────────────────────────
    // (Support structs live at module level above `StateDb`.)

    /// WP-1.2: State-Root-Verzeichnis für Hilfs-JSON-Dateien (todos/projects/connectors).
    /// Respektiert zuerst einen aktiven task-lokalen Profil-DB-Scope (`current_scoped_profile_db`),
    /// danach `RUSTY_HERMES_PROFILE` / `RUSTY_HERMES_HOME` / OS-Default.
    pub fn state_root_dir() -> std::path::PathBuf {
        if let Some(scoped) = current_scoped_profile_db() {
            let db_path = if !scoped.read_pool.is_empty() {
                scoped.read_conn().path().map(str::to_string)
            } else {
                scoped
                    .conn
                    .try_lock()
                    .and_then(|c| c.path().map(str::to_string))
            };
            let db_parent = db_path.as_deref().and_then(|raw| {
                if raw.is_empty() || raw == ":memory:" {
                    return None;
                }
                Path::new(raw)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
            });

            if !scoped.profile_name.trim().is_empty()
                && !scoped.profile_name.eq_ignore_ascii_case("default")
            {
                if let Some(parent) = db_parent {
                    return parent;
                }
                return Self::profiles_root()
                    .join(Self::sanitize_profile_name(&scoped.profile_name));
            }
            if let Some(parent) = db_parent {
                if let Some(profiles_parent) = parent.parent()
                    && profiles_parent.file_name().and_then(|s| s.to_str()) == Some("profiles")
                {
                    return parent;
                }
                // Scoped default-profile file-backed DB: stay anchored to its own directory
                // instead of leaking a process-global `RUSTY_HERMES_PROFILE` env override.
                return parent;
            }
            // Scoped in-memory default profile: fall back to global home root (skipping env profile).
            if let Ok(explicit_home) = std::env::var("RUSTY_HERMES_HOME")
                && !explicit_home.trim().is_empty()
            {
                return std::path::PathBuf::from(explicit_home.trim());
            }
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                let mut p = std::path::PathBuf::from(local_app_data);
                p.push("rusty-hermes");
                return p;
            }
            if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
                let mut p = std::path::PathBuf::from(home);
                p.push(".hermes");
                return p;
            }
            return std::path::PathBuf::from(".");
        }
        let profile_name = std::env::var("RUSTY_HERMES_PROFILE")
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        if !profile_name.is_empty() && !profile_name.eq_ignore_ascii_case("default") {
            return Self::profiles_root().join(Self::sanitize_profile_name(&profile_name));
        }
        if let Ok(explicit_home) = std::env::var("RUSTY_HERMES_HOME")
            && !explicit_home.trim().is_empty()
        {
            return std::path::PathBuf::from(explicit_home.trim());
        }
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let mut p = std::path::PathBuf::from(local_app_data);
            p.push("rusty-hermes");
            return p;
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let mut p = std::path::PathBuf::from(home);
            p.push(".hermes");
            return p;
        }
        std::path::PathBuf::from(".")
    }

    /// Upstream `get_session`: full metadata for one session; None when it does not exist.
    pub fn get_session_meta(&self, session_id: &str) -> Option<SessionMeta> {
        let conn = self.read_conn();
        conn.query_row(
            r#"SELECT id, title, source, model, started_at, end_reason, parent_session_id
               FROM sessions WHERE id = ?1"#,
            params![session_id],
            |row| {
                Ok(SessionMeta {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    source: row.get(2)?,
                    model: row.get(3)?,
                    started_at: row.get(4)?,
                    end_reason: row.get(5)?,
                    parent_session_id: row.get(6)?,
                })
            },
        )
        .ok()
    }

    /// Upstream `resolve_session_by_title`: exact title match (latest started_at wins),
    /// preferring the numbered continuation "<title> #N". LIKE wildcards are escaped.
    pub fn resolve_session_by_title(&self, title_query: &str) -> Option<String> {
        if title_query.trim().is_empty() {
            return None;
        }
        let conn = self.read_conn();
        let exact: Option<String> = conn
            .query_row(
                "SELECT id FROM sessions WHERE title = ?1 ORDER BY started_at DESC LIMIT 1",
                params![title_query],
                |row| row.get(0),
            )
            .ok();
        // Escape LIKE wildcards so "%"/"_" in titles cannot false-match.
        let mut escaped = String::with_capacity(title_query.len());
        for c in title_query.chars() {
            if matches!(c, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(c);
        }
        let numbered: Option<String> = conn
            .query_row(
                r#"SELECT id FROM sessions WHERE title LIKE ?1 ESCAPE '\' ORDER BY started_at DESC LIMIT 1"#,
                params![format!("{escaped} #%")],
                |row| row.get(0),
            )
            .ok();
        numbered.or(exact)
    }

    /// FTS5 discovery search (upstream `_search_messages_impl` core route): MATCH + snippet +
    /// session metadata. `sort`: None = BM25 rank; "newest"/"oldest" = timestamp then rank.
    /// FTS syntax errors yield an empty result (upstream returns [] on OperationalError).
    #[allow(clippy::too_many_arguments)]
    pub fn search_messages_discover(
        &self,
        query: &str,
        role_filter: Option<&[String]>,
        exclude_sources: &[String],
        limit: i64,
        offset: i64,
        sort: Option<&str>,
        after_ts: Option<i64>,
        before_ts: Option<i64>,
    ) -> Result<Vec<DiscoverHit>> {
        let sanitized_query = Self::sanitize_fts5_query_lenient(query);
        if sanitized_query.trim().is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.read_conn();

        // Role whitelist (protects the dynamic IN from injection).
        let roles: Vec<String> = role_filter
            .map(|rs| {
                rs.iter()
                    .filter(|r| matches!(r.as_str(), "system" | "user" | "assistant" | "tool"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let mut sql = String::from(
            r#"SELECT m.id, m.session_id, m.role,
                      snippet(messages_fts, -1, '>>>', '<<<', '...', 40) AS snippet,
                      m.timestamp, m.tool_name, s.source, s.model, s.started_at AS session_started
               FROM messages_fts f
               JOIN messages m ON m.id = f.rowid
               JOIN sessions s ON s.id = m.session_id
               WHERE messages_fts MATCH ?1 AND m.active = 1"#,
        );
        let mut param_refs: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(sanitized_query)];
        if !roles.is_empty() {
            let start = param_refs.len();
            for r in &roles {
                param_refs.push(Box::new(r.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(" AND m.role IN ({})", placeholders.join(", ")));
        }
        if !exclude_sources.is_empty() {
            let start = param_refs.len();
            for s in exclude_sources {
                param_refs.push(Box::new(s.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(
                " AND s.source NOT IN ({})",
                placeholders.join(", ")
            ));
        }
        if let Some(ts) = after_ts {
            param_refs.push(Box::new(ts));
            sql.push_str(&format!(" AND s.started_at >= ?{}", param_refs.len()));
        }
        if let Some(ts) = before_ts {
            param_refs.push(Box::new(ts));
            sql.push_str(&format!(" AND s.started_at < ?{}", param_refs.len()));
        }
        match sort.map(str::trim).filter(|s| !s.is_empty()) {
            Some("newest") => sql.push_str(" ORDER BY m.timestamp DESC, rank"),
            Some("oldest") => sql.push_str(" ORDER BY m.timestamp ASC, rank"),
            _ => sql.push_str(" ORDER BY rank"),
        }
        param_refs.push(Box::new(limit));
        param_refs.push(Box::new(offset));
        sql.push_str(&format!(
            " LIMIT ?{} OFFSET ?{}",
            param_refs.len() - 1,
            param_refs.len()
        ));

        let run_discover = |params: &[Box<dyn rusqlite::ToSql>]| -> std::result::Result<Vec<DiscoverHit>, rusqlite::Error> {
            let mut stmt = conn.prepare(sql.as_str())?;
            let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|b| b.as_ref()).collect();
            let rows = stmt.query_map(refs.as_slice(), |row| {
                Ok(DiscoverHit {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    role: row.get(2)?,
                    snippet: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    timestamp: row.get(4)?,
                    tool_name: row.get(5)?,
                    source: row.get(6)?,
                    model: row.get(7)?,
                    session_started: row.get(8)?,
                })
            })?;
            let mut hits = Vec::new();
            for r in rows {
                hits.push(r?);
            }
            Ok(hits)
        };

        match run_discover(&param_refs) {
            Ok(hits) => Ok(hits),
            Err(e) if Self::is_fts5_syntax_error(&e) => {
                let fallback = Self::escape_all_fts5_terms(query);
                if fallback.is_empty() {
                    return Ok(Vec::new());
                }
                param_refs[0] = Box::new(fallback);
                match run_discover(&param_refs) {
                    Ok(hits) => Ok(hits),
                    Err(e2) if Self::is_fts5_syntax_error(&e2) => Ok(Vec::new()),
                    Err(e2) => Err(anyhow::anyhow!(e2)),
                }
            }
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    }

    /// Row → (rowid, Message) conversion shared by the WP-1.2 query helpers
    /// (mirrors `get_messages_with_ids`).
    pub(crate) fn row_to_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, Message)> {
        let rowid: i64 = row.get(0)?;
        let id: String = row.get(1)?;
        let role_raw: String = row.get(2)?;
        let content: Option<String> = row.get(3)?;
        let reasoning: Option<String> = row.get(4)?;
        let tool_call_id: Option<String> = row.get(5)?;
        let tool_calls_raw: Option<String> = row.get(6)?;
        let name: Option<String> = row.get(7)?;
        let attachments_raw: Option<String> = row.get(8)?;
        let timestamp_sec: f64 = row.get(9)?;

        let role = match role_raw.as_str() {
            "system" => Role::System,
            "user" => Role::User,
            "assistant" => Role::Assistant,
            "tool" => Role::Tool,
            _ => Role::User,
        };
        let tool_calls: Option<Vec<ToolCall>> = tool_calls_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        let attachments: Option<Vec<hermes_types::Attachment>> = attachments_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());
        let timestamp = chrono::DateTime::from_timestamp_millis((timestamp_sec * 1000.0) as i64)
            .unwrap_or_else(chrono::Utc::now);

        Ok((
            rowid,
            Message {
                id,
                role,
                content,
                reasoning,
                tool_calls,
                tool_call_id,
                name,
                attachments,
                timestamp,
            },
        ))
    }

    fn fetch_messages_ordered(
        &self,
        conn: &rusqlite::Connection,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<(i64, Message)>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params, Self::row_to_message)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Upstream `get_messages_around`: up to `window` messages either side of an anchor id
    /// (ascending). Empty window when the anchor is not in the session.
    pub fn get_messages_around(
        &self,
        session_id: &str,
        around_message_id: i64,
        window: usize,
    ) -> Result<MessagesAround> {
        let conn = self.read_conn();
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM messages WHERE id = ?1 AND session_id = ?2 LIMIT 1",
                params![around_message_id, session_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if !exists {
            return Ok(MessagesAround {
                window: Vec::new(),
                messages_before: 0,
                messages_after: 0,
            });
        }
        // before_rows includes the anchor itself.
        let before = self.fetch_messages_ordered(
            &conn,
            "SELECT id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp \
             FROM messages WHERE session_id = ?1 AND id <= ?2 ORDER BY id DESC LIMIT ?3",
            &[&session_id, &around_message_id, &((window + 1) as i64)],
        )?;
        if before.is_empty() {
            return Ok(MessagesAround {
                window: Vec::new(),
                messages_before: 0,
                messages_after: 0,
            });
        }
        let after = self.fetch_messages_ordered(
            &conn,
            "SELECT id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp \
             FROM messages WHERE session_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
            &[&session_id, &around_message_id, &(window as i64)],
        )?;
        let window_msgs: Vec<(i64, Message)> =
            before.iter().rev().chain(after.iter()).cloned().collect();
        Ok(MessagesAround {
            messages_before: before.len().saturating_sub(1) as i64,
            messages_after: after.len() as i64,
            window: window_msgs,
        })
    }

    /// Upstream `get_anchored_view`: anchored window plus session bookends. The window is
    /// filtered to `keep_roles` (None disables) EXCEPT the anchor; bookends are the first/last
    /// `bookend` non-empty-content messages with ids strictly outside the window.
    pub fn get_anchored_view(
        &self,
        session_id: &str,
        around_message_id: i64,
        window: usize,
        bookend: usize,
        keep_roles: Option<&[&str]>,
    ) -> Result<AnchoredView> {
        let primitive = self.get_messages_around(session_id, around_message_id, window)?;
        if primitive.window.is_empty() {
            return Ok(AnchoredView {
                window: Vec::new(),
                messages_before: 0,
                messages_after: 0,
                bookend_start: Vec::new(),
                bookend_end: Vec::new(),
            });
        }

        let role_str = |m: &Message| -> &'static str {
            match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            }
        };
        // Boundaries come from the UNFILTERED window (upstream parity).
        let first_id = primitive.window.first().map(|(id, _)| *id).unwrap();
        let last_id = primitive.window.last().map(|(id, _)| *id).unwrap();

        let filtered_window: Vec<(i64, Message)> = match keep_roles {
            Some(roles) => {
                let keep: std::collections::HashSet<&str> = roles.iter().copied().collect();
                primitive
                    .window
                    .into_iter()
                    .filter(|(rowid, m)| *rowid == around_message_id || keep.contains(role_str(m)))
                    .collect()
            }
            None => primitive.window,
        };

        let mut bookend_start = Vec::new();
        let mut bookend_end = Vec::new();
        if bookend > 0 {
            let conn = self.read_conn();
            let cols = "id, COALESCE(message_uid, CAST(id AS TEXT)), role, content, reasoning, tool_call_id, tool_calls, tool_name, attachments, timestamp";
            match keep_roles {
                Some([]) => {}
                Some(roles) => {
                    let placeholders: Vec<String> =
                        (0..roles.len()).map(|i| format!("?{}", i + 3)).collect();
                    let start_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id < ?2 AND role IN ({}) AND length(content) > 0 ORDER BY id ASC LIMIT ?",
                        placeholders.join(", ")
                    );
                    let mut sp: Vec<Box<dyn rusqlite::ToSql>> =
                        vec![Box::new(session_id.to_string()), Box::new(first_id)];
                    for r in roles {
                        sp.push(Box::new(r.to_string()));
                    }
                    sp.push(Box::new(bookend as i64));
                    let refs: Vec<&dyn rusqlite::ToSql> = sp.iter().map(|b| b.as_ref()).collect();
                    let mut stmt = conn.prepare(&start_sql)?;
                    let rows = stmt.query_map(refs.as_slice(), Self::row_to_message)?;
                    for r in rows {
                        bookend_start.push(r?);
                    }

                    let end_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id > ?2 AND role IN ({}) AND length(content) > 0 ORDER BY id DESC LIMIT ?",
                        placeholders.join(", ")
                    );
                    let mut ep: Vec<Box<dyn rusqlite::ToSql>> =
                        vec![Box::new(session_id.to_string()), Box::new(last_id)];
                    for r in roles {
                        ep.push(Box::new(r.to_string()));
                    }
                    ep.push(Box::new(bookend as i64));
                    // End rows come back DESC for the LIMIT cap; flip to ASC.
                    let mut end_rows = Vec::new();
                    let refs: Vec<&dyn rusqlite::ToSql> = ep.iter().map(|b| b.as_ref()).collect();
                    let mut stmt = conn.prepare(&end_sql)?;
                    let rows = stmt.query_map(refs.as_slice(), Self::row_to_message)?;
                    for r in rows {
                        end_rows.push(r?);
                    }
                    bookend_end = end_rows.into_iter().rev().collect();
                }
                None => {
                    let start_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id < ?2 AND length(content) > 0 ORDER BY id ASC LIMIT ?3"
                    );
                    bookend_start = self.fetch_messages_ordered(
                        &conn,
                        &start_sql,
                        &[&session_id, &first_id, &(bookend as i64)],
                    )?;
                    let end_sql = format!(
                        "SELECT {cols} FROM messages WHERE session_id = ?1 AND id > ?2 AND length(content) > 0 ORDER BY id DESC LIMIT ?3"
                    );
                    let mut end_rows = self.fetch_messages_ordered(
                        &conn,
                        &end_sql,
                        &[&session_id, &last_id, &(bookend as i64)],
                    )?;
                    end_rows.reverse();
                    bookend_end = end_rows;
                }
            }
        }

        Ok(AnchoredView {
            window: filtered_window,
            messages_before: primitive.messages_before,
            messages_after: primitive.messages_after,
            bookend_start,
            bookend_end,
        })
    }

    /// Browse shape: most recent sessions by activity (upstream `list_recent_sessions_bounded`,
    /// simplified — no recursive compression-chain resolution and no cooperative timeout; the
    /// fork has no compaction rotation yet, so lineage mapping is a no-op).
    pub fn list_recent_sessions_bounded(
        &self,
        limit: i64,
        exclude_sources: &[String],
    ) -> Vec<RecentSession> {
        let conn = self.read_conn();
        let mut sql = String::from(
            r#"SELECT s.id, s.title, s.source, s.started_at,
                      COALESCE(s.last_activity_at, s.started_at) AS last_active,
                      (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id AND m.active = 1) AS message_count,
                      (SELECT substr(m2.content, 1, 160) FROM messages m2
                        WHERE m2.session_id = s.id AND m2.active = 1
                          AND m2.role IN ('user', 'assistant') AND length(COALESCE(m2.content, '')) > 0
                        ORDER BY m2.id ASC LIMIT 1) AS preview
               FROM sessions s WHERE s.archived = 0"#,
        );
        let mut param_refs: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if !exclude_sources.is_empty() {
            let start = param_refs.len();
            for s in exclude_sources {
                param_refs.push(Box::new(s.clone()));
            }
            let placeholders: Vec<String> = (start..param_refs.len())
                .map(|i| format!("?{}", i + 1))
                .collect();
            sql.push_str(&format!(
                " AND s.source NOT IN ({})",
                placeholders.join(", ")
            ));
        }
        param_refs.push(Box::new(limit.max(0)));
        sql.push_str(&format!(
            " ORDER BY last_active DESC, s.started_at DESC, s.id DESC LIMIT ?{}",
            param_refs.len()
        ));

        let mut stmt = match conn.prepare(sql.as_str()) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let refs: Vec<&dyn rusqlite::ToSql> = param_refs.iter().map(|b| b.as_ref()).collect();
        let rows = match stmt.query_map(refs.as_slice(), |row| {
            Ok(RecentSession {
                id: row.get(0)?,
                title: row.get(1)?,
                source: row.get(2)?,
                started_at: row.get(3)?,
                last_active: row.get(4)?,
                message_count: row.get(5)?,
                preview: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        }) {
            Ok(rows) => rows,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for s in rows.flatten() {
            out.push(s);
        }
        out
    }

    /// Message storage state for the scroll guard (upstream `_get_message_storage_state`;
    /// the fork has no `compacted` column, so only `(session_id, active)` is available).
    pub fn get_message_storage_state(&self, message_id: i64) -> Option<(String, bool)> {
        let conn = self.read_conn();
        conn.query_row(
            "SELECT session_id, active FROM messages WHERE id = ?1",
            params![message_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? == 1)),
        )
        .ok()
    }
}

#[cfg(test)]
mod fts_anchored_tests {
    use super::*;
    use hermes_types::Attachment;

    #[test]
    fn get_anchored_view_preserves_attachments_column_without_index_error() {
        let db = StateDb::open_in_memory().unwrap();
        db.create_session("s_att", "chat", Some("qwen3")).unwrap();

        let mk = |uid: &str, role: Role, text: &str, att: Option<Vec<Attachment>>| Message {
            id: uid.to_string(),
            role,
            content: Some(text.to_string()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: att,
            timestamp: chrono::Utc::now(),
        };

        let _id1 = db
            .append_message("s_att", &mk("m1", Role::User, "opening message", None))
            .unwrap();
        let id2 = db
            .append_message(
                "s_att",
                &mk(
                    "m2",
                    Role::User,
                    "anchored with file",
                    Some(vec![Attachment {
                        name: Some("shot.png".into()),
                        mime: Some("image/png".into()),
                        data_url: "data:image/png;base64,AA==".into(),
                        text_content: None,
                        size: Some(42),
                        local_path: None,
                    }]),
                ),
            )
            .unwrap();
        let _id3 = db
            .append_message("s_att", &mk("m3", Role::Assistant, "closing reply", None))
            .unwrap();

        let view = db
            .get_anchored_view("s_att", id2, 1, 1, None)
            .expect("get_anchored_view must parse all 10 columns including attachments");
        let anchor = view
            .window
            .iter()
            .find(|(rid, _)| *rid == id2)
            .expect("anchor present");
        let atts = anchor
            .1
            .attachments
            .as_ref()
            .expect("attachments preserved");
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].name.as_deref(), Some("shot.png"));
        assert_eq!(view.bookend_start.len(), 0);
        assert_eq!(view.bookend_end.len(), 0);
    }

    #[test]
    fn search_messages_excludes_deactivated_messages_and_state_root_dir_respects_scoped_profile() {
        let db = StateDb::open_in_memory().unwrap();
        db.create_session("s_act", "chat", Some("qwen3")).unwrap();
        let active_id = db
            .append_message(
                "s_act",
                &Message {
                    id: "m_active".into(),
                    role: Role::User,
                    content: Some("unique_branch_canary active line".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: None,
                    attachments: None,
                    timestamp: chrono::Utc::now(),
                },
            )
            .unwrap();
        let inactive_id = db
            .append_message(
                "s_act",
                &Message {
                    id: "m_inactive".into(),
                    role: Role::User,
                    content: Some("unique_branch_canary rewound line".into()),
                    reasoning: None,
                    tool_calls: None,
                    tool_call_id: None,
                    name: None,
                    attachments: None,
                    timestamp: chrono::Utc::now(),
                },
            )
            .unwrap();
        db.conn
            .lock()
            .execute("UPDATE messages SET active = 0 WHERE id = ?1", params![inactive_id])
            .unwrap();

        let active_hits = db
            .search_active_messages_with_roles("unique_branch_canary", None, 10)
            .unwrap();
        assert_eq!(active_hits.len(), 1);
        assert_eq!(active_hits[0].id, active_id);

        // Full audit search (`search_messages`) retains soft-deactivated checkpoint history.
        let audit_hits = db.search_messages("unique_branch_canary", 10).unwrap();
        assert_eq!(audit_hits.len(), 2);

        // Scoped named profile DB returns its profile directory from state_root_dir().
        let tmp = tempfile::tempdir().unwrap();
        let profile_dir = tmp.path().join("profiles").join("work");
        let prof_db = std::sync::Arc::new(
            StateDb::open_for_profile("work", profile_dir.join("hermes.db")).unwrap(),
        );
        let resolved = crate::sync_scope_profile_db(prof_db, StateDb::state_root_dir);
        assert_eq!(
            std::fs::canonicalize(&resolved).unwrap(),
            std::fs::canonicalize(&profile_dir).unwrap()
        );
    }
}
