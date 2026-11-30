use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use crate::{PlatformDelivery, StateDb};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InboxMessage {
    pub id: i64,
    pub to_session_id: String,
    pub from_session_id: Option<String>,
    pub content: String,
    pub attachments_json: Option<String>,
    pub status: String,
    pub created_at: f64,
    pub delivered_at: Option<f64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PairingRecord {
    pub code: String,
    pub platform: String,
    pub user_id: String,
    pub chat_id: String,
    pub username: Option<String>,
    pub approved: bool,
    pub created_at: f64,
}

/// Gültigkeitsdauer (TTL) eines ausstehenden Plattform-Pairing-Codes in Sekunden (15 Minuten).
pub const PAIRING_CODE_TTL_SECS: f64 = 900.0;

fn now_unix_secs() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn generate_pairing_code() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // 31 chars
    // Rejection sampling (< 248 = 31 * 8) over uniform CSPRNG bytes eliminates both modulo bias
    // and UUIDv4 fixed-nibble bias at byte positions 6 and 8.
    const LIMIT: u8 = 248;
    let rng = SystemRandom::new();
    let mut code = String::with_capacity(6);
    let mut buf = [0u8; 32];
    while code.len() < 6 {
        if rng.fill(&mut buf).is_err() {
            // Emergency fallback: skip UUIDv4 version/variant bytes 6 and 8 so distribution stays uniform.
            let u = uuid::Uuid::new_v4();
            let ub = u.as_bytes();
            for (idx, &b) in ub.iter().enumerate() {
                if idx != 6 && idx != 8 && b < LIMIT {
                    code.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
                    if code.len() == 6 {
                        break;
                    }
                }
            }
            continue;
        }
        for &b in &buf {
            if b < LIMIT {
                code.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
                if code.len() == 6 {
                    break;
                }
            }
        }
    }
    code
}

impl StateDb {
    pub fn enqueue_inbox_message(
        &self,
        to_session_id: &str,
        from_session_id: Option<&str>,
        content: &str,
        attachments_json: Option<&str>,
    ) -> Result<i64> {
        let now = now_unix_secs();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO session_inbox (to_session_id, from_session_id, content, attachments_json, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'unread', ?5)",
            params![to_session_id, from_session_id, content, attachments_json, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn drain_unread_inbox(&self, to_session_id: &str) -> Result<Vec<InboxMessage>> {
        let now = now_unix_secs();
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let items = {
            let mut stmt = tx.prepare(
                "SELECT id, to_session_id, from_session_id, content, attachments_json, status, created_at, delivered_at
                 FROM session_inbox
                 WHERE to_session_id = ?1 AND status = 'unread'
                 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![to_session_id], |r| {
                Ok(InboxMessage {
                    id: r.get(0)?,
                    to_session_id: r.get(1)?,
                    from_session_id: r.get(2)?,
                    content: r.get(3)?,
                    attachments_json: r.get(4)?,
                    status: r.get(5)?,
                    created_at: r.get(6)?,
                    delivered_at: r.get(7)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        if !items.is_empty() {
            tx.execute(
                "UPDATE session_inbox SET status = 'delivered', delivered_at = ?2
                 WHERE to_session_id = ?1 AND status = 'unread'",
                params![to_session_id, now],
            )?;
        }
        tx.commit()?;
        Ok(items)
    }

    pub fn list_inbox_messages(
        &self,
        to_session_id: &str,
        unread_only: bool,
    ) -> Result<Vec<InboxMessage>> {
        let conn = self.read_conn();
        let sql = if unread_only {
            "SELECT id, to_session_id, from_session_id, content, attachments_json, status, created_at, delivered_at
             FROM session_inbox WHERE to_session_id = ?1 AND status = 'unread' ORDER BY id ASC"
        } else {
            "SELECT id, to_session_id, from_session_id, content, attachments_json, status, created_at, delivered_at
             FROM session_inbox WHERE to_session_id = ?1 ORDER BY id DESC LIMIT 100"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![to_session_id], |r| {
            Ok(InboxMessage {
                id: r.get(0)?,
                to_session_id: r.get(1)?,
                from_session_id: r.get(2)?,
                content: r.get(3)?,
                attachments_json: r.get(4)?,
                status: r.get(5)?,
                created_at: r.get(6)?,
                delivered_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_or_create_pairing_code(
        &self,
        platform: &str,
        user_id: &str,
        chat_id: &str,
        username: Option<&str>,
    ) -> Result<PairingRecord> {
        let platform_norm = platform.trim().to_ascii_lowercase();
        let now = now_unix_secs();
        let cutoff = now - PAIRING_CODE_TTL_SECS;
        let conn = self.conn.lock();
        // Abgelaufene unbestätigte Codes bereinigen
        let _ = conn.execute(
            "DELETE FROM platform_pairing WHERE approved = 0 AND created_at < ?1",
            params![cutoff],
        );
        if let Some(existing) = conn
            .query_row(
                "SELECT code, platform, user_id, chat_id, username, approved, created_at
                 FROM platform_pairing
                 WHERE LOWER(platform) = ?1 AND user_id = ?2 AND approved = 0 AND created_at >= ?3
                 ORDER BY created_at DESC LIMIT 1",
                params![platform_norm, user_id, cutoff],
                |r| {
                    Ok(PairingRecord {
                        code: r.get(0)?,
                        platform: r.get(1)?,
                        user_id: r.get(2)?,
                        chat_id: r.get(3)?,
                        username: r.get(4)?,
                        approved: r.get::<_, i64>(5)? != 0,
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()?
        {
            return Ok(existing);
        }

        let code = generate_pairing_code();
        conn.execute(
            "INSERT INTO platform_pairing (code, platform, user_id, chat_id, username, approved, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![code, platform_norm, user_id, chat_id, username, now],
        )?;
        Ok(PairingRecord {
            code,
            platform: platform_norm,
            user_id: user_id.to_string(),
            chat_id: chat_id.to_string(),
            username: username.map(String::from),
            approved: false,
            created_at: now,
        })
    }

    pub fn approve_pairing_code(&self, code: &str) -> Result<Option<PairingRecord>> {
        self.approve_pairing_code_for_platform(code, None)
    }

    pub fn approve_pairing_code_for_platform(
        &self,
        code: &str,
        expected_platform: Option<&str>,
    ) -> Result<Option<PairingRecord>> {
        let norm = code.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return Ok(None);
        }
        let exp_plat = expected_platform
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cutoff = now_unix_secs() - PAIRING_CODE_TTL_SECS;
        let conn = self.conn.lock();
        let updated = conn.execute(
            "UPDATE platform_pairing SET approved = 1
             WHERE UPPER(code) = ?1 AND approved = 0 AND created_at >= ?2
               AND (?3 IS NULL OR LOWER(platform) = LOWER(?3))",
            params![norm, cutoff, exp_plat],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        conn.query_row(
            "SELECT code, platform, user_id, chat_id, username, approved, created_at
             FROM platform_pairing
             WHERE UPPER(code) = ?1 AND (?2 IS NULL OR LOWER(platform) = LOWER(?2))",
            params![norm, exp_plat],
            |r| {
                Ok(PairingRecord {
                    code: r.get(0)?,
                    platform: r.get(1)?,
                    user_id: r.get(2)?,
                    chat_id: r.get(3)?,
                    username: r.get(4)?,
                    approved: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn is_platform_user_paired(&self, platform: &str, user_id: &str) -> Result<bool> {
        let platform_norm = platform.trim().to_ascii_lowercase();
        let conn = self.read_conn();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM platform_pairing WHERE LOWER(platform) = ?1 AND user_id = ?2 AND approved = 1",
            params![platform_norm, user_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn list_pending_pairings(&self, platform: Option<&str>) -> Result<Vec<PairingRecord>> {
        let cutoff = now_unix_secs() - PAIRING_CODE_TTL_SECS;
        let conn = self.read_conn();
        let mut out = Vec::new();
        if let Some(p) = platform {
            let p_norm = p.trim().to_ascii_lowercase();
            let mut stmt = conn.prepare(
                "SELECT code, platform, user_id, chat_id, username, approved, created_at
                 FROM platform_pairing WHERE approved = 0 AND LOWER(platform) = ?1 AND created_at >= ?2 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![p_norm, cutoff], |r| {
                Ok(PairingRecord {
                    code: r.get(0)?,
                    platform: r.get(1)?,
                    user_id: r.get(2)?,
                    chat_id: r.get(3)?,
                    username: r.get(4)?,
                    approved: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT code, platform, user_id, chat_id, username, approved, created_at
                 FROM platform_pairing WHERE approved = 0 AND created_at >= ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| {
                Ok(PairingRecord {
                    code: r.get(0)?,
                    platform: r.get(1)?,
                    user_id: r.get(2)?,
                    chat_id: r.get(3)?,
                    username: r.get(4)?,
                    approved: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_approved_pairings(&self, platform: Option<&str>) -> Result<Vec<PairingRecord>> {
        let conn = self.read_conn();
        let mut out = Vec::new();
        if let Some(p) = platform {
            let p_trimmed = p.trim();
            let mut stmt = conn.prepare(
                "SELECT code, platform, user_id, chat_id, username, approved, created_at
                 FROM platform_pairing WHERE approved = 1 AND LOWER(platform) = LOWER(?1) ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![p_trimmed], |r| {
                Ok(PairingRecord {
                    code: r.get(0)?,
                    platform: r.get(1)?,
                    user_id: r.get(2)?,
                    chat_id: r.get(3)?,
                    username: r.get(4)?,
                    approved: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT code, platform, user_id, chat_id, username, approved, created_at
                 FROM platform_pairing WHERE approved = 1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(PairingRecord {
                    code: r.get(0)?,
                    platform: r.get(1)?,
                    user_id: r.get(2)?,
                    chat_id: r.get(3)?,
                    username: r.get(4)?,
                    approved: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn revoke_platform_pairing(&self, platform: &str, user_id: &str) -> Result<bool> {
        let conn = self.conn.lock();
        let deleted = conn.execute(
            "DELETE FROM platform_pairing WHERE LOWER(platform) = LOWER(?1) AND user_id = ?2 AND approved = 1",
            params![platform.trim(), user_id.trim()],
        )?;
        Ok(deleted > 0)
    }

    pub fn list_retryable_platform_deliveries(
        &self,
        max_age_secs: f64,
        limit: i64,
    ) -> Result<Vec<PlatformDelivery>> {
        let cutoff = now_unix_secs() - max_age_secs.max(0.0);
        let conn = self.read_conn();
        let mut stmt = conn.prepare(
            "SELECT id, platform, chat_id, user_id, content, status, error, created_at, delivered_at
             FROM platform_deliveries
             WHERE status = 'failed' AND created_at >= ?1
             ORDER BY created_at ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![cutoff, limit.max(1)], |r| {
            Ok(PlatformDelivery {
                id: r.get(0)?,
                platform: r.get(1)?,
                chat_id: r.get(2)?,
                user_id: r.get(3)?,
                content: r.get(4)?,
                status: r.get(5)?,
                error: r.get(6)?,
                created_at: r.get(7)?,
                delivered_at: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_enqueue_and_drain_once() {
        let db = StateDb::open_in_memory().unwrap();
        let id = db
            .enqueue_inbox_message("sess-b", Some("sess-a"), "Hallo B", None)
            .unwrap();
        assert!(id > 0);
        let drained = db.drain_unread_inbox("sess-b").unwrap();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].content, "Hallo B");
        assert_eq!(drained[0].from_session_id.as_deref(), Some("sess-a"));
        // Zweites Drain liefert leer (bereits zugestellt)
        assert!(db.drain_unread_inbox("sess-b").unwrap().is_empty());
    }

    #[test]
    fn pairing_code_create_reuse_and_approve() {
        let db = StateDb::open_in_memory().unwrap();
        assert!(!db.is_platform_user_paired("telegram", "u42").unwrap());
        let p1 = db
            .get_or_create_pairing_code("telegram", "u42", "c42", Some("alice"))
            .unwrap();
        let p2 = db
            .get_or_create_pairing_code("telegram", "u42", "c42", Some("alice"))
            .unwrap();
        assert_eq!(p1.code, p2.code);
        assert_eq!(db.list_pending_pairings(Some("telegram")).unwrap().len(), 1);

        let approved = db
            .approve_pairing_code(&p1.code.to_lowercase())
            .unwrap()
            .expect("approved record");
        assert!(approved.approved);
        assert!(db.is_platform_user_paired("telegram", "u42").unwrap());
        assert!(db.list_pending_pairings(None).unwrap().is_empty());

        let approved_list = db.list_approved_pairings(Some("telegram")).unwrap();
        assert_eq!(approved_list.len(), 1);
        assert_eq!(approved_list[0].user_id, "u42");
        // Case-insensitive platform lookup on list_approved_pairings
        let approved_upper = db.list_approved_pairings(Some("TELEGRAM")).unwrap();
        assert_eq!(approved_upper.len(), 1);

        // Atomic approve_pairing_code_for_platform must leave wrong-platform pending row untouched
        let p_other = db
            .get_or_create_pairing_code("matrix", "u_mat", "c_mat", Some("carol"))
            .unwrap();
        assert!(
            db.approve_pairing_code_for_platform(&p_other.code, Some("discord"))
                .unwrap()
                .is_none()
        );
        assert!(!db.is_platform_user_paired("matrix", "u_mat").unwrap());
        assert!(
            db.approve_pairing_code_for_platform(&p_other.code, Some("MATRIX"))
                .unwrap()
                .is_some()
        );
        assert!(db.is_platform_user_paired("matrix", "u_mat").unwrap());

        // Revoke removes approval immediately
        assert!(db.revoke_platform_pairing("telegram", "u42").unwrap());
        assert!(!db.is_platform_user_paired("telegram", "u42").unwrap());
        assert!(db.list_approved_pairings(Some("telegram")).unwrap().is_empty());
        assert!(!db.revoke_platform_pairing("telegram", "u42").unwrap());
    }

    #[test]
    fn pairing_code_expires_after_15_minute_ttl() {
        let db = StateDb::open_in_memory().unwrap();
        let p = db
            .get_or_create_pairing_code("discord", "u99", "c99", Some("bob"))
            .unwrap();
        assert!(p.code.len() >= 6);

        // Backdate created_at beyond 15-minute (900s) TTL
        {
            let conn = db.conn.lock();
            conn.execute(
                "UPDATE platform_pairing SET created_at = created_at - 1200 WHERE code = ?1",
                params![p.code],
            )
            .unwrap();
        }

        // Expired code must NOT appear in pending list and must NOT be approvable
        assert!(db.list_pending_pairings(Some("discord")).unwrap().is_empty());
        assert!(db.approve_pairing_code(&p.code).unwrap().is_none());
        assert!(!db.is_platform_user_paired("discord", "u99").unwrap());
    }
}
