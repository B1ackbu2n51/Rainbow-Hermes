//! Hybrid memory: local vector embeddings + cosine similarity + Reciprocal Rank Fusion (RRF)
//! over SQLite FTS5 hits.

use crate::StateDb;
use crate::types::FtsHit;
use anyhow::Result;
use rusqlite::params;
use std::collections::HashMap;

pub fn encode_f32_le(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn decode_f32_le(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f32::from_le_bytes(*c))
        .collect()
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 { 0.0 } else { dot / denom }
}

impl StateDb {
    pub fn upsert_message_embedding(
        &self,
        message_id: i64,
        model: &str,
        vector: &[f32],
    ) -> Result<()> {
        let conn = self.conn.lock();
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let blob = encode_f32_le(vector);
        conn.execute(
            r#"INSERT INTO message_embeddings (message_id, model, dims, vector, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5)
               ON CONFLICT(message_id) DO UPDATE SET
                   model = excluded.model,
                   dims = excluded.dims,
                   vector = excluded.vector,
                   updated_at = excluded.updated_at"#,
            params![message_id, model, vector.len() as i64, blob, now],
        )?;
        Ok(())
    }

    pub fn search_messages_semantic(&self, query_vec: &[f32], limit: usize) -> Result<Vec<(i64, f32)>> {
        self.search_messages_semantic_for_model(query_vec, None, limit)
    }

    pub fn search_messages_semantic_for_model(
        &self,
        query_vec: &[f32],
        model: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(i64, f32)>> {
        if query_vec.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let dims = query_vec.len() as i64;
        let model_filter: Option<String> = model
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string);
        let conn = self.read_conn();
        let mut param_refs: Vec<&dyn rusqlite::ToSql> = vec![&dims];
        let sql = if let Some(ref m) = model_filter {
            param_refs.push(m);
            "SELECT e.message_id, e.dims, e.vector \
             FROM message_embeddings e \
             JOIN messages m ON m.id = e.message_id \
             WHERE e.dims = ?1 AND m.active = 1 AND e.model = ?2"
        } else {
            "SELECT e.message_id, e.dims, e.vector \
             FROM message_embeddings e \
             JOIN messages m ON m.id = e.message_id \
             WHERE e.dims = ?1 AND m.active = 1"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(param_refs.as_slice(), |row| {
            let id: i64 = row.get(0)?;
            let blob: Vec<u8> = row.get(2)?;
            Ok((id, blob))
        })?;
        let mut scored: Vec<(i64, f32)> = Vec::new();
        for r in rows {
            let (id, blob) = r?;
            let vec = decode_f32_le(&blob);
            let sim = cosine_similarity(query_vec, &vec);
            if sim > 0.0 {
                scored.push((id, sim));
            }
        }
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(limit);
        Ok(scored)
    }

    /// Combines FTS5 keyword hits with semantic vector similarity via Reciprocal Rank Fusion (k=60).
    pub fn hybrid_search_messages(
        &self,
        query: &str,
        query_vec: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<FtsHit>> {
        let cap = limit.max(1);
        let fts_hits = self
            .search_active_messages_with_roles(query, None, (cap * 2) as i64)
            .unwrap_or_default();
        let Some(qvec) = query_vec.filter(|v| !v.is_empty()) else {
            return Ok(fts_hits.into_iter().take(cap).collect());
        };
        let sem_hits = self.search_messages_semantic(qvec, cap * 2).unwrap_or_default();
        if sem_hits.is_empty() {
            return Ok(fts_hits.into_iter().take(cap).collect());
        }

        const RRF_K: f32 = 60.0;
        let mut scores: HashMap<i64, f32> = HashMap::new();
        let mut by_id: HashMap<i64, FtsHit> = HashMap::new();
        for (rank, hit) in fts_hits.into_iter().enumerate() {
            *scores.entry(hit.id).or_insert(0.0) += 1.0 / (RRF_K + (rank as f32) + 1.0);
            by_id.insert(hit.id, hit);
        }
        for (rank, (id, _sim)) in sem_hits.iter().enumerate() {
            *scores.entry(*id).or_insert(0.0) += 1.0 / (RRF_K + (rank as f32) + 1.0);
        }

        let conn = self.read_conn();
        for (id, _) in sem_hits {
            if let std::collections::hash_map::Entry::Vacant(e) = by_id.entry(id)
                && let Ok(hit) = conn.query_row(
                    "SELECT id, session_id, role, tool_name, timestamp, substr(COALESCE(content, ''), 1, 240) FROM messages WHERE id = ?1 AND active = 1",
                    params![id],
                    |row| {
                        Ok(FtsHit {
                            id: row.get(0)?,
                            session_id: row.get(1)?,
                            role: row.get(2)?,
                            tool_name: row.get(3)?,
                            timestamp: row.get(4)?,
                            snippet: row.get(5)?,
                        })
                    },
                )
            {
                e.insert(hit);
            }
        }

        let mut ranked: Vec<(i64, f32)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let mut out = Vec::with_capacity(cap);
        for (id, _) in ranked {
            if let Some(hit) = by_id.remove(&id) {
                out.push(hit);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermes_types::{Message, Role};

    #[test]
    fn hybrid_memory_rrf_surfaces_semantic_match_without_keywords() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("hyb_s", "test", None)?;
        let id1 = db.append_message(
            "hyb_s",
            &Message {
                id: "m1".into(),
                role: Role::User,
                content: Some("Authentication fails on expired JWT tokens".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;
        let id2 = db.append_message(
            "hyb_s",
            &Message {
                id: "m2".into(),
                role: Role::User,
                content: Some("Weather forecast for tomorrow".into()),
                reasoning: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
                attachments: None,
                timestamp: chrono::Utc::now(),
            },
        )?;
        db.upsert_message_embedding(id1, "nomic-embed", &[0.9, 0.1, 0.0])?;
        db.upsert_message_embedding(id2, "nomic-embed", &[0.0, 0.1, 0.9])?;

        // Query shares no keywords with id1, yet semantic vector matches id1 strongly.
        let hits = db.hybrid_search_messages("login session problem", Some(&[0.95, 0.05, 0.0]), 5)?;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, id1);
        Ok(())
    }

    #[test]
    fn semantic_search_excludes_inactive_messages_and_filters_by_model() -> Result<()> {
        let db = StateDb::open_in_memory()?;
        db.create_session("sem_s", "test", None)?;
        let mk = |uid: &str, text: &str| Message {
            id: uid.into(),
            role: Role::User,
            content: Some(text.into()),
            reasoning: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
            attachments: None,
            timestamp: chrono::Utc::now(),
        };
        let id_active_a = db.append_message("sem_s", &mk("m1", "active model a"))?;
        let id_inactive_a = db.append_message("sem_s", &mk("m2", "rewound inactive"))?;
        let id_active_b = db.append_message("sem_s", &mk("m3", "active model b"))?;

        db.upsert_message_embedding(id_active_a, "embed-a", &[1.0, 0.0, 0.0])?;
        db.upsert_message_embedding(id_inactive_a, "embed-a", &[1.0, 0.0, 0.0])?;
        db.upsert_message_embedding(id_active_b, "embed-b", &[1.0, 0.0, 0.0])?;

        db.conn.lock().execute(
            "UPDATE messages SET active = 0 WHERE id = ?1",
            params![id_inactive_a],
        )?;

        let all_active = db.search_messages_semantic(&[1.0, 0.0, 0.0], 10)?;
        let ids: Vec<i64> = all_active.iter().map(|(id, _)| *id).collect();
        assert!(ids.contains(&id_active_a));
        assert!(ids.contains(&id_active_b));
        assert!(!ids.contains(&id_inactive_a));

        let model_a = db.search_messages_semantic_for_model(&[1.0, 0.0, 0.0], Some("embed-a"), 10)?;
        assert_eq!(model_a.len(), 1);
        assert_eq!(model_a[0].0, id_active_a);
        Ok(())
    }
}
