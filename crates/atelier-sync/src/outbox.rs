//! Local SQLite sync state & offline outbox (`<data_dir>/sync_state.db`) for RFC-07 §4.3.
//!
//! Tracks per-scope cursors (`last_seq`), per-item revisions & content hashes, pending offline
//! mutations, and L3 audit upload watermarks (never stores plaintext secrets).

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalItemState {
    pub namespace: String,
    pub item_id: String,
    pub rev: i64,
    pub content_sha256: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    pub namespace: String,
    pub item_id: String,
    pub payload_bytes: Option<Vec<u8>>,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWatermark {
    pub last_file: String,
    pub last_offset: u64,
    pub last_segment_hash_hex: String,
}

pub struct SyncStateStore {
    conn: Connection,
}

const STATE_SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS scope_cursors (
    scope_id      TEXT PRIMARY KEY,
    last_seq      INTEGER NOT NULL DEFAULT 0,
    current_epoch INTEGER NOT NULL DEFAULT 1,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS item_states (
    scope_id       TEXT NOT NULL,
    namespace      TEXT NOT NULL,
    item_id        TEXT NOT NULL,
    rev            INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    deleted        INTEGER NOT NULL DEFAULT 0,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (scope_id, namespace, item_id)
);

CREATE TABLE IF NOT EXISTS outbox_queue (
    scope_id        TEXT NOT NULL,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    payload_bytes   BLOB,
    deleted         INTEGER NOT NULL DEFAULT 0,
    enqueued_at     TEXT NOT NULL,
    PRIMARY KEY (scope_id, namespace, item_id)
);

CREATE TABLE IF NOT EXISTS audit_watermarks (
    scope_id              TEXT NOT NULL,
    segment_type          TEXT NOT NULL,
    last_file             TEXT NOT NULL DEFAULT '',
    last_offset           INTEGER NOT NULL DEFAULT 0,
    last_segment_hash_hex TEXT NOT NULL,
    updated_at            TEXT NOT NULL,
    PRIMARY KEY (scope_id, segment_type)
);
"#;

impl SyncStateStore {
    pub fn open(data_dir: &Path) -> Result<Self, rusqlite::Error> {
        let _ = std::fs::create_dir_all(data_dir);
        let path = data_dir.join("sync_state.db");
        let conn = Connection::open(path)?;
        conn.execute_batch(STATE_SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn get_cursor(&self, scope_id: Uuid) -> Result<(i64, u32), rusqlite::Error> {
        let row = self
            .conn
            .query_row(
                "SELECT last_seq, current_epoch FROM scope_cursors WHERE scope_id = ?1",
                params![scope_id.to_string()],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((seq, epoch)) => (seq, epoch.max(1) as u32),
            None => (0, 1),
        })
    }

    pub fn set_cursor(
        &self,
        scope_id: Uuid,
        last_seq: i64,
        current_epoch: u32,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO scope_cursors (scope_id, last_seq, current_epoch, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scope_id) DO UPDATE SET
               last_seq = MAX(scope_cursors.last_seq, excluded.last_seq),
               current_epoch = excluded.current_epoch,
               updated_at = excluded.updated_at",
            params![
                scope_id.to_string(),
                last_seq,
                current_epoch as i64,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn list_item_states(
        &self,
        scope_id: Uuid,
    ) -> Result<BTreeMap<(String, String), LocalItemState>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT namespace, item_id, rev, content_sha256, deleted FROM item_states WHERE scope_id = ?1",
        )?;
        let rows = stmt.query_map(params![scope_id.to_string()], |r| {
            Ok(LocalItemState {
                namespace: r.get(0)?,
                item_id: r.get(1)?,
                rev: r.get(2)?,
                content_sha256: r.get(3)?,
                deleted: r.get::<_, i32>(4)? != 0,
            })
        })?;
        let mut map = BTreeMap::new();
        for r in rows {
            let st = r?;
            map.insert((st.namespace.clone(), st.item_id.clone()), st);
        }
        Ok(map)
    }

    pub fn upsert_item_state(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
        content_sha256: &str,
        deleted: bool,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO item_states (scope_id, namespace, item_id, rev, content_sha256, deleted, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
               rev = excluded.rev,
               content_sha256 = excluded.content_sha256,
               deleted = excluded.deleted,
               updated_at = excluded.updated_at",
            params![
                scope_id.to_string(),
                namespace,
                item_id,
                rev,
                content_sha256,
                deleted as i32,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn enqueue_outbox(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        payload: Option<&[u8]>,
        deleted: bool,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO outbox_queue (scope_id, namespace, item_id, payload_bytes, deleted, enqueued_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
               payload_bytes = excluded.payload_bytes,
               deleted = excluded.deleted,
               enqueued_at = excluded.enqueued_at",
            params![
                scope_id.to_string(),
                namespace,
                item_id,
                payload,
                deleted as i32,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn list_outbox(&self, scope_id: Uuid) -> Result<Vec<OutboxEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT namespace, item_id, payload_bytes, deleted FROM outbox_queue WHERE scope_id = ?1 ORDER BY enqueued_at ASC",
        )?;
        let rows = stmt.query_map(params![scope_id.to_string()], |r| {
            Ok(OutboxEntry {
                namespace: r.get(0)?,
                item_id: r.get(1)?,
                payload_bytes: r.get(2)?,
                deleted: r.get::<_, i32>(3)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_outbox(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "DELETE FROM outbox_queue WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3",
            params![scope_id.to_string(), namespace, item_id],
        )?;
        Ok(())
    }

    pub fn get_audit_watermark(
        &self,
        scope_id: Uuid,
        segment_type: &str,
    ) -> Result<AuditWatermark, rusqlite::Error> {
        let row = self
            .conn
            .query_row(
                "SELECT last_file, last_offset, last_segment_hash_hex FROM audit_watermarks WHERE scope_id = ?1 AND segment_type = ?2",
                params![scope_id.to_string(), segment_type],
                |r| {
                    Ok(AuditWatermark {
                        last_file: r.get(0)?,
                        last_offset: r.get::<_, i64>(1)?.max(0) as u64,
                        last_segment_hash_hex: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_else(|| AuditWatermark {
            last_file: String::new(),
            last_offset: 0,
            last_segment_hash_hex: "00".repeat(32),
        }))
    }

    pub fn set_audit_watermark(
        &self,
        scope_id: Uuid,
        segment_type: &str,
        wm: &AuditWatermark,
    ) -> Result<(), rusqlite::Error> {
        self.conn.execute(
            "INSERT INTO audit_watermarks (scope_id, segment_type, last_file, last_offset, last_segment_hash_hex, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(scope_id, segment_type) DO UPDATE SET
               last_file = excluded.last_file,
               last_offset = excluded.last_offset,
               last_segment_hash_hex = excluded.last_segment_hash_hex,
               updated_at = excluded.updated_at",
            params![
                scope_id.to_string(),
                segment_type,
                wm.last_file,
                wm.last_offset as i64,
                wm.last_segment_hash_hex,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }
}
