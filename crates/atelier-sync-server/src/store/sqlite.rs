//! Complete SQLite implementation of the RFC-07 persistence layer (WAL mode, foreign keys ON).
//! Enables zero-dependency single-binary self-hosting and full end-to-end automated testing.

use super::{
    BlobRecord, CreateDeviceParams, CreateShareParams, PendingBlobRecord, PushParams,
    RegisterUserParams, RetentionSweepReport, RevisionGcCandidate, SecurityAuditInput,
    StoredAuditSegmentInput, StoredInternalShareFetch, StoredShareRow, StoredUserAuth,
    select_revisions_to_prune,
};
use crate::error::{AppError, AppResult};
use crate::jwt::random_token_b64url;
use atelier_sync_proto::{
    Argon2Params, AuditSegmentMeta, AuditSegmentType, ChangeRecord, DeviceInfo, KeyBundleDto,
    OrgInfo, OrgRole, PushAcceptedItem, PushConflictItem, PushResponse, RetentionPolicyDto,
    RevisionDetailDto, RevisionSummaryDto, ScopeInfo, ScopeKeyGrantDto, ScopeKeyGrantInput,
    ScopeKind, ScopeRole, SecurityAuditLogDto, ShareAccessKdfParams, ShareMode, ShareSummaryDto,
    TrashItemDto,
    api::{UpdateOrgPolicyRequest, UserPublicIdentityDto},
    constant_time_eq,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

const SQLITE_SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS orgs (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL,
    allow_public_share      INTEGER NOT NULL DEFAULT 1,
    allow_ai_exclude_share  INTEGER NOT NULL DEFAULT 0,
    storage_quota_bytes     INTEGER NOT NULL DEFAULT 10737418240,
    created_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id                      TEXT PRIMARY KEY,
    email                   TEXT UNIQUE NOT NULL,
    display_name            TEXT NOT NULL DEFAULT '',
    auth_verifier           BLOB NOT NULL,
    server_auth_salt        BLOB NOT NULL,
    client_kdf_salt         BLOB NOT NULL,
    client_kdf_params_json  TEXT NOT NULL,
    storage_quota_bytes     INTEGER NOT NULL DEFAULT 2147483648,
    status                  TEXT NOT NULL DEFAULT 'active',
    created_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS org_members (
    org_id      TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    joined_at   TEXT NOT NULL,
    revoked_at  TEXT,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_key_bundles (
    user_id                 TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_root_bundle   BLOB NOT NULL,
    recovery_bundle         BLOB NOT NULL,
    sign_pub_key            BLOB NOT NULL,
    box_pub_key             BLOB NOT NULL,
    key_version             INTEGER NOT NULL DEFAULT 1,
    updated_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name         TEXT NOT NULL,
    device_os           TEXT NOT NULL,
    app_version         TEXT NOT NULL DEFAULT '',
    device_pub_key      BLOB NOT NULL,
    refresh_token_hash  BLOB NOT NULL,
    last_seen_at        TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    revoked_at          TEXT
);

CREATE TABLE IF NOT EXISTS scopes (
    id              TEXT PRIMARY KEY,
    org_id          TEXT REFERENCES orgs(id) ON DELETE CASCADE,
    owner_user_id   TEXT NOT NULL REFERENCES users(id),
    kind            TEXT NOT NULL,
    name_ciphertext BLOB NOT NULL,
    head_seq        INTEGER NOT NULL DEFAULT 0,
    current_epoch   INTEGER NOT NULL DEFAULT 1,
    used_bytes      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_members (
    scope_id    TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    joined_at   TEXT NOT NULL,
    revoked_at  TEXT,
    PRIMARY KEY (scope_id, user_id)
);

CREATE TABLE IF NOT EXISTS scope_key_grants (
    scope_id        TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_epoch       INTEGER NOT NULL,
    ephemeral_pub   BLOB NOT NULL,
    wrapped_key     BLOB NOT NULL,
    granted_by      TEXT NOT NULL REFERENCES users(id),
    grant_sig       BLOB NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (scope_id, user_id, key_epoch)
);

CREATE TABLE IF NOT EXISTS sync_items (
    scope_id        TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             INTEGER NOT NULL,
    seq             INTEGER NOT NULL,
    key_epoch       INTEGER NOT NULL,
    envelope        BLOB,
    blob_chunks     TEXT NOT NULL DEFAULT '[]',
    payload_bytes   INTEGER NOT NULL,
    deleted_at      TEXT,
    updated_by_user TEXT NOT NULL REFERENCES users(id),
    updated_by_dev  TEXT NOT NULL REFERENCES devices(id),
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (scope_id, namespace, item_id)
);
CREATE INDEX IF NOT EXISTS idx_sync_items_seq ON sync_items (scope_id, seq);

CREATE TABLE IF NOT EXISTS item_revisions (
    scope_id        TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             INTEGER NOT NULL,
    seq             INTEGER NOT NULL,
    key_epoch       INTEGER NOT NULL,
    envelope        BLOB,
    blob_chunks     TEXT NOT NULL DEFAULT '[]',
    payload_bytes   INTEGER NOT NULL,
    deleted         INTEGER NOT NULL DEFAULT 0,
    pinned          INTEGER NOT NULL DEFAULT 0,
    updated_by_user TEXT NOT NULL REFERENCES users(id),
    updated_by_dev  TEXT NOT NULL REFERENCES devices(id),
    created_at      TEXT NOT NULL,
    PRIMARY KEY (scope_id, namespace, item_id, rev)
);

CREATE TABLE IF NOT EXISTS blobs (
    scope_id            TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    chunk_id            TEXT NOT NULL,
    storage_key         TEXT NOT NULL UNIQUE,
    cipher_sha256       BLOB NOT NULL,
    size_bytes          INTEGER NOT NULL,
    ref_count           INTEGER NOT NULL DEFAULT 0,
    committed           INTEGER NOT NULL DEFAULT 0,
    unreferenced_since  TEXT,
    created_at          TEXT NOT NULL,
    PRIMARY KEY (scope_id, chunk_id)
);

CREATE TABLE IF NOT EXISTS audit_segments (
    id              TEXT PRIMARY KEY,
    scope_id        TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    segment_type    TEXT NOT NULL,
    key_epoch       INTEGER NOT NULL,
    time_from       TEXT NOT NULL,
    time_to         TEXT NOT NULL,
    entry_count     INTEGER NOT NULL,
    prev_hash       BLOB NOT NULL,
    segment_hash    BLOB NOT NULL,
    device_sig      BLOB NOT NULL,
    storage_key     TEXT NOT NULL UNIQUE,
    size_bytes      INTEGER NOT NULL,
    retain_until    TEXT NOT NULL,
    uploaded_by     TEXT NOT NULL REFERENCES users(id),
    uploaded_dev    TEXT NOT NULL REFERENCES devices(id),
    committed       INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    id                      TEXT PRIMARY KEY,
    scope_id                TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    creator_user_id         TEXT NOT NULL REFERENCES users(id),
    mode                    TEXT NOT NULL,
    encrypted_manifest      BLOB NOT NULL,
    blob_keys               TEXT NOT NULL DEFAULT '[]',
    total_bytes             INTEGER NOT NULL,
    access_code_salt        BLOB,
    access_code_verifier    BLOB,
    access_code_params_json TEXT,
    max_views               INTEGER,
    view_count              INTEGER NOT NULL DEFAULT 0,
    expires_at              TEXT,
    revoked_at              TEXT,
    allow_download          INTEGER NOT NULL DEFAULT 1,
    committed               INTEGER NOT NULL DEFAULT 0,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS share_grants (
    share_id        TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    target_user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ephemeral_pub   BLOB NOT NULL,
    wrapped_key     BLOB NOT NULL,
    grant_sig       BLOB NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (share_id, target_user_id)
);

CREATE TABLE IF NOT EXISTS retention_policies (
    scope_id                TEXT PRIMARY KEY REFERENCES scopes(id) ON DELETE CASCADE,
    soft_delete_days        INTEGER NOT NULL DEFAULT 30,
    full_revision_days      INTEGER NOT NULL DEFAULT 7,
    daily_revision_days     INTEGER NOT NULL DEFAULT 30,
    weekly_revision_days    INTEGER NOT NULL DEFAULT 365,
    audit_retain_days       INTEGER NOT NULL DEFAULT 180,
    bulk_delete_ratio_pct   INTEGER NOT NULL DEFAULT 30,
    bulk_delete_min_items   INTEGER NOT NULL DEFAULT 20
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope_id        TEXT NOT NULL,
    idem_key        TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body   TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (scope_id, idem_key)
);

CREATE TABLE IF NOT EXISTS bulk_delete_challenges (
    token           TEXT PRIMARY KEY,
    scope_id        TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delete_count    INTEGER NOT NULL,
    expires_at      TEXT NOT NULL,
    used_at         TEXT
);

CREATE TABLE IF NOT EXISTS security_audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      TEXT,
    scope_id    TEXT,
    actor_user  TEXT,
    actor_dev   TEXT,
    action      TEXT NOT NULL,
    target_id   TEXT,
    client_ip   TEXT,
    meta_json   TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);
"#;

fn ts_str(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339()
}

fn parse_ts(s: &str) -> AppResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(AppError::internal)
}

fn parse_uuid(s: &str) -> AppResult<Uuid> {
    Uuid::parse_str(s).map_err(AppError::internal)
}

fn decode_b64_field(s: &str, name: &str) -> AppResult<Vec<u8>> {
    B64.decode(s)
        .map_err(|_| AppError::bad_request(format!("invalid base64 in {name}")))
}

impl SqliteStore {
    pub fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(AppError::internal)?;
        }
        let conn = Connection::open(path).map_err(AppError::internal)?;
        conn.execute_batch(SQLITE_SCHEMA).map_err(AppError::internal)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn health_check(&self) -> AppResult<()> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db mutex poisoned"))?;
        conn.query_row("SELECT 1", [], |_| Ok(()))
            .map_err(AppError::internal)
    }

    pub fn register_user(&self, p: RegisterUserParams) -> AppResult<()> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now = ts_str(Utc::now());
        let email = p.email.trim().to_ascii_lowercase();

        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE email = ?1)",
                params![email],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?;
        if exists {
            return Err(AppError::conflict("email already registered"));
        }

        let kdf_json = serde_json::to_string(&p.client_kdf_params).map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO users (id, email, display_name, auth_verifier, server_auth_salt, client_kdf_salt, client_kdf_params_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                p.user_id.to_string(),
                email,
                p.display_name,
                p.auth_verifier,
                p.server_auth_salt,
                p.client_kdf_salt,
                kdf_json,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO user_key_bundles (user_id, encrypted_root_bundle, recovery_bundle, sign_pub_key, box_pub_key, key_version, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![
                p.user_id.to_string(),
                p.encrypted_root_bundle,
                p.recovery_bundle,
                p.sign_pub_key,
                p.box_pub_key,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO devices (id, user_id, device_name, device_os, app_version, device_pub_key, refresh_token_hash, last_seen_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                p.device_id.to_string(),
                p.user_id.to_string(),
                p.device_name,
                p.device_os,
                p.app_version,
                p.device_pub_key,
                p.refresh_token_hash,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO scopes (id, org_id, owner_user_id, kind, name_ciphertext, head_seq, current_epoch, used_bytes, created_at)
             VALUES (?1, NULL, ?2, 'personal', ?3, 0, 1, 0, ?4)",
            params![
                p.personal_scope_id.to_string(),
                p.user_id.to_string(),
                p.personal_scope_name_ct,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role, joined_at) VALUES (?1, ?2, 'owner', ?3)",
            params![p.personal_scope_id.to_string(), p.user_id.to_string(), now],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO retention_policies (scope_id) VALUES (?1)",
            params![p.personal_scope_id.to_string()],
        )
        .map_err(AppError::internal)?;

        let eph = decode_b64_field(&p.personal_scope_grant.ephemeral_pub_b64, "ephemeral_pub_b64")?;
        let wrapped = decode_b64_field(&p.personal_scope_grant.wrapped_key_b64, "wrapped_key_b64")?;
        let sig = decode_b64_field(&p.personal_scope_grant.grant_sig_b64, "grant_sig_b64")?;
        tx.execute(
            "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?2, ?6, ?7)",
            params![
                p.personal_scope_id.to_string(),
                p.user_id.to_string(),
                p.personal_scope_grant.key_epoch as i64,
                eph,
                wrapped,
                sig,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.commit().map_err(AppError::internal)?;
        Ok(())
    }

    pub fn find_user_by_email(&self, email: &str) -> AppResult<Option<StoredUserAuth>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let norm = email.trim().to_ascii_lowercase();
        let row = conn
            .query_row(
                "SELECT id, email, display_name, auth_verifier, server_auth_salt, client_kdf_salt, client_kdf_params_json, storage_quota_bytes, status
                 FROM users WHERE email = ?1",
                params![norm],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?;

        match row {
            None => Ok(None),
            Some((id, email, display_name, auth_verifier, server_auth_salt, client_kdf_salt, kdf_json, quota, status)) => {
                let kdf_params: Argon2Params =
                    serde_json::from_str(&kdf_json).map_err(AppError::internal)?;
                Ok(Some(StoredUserAuth {
                    id: parse_uuid(&id)?,
                    email,
                    display_name,
                    auth_verifier,
                    server_auth_salt,
                    client_kdf_salt,
                    client_kdf_params: kdf_params,
                    storage_quota_bytes: quota,
                    status,
                }))
            }
        }
    }

    pub fn find_user_public_by_email(&self, email: &str) -> AppResult<Option<UserPublicIdentityDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let norm = email.trim().to_ascii_lowercase();
        let row = conn
            .query_row(
                "SELECT u.id, u.email, u.display_name, kb.sign_pub_key, kb.box_pub_key
                 FROM users u JOIN user_key_bundles kb ON u.id = kb.user_id
                 WHERE u.email = ?1 AND u.status = 'active'",
                params![norm],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?;

        match row {
            None => Ok(None),
            Some((id, email, display_name, sign_pub, box_pub)) => Ok(Some(UserPublicIdentityDto {
                user_id: parse_uuid(&id)?,
                email,
                display_name,
                sign_pub_key_b64: B64.encode(sign_pub),
                box_pub_key_b64: B64.encode(box_pub),
            })),
        }
    }

    pub fn create_device(&self, p: CreateDeviceParams) -> AppResult<()> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let now = ts_str(Utc::now());
        conn.execute(
            "INSERT INTO devices (id, user_id, device_name, device_os, app_version, device_pub_key, refresh_token_hash, last_seen_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                p.device_id.to_string(),
                p.user_id.to_string(),
                p.device_name,
                p.device_os,
                p.app_version,
                p.device_pub_key,
                p.refresh_token_hash,
                now
            ],
        )
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub fn verify_active_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let active: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM devices WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL)",
                params![device_id.to_string(), user_id.to_string()],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?;
        if active {
            let _ = conn.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                params![ts_str(Utc::now()), device_id.to_string()],
            );
        }
        Ok(active)
    }

    pub fn get_device_pub_key(&self, user_id: Uuid, device_id: Uuid) -> AppResult<Vec<u8>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        conn.query_row(
            "SELECT device_pub_key FROM devices WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
            params![device_id.to_string(), user_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(AppError::internal)?
        .ok_or_else(AppError::device_revoked)
    }

    pub fn list_devices(&self, user_id: Uuid, current_device_id: Uuid) -> AppResult<Vec<DeviceInfo>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, device_name, device_os, app_version, last_seen_at, created_at, revoked_at
                 FROM devices WHERE user_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![user_id.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(AppError::internal)?;

        let mut out = Vec::new();
        for row in rows {
            let (id_s, name, os, ver, seen, created, revoked) = row.map_err(AppError::internal)?;
            let id = parse_uuid(&id_s)?;
            out.push(DeviceInfo {
                id,
                device_name: name,
                device_os: os,
                app_version: ver,
                last_seen_at: parse_ts(&seen)?,
                created_at: parse_ts(&created)?,
                revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
                is_current: id == current_device_id,
            });
        }
        Ok(out)
    }

    pub fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let n = conn
            .execute(
                "UPDATE devices SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![ts_str(Utc::now()), device_id.to_string(), user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        Ok(n > 0)
    }

    pub fn rotate_refresh_token(
        &self,
        old_hash: &[u8],
        new_hash: &[u8],
    ) -> AppResult<Option<(Uuid, Uuid)>> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let row = tx
            .query_row(
                "SELECT id, user_id FROM devices WHERE refresh_token_hash = ?1 AND revoked_at IS NULL",
                params![old_hash],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(AppError::internal)?;
        let Some((dev_s, uid_s)) = row else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE devices SET refresh_token_hash = ?1, last_seen_at = ?2 WHERE id = ?3",
            params![new_hash, ts_str(Utc::now()), dev_s],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(Some((parse_uuid(&uid_s)?, parse_uuid(&dev_s)?)))
    }

    pub fn get_key_bundle(&self, user_id: Uuid) -> AppResult<KeyBundleDto> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let row = conn
            .query_row(
                "SELECT encrypted_root_bundle, recovery_bundle, sign_pub_key, box_pub_key, key_version, updated_at
                 FROM user_key_bundles WHERE user_id = ?1",
                params![user_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("key bundle not found"))?;
        Ok(KeyBundleDto {
            user_id,
            encrypted_root_bundle_b64: B64.encode(row.0),
            recovery_bundle_b64: B64.encode(row.1),
            sign_pub_key_b64: B64.encode(row.2),
            box_pub_key_b64: B64.encode(row.3),
            key_version: row.4,
            updated_at: parse_ts(&row.5)?,
        })
    }

    pub fn update_key_bundle(
        &self,
        user_id: Uuid,
        encrypted_root_bundle: Vec<u8>,
        recovery_bundle: Option<Vec<u8>>,
        new_auth_verifier: Option<(Vec<u8>, Vec<u8>)>,
        new_client_kdf: Option<(Vec<u8>, Argon2Params)>,
    ) -> AppResult<KeyBundleDto> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now = ts_str(Utc::now());
        if let Some(rec) = recovery_bundle {
            tx.execute(
                "UPDATE user_key_bundles SET encrypted_root_bundle = ?1, recovery_bundle = ?2, key_version = key_version + 1, updated_at = ?3 WHERE user_id = ?4",
                params![encrypted_root_bundle, rec, now, user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        } else {
            tx.execute(
                "UPDATE user_key_bundles SET encrypted_root_bundle = ?1, key_version = key_version + 1, updated_at = ?2 WHERE user_id = ?3",
                params![encrypted_root_bundle, now, user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        if let Some((verifier, salt)) = new_auth_verifier {
            tx.execute(
                "UPDATE users SET auth_verifier = ?1, server_auth_salt = ?2 WHERE id = ?3",
                params![verifier, salt, user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        if let Some((salt, kdf_params)) = new_client_kdf {
            let kdf_json = serde_json::to_string(&kdf_params).map_err(AppError::internal)?;
            tx.execute(
                "UPDATE users SET client_kdf_salt = ?1, client_kdf_params_json = ?2 WHERE id = ?3",
                params![salt, kdf_json, user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        tx.commit().map_err(AppError::internal)?;
        drop(conn);
        self.get_key_bundle(user_id)
    }

    pub fn create_org(
        &self,
        owner_id: Uuid,
        name: String,
        allow_public_share: bool,
        allow_ai_exclude_share: bool,
        storage_quota_bytes: i64,
    ) -> AppResult<OrgInfo> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let org_id = Uuid::new_v4();
        let now_dt = Utc::now();
        let now = ts_str(now_dt);
        tx.execute(
            "INSERT INTO orgs (id, name, allow_public_share, allow_ai_exclude_share, storage_quota_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                org_id.to_string(),
                name,
                allow_public_share as i32,
                allow_ai_exclude_share as i32,
                storage_quota_bytes,
                now
            ],
        )
        .map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES (?1, ?2, 'owner', ?3)",
            params![org_id.to_string(), owner_id.to_string(), now],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(OrgInfo {
            id: org_id,
            name,
            role: OrgRole::Owner,
            allow_public_share,
            allow_ai_exclude_share,
            storage_quota_bytes,
            created_at: now_dt,
        })
    }

    pub fn list_orgs(&self, user_id: Uuid) -> AppResult<Vec<OrgInfo>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT o.id, o.name, m.role, o.allow_public_share, o.allow_ai_exclude_share, o.storage_quota_bytes, o.created_at
                 FROM orgs o JOIN org_members m ON o.id = m.org_id
                 WHERE m.user_id = ?1 AND m.revoked_at IS NULL ORDER BY o.created_at ASC",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![user_id.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i32>(3)?,
                    r.get::<_, i32>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, role_s, pub_s, ai_s, quota, created) = row.map_err(AppError::internal)?;
            out.push(OrgInfo {
                id: parse_uuid(&id)?,
                name,
                role: OrgRole::parse(&role_s).unwrap_or(OrgRole::Member),
                allow_public_share: pub_s != 0,
                allow_ai_exclude_share: ai_s != 0,
                storage_quota_bytes: quota,
                created_at: parse_ts(&created)?,
            });
        }
        Ok(out)
    }

    pub fn update_org_policy(
        &self,
        org_id: Uuid,
        actor_id: Uuid,
        req: UpdateOrgPolicyRequest,
    ) -> AppResult<OrgInfo> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let role_s: Option<String> = tx
            .query_row(
                "SELECT role FROM org_members WHERE org_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                params![org_id.to_string(), actor_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(AppError::internal)?;
        let role = role_s
            .as_deref()
            .and_then(OrgRole::parse)
            .ok_or_else(|| AppError::forbidden("not a member of this organization"))?;
        if !role.can_manage() {
            return Err(AppError::forbidden("org owner/admin required"));
        }

        let (name, mut allow_pub, mut allow_ai, mut quota, created): (String, i32, i32, i64, String) =
            tx.query_row(
                "SELECT name, allow_public_share, allow_ai_exclude_share, storage_quota_bytes, created_at FROM orgs WHERE id = ?1",
                params![org_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(AppError::internal)?;
        if let Some(v) = req.allow_public_share {
            allow_pub = v as i32;
        }
        if let Some(v) = req.allow_ai_exclude_share {
            allow_ai = v as i32;
        }
        if let Some(v) = req.storage_quota_bytes {
            quota = v.max(1024 * 1024);
        }
        tx.execute(
            "UPDATE orgs SET allow_public_share = ?1, allow_ai_exclude_share = ?2, storage_quota_bytes = ?3 WHERE id = ?4",
            params![allow_pub, allow_ai, quota, org_id.to_string()],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(OrgInfo {
            id: org_id,
            name,
            role,
            allow_public_share: allow_pub != 0,
            allow_ai_exclude_share: allow_ai != 0,
            storage_quota_bytes: quota,
            created_at: parse_ts(&created)?,
        })
    }

    /// Returns `(allow_public_share, allow_ai_exclude_share)` for a scope.
    /// Personal scopes default to `(true, true)` (explicit client confirmation still required);
    /// Org scopes enforce the organization policy strictly.
    pub fn get_scope_share_policy(&self, scope_id: Uuid) -> AppResult<(bool, bool)> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let row = conn
            .query_row(
                "SELECT o.allow_public_share, o.allow_ai_exclude_share
                 FROM scopes s LEFT JOIN orgs o ON s.org_id = o.id
                 WHERE s.id = ?1",
                params![scope_id.to_string()],
                |r| Ok((r.get::<_, Option<i32>>(0)?, r.get::<_, Option<i32>>(1)?)),
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("scope not found"))?;
        match row {
            (Some(p), Some(a)) => Ok((p != 0, a != 0)),
            _ => Ok((true, true)),
        }
    }

    pub fn create_scope(
        &self,
        scope_id: Uuid,
        org_id: Option<Uuid>,
        owner_user_id: Uuid,
        kind: ScopeKind,
        name_ciphertext: Vec<u8>,
        initial_grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<ScopeInfo> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        if let Some(oid) = org_id {
            let member: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM org_members WHERE org_id = ?1 AND user_id = ?2 AND revoked_at IS NULL)",
                    params![oid.to_string(), owner_user_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(AppError::internal)?;
            if !member {
                return Err(AppError::forbidden("not a member of the target organization"));
            }
        }
        let now_dt = Utc::now();
        let now = ts_str(now_dt);
        tx.execute(
            "INSERT INTO scopes (id, org_id, owner_user_id, kind, name_ciphertext, head_seq, current_epoch, used_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, 0, ?6)",
            params![
                scope_id.to_string(),
                org_id.map(|u| u.to_string()),
                owner_user_id.to_string(),
                kind.as_str(),
                name_ciphertext,
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role, joined_at) VALUES (?1, ?2, 'owner', ?3)",
            params![scope_id.to_string(), owner_user_id.to_string(), now],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO retention_policies (scope_id) VALUES (?1)",
            params![scope_id.to_string()],
        )
        .map_err(AppError::internal)?;

        for g in initial_grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    scope_id.to_string(),
                    g.target_user_id.to_string(),
                    g.key_epoch as i64,
                    eph,
                    wrapped,
                    owner_user_id.to_string(),
                    sig,
                    now
                ],
            )
            .map_err(AppError::internal)?;
        }

        tx.commit().map_err(AppError::internal)?;
        Ok(ScopeInfo {
            id: scope_id,
            org_id,
            owner_user_id,
            kind,
            role: ScopeRole::Owner,
            name_ciphertext_b64: B64.encode(name_ciphertext),
            head_seq: 0,
            current_epoch: 1,
            used_bytes: 0,
            created_at: now_dt,
        })
    }

    pub fn list_scopes_for_user(&self, user_id: Uuid) -> AppResult<Vec<ScopeInfo>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT s.id, s.org_id, s.owner_user_id, s.kind, m.role, s.name_ciphertext, s.head_seq, s.current_epoch, s.used_bytes, s.created_at
                 FROM scopes s JOIN scope_members m ON s.id = m.scope_id
                 WHERE m.user_id = ?1 AND m.revoked_at IS NULL ORDER BY s.created_at ASC",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![user_id.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, org_id, owner, kind_s, role_s, name_ct, head_seq, epoch, used, created) =
                row.map_err(AppError::internal)?;
            out.push(ScopeInfo {
                id: parse_uuid(&id)?,
                org_id: org_id.as_deref().map(parse_uuid).transpose()?,
                owner_user_id: parse_uuid(&owner)?,
                kind: ScopeKind::parse(&kind_s).unwrap_or(ScopeKind::Personal),
                role: ScopeRole::parse(&role_s).unwrap_or(ScopeRole::Viewer),
                name_ciphertext_b64: B64.encode(name_ct),
                head_seq,
                current_epoch: epoch as u32,
                used_bytes: used,
                created_at: parse_ts(&created)?,
            });
        }
        Ok(out)
    }

    pub fn get_scope_role(&self, scope_id: Uuid, user_id: Uuid) -> AppResult<Option<ScopeRole>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let role_s: Option<String> = conn
            .query_row(
                "SELECT role FROM scope_members WHERE scope_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                params![scope_id.to_string(), user_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(AppError::internal)?;
        Ok(role_s.as_deref().and_then(ScopeRole::parse))
    }

    pub fn get_scope_key_grants(
        &self,
        scope_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Vec<ScopeKeyGrantDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT g.key_epoch, g.ephemeral_pub, g.wrapped_key, g.granted_by, kb.sign_pub_key, g.grant_sig, g.created_at
                 FROM scope_key_grants g JOIN user_key_bundles kb ON g.granted_by = kb.user_id
                 WHERE g.scope_id = ?1 AND g.user_id = ?2 ORDER BY g.key_epoch ASC",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![scope_id.to_string(), user_id.to_string()], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for row in rows {
            let (epoch, eph, wrapped, granted_by, sign_pub, sig, created) =
                row.map_err(AppError::internal)?;
            out.push(ScopeKeyGrantDto {
                scope_id,
                user_id,
                key_epoch: epoch as u32,
                ephemeral_pub_b64: B64.encode(eph),
                wrapped_key_b64: B64.encode(wrapped),
                granted_by: parse_uuid(&granted_by)?,
                grantor_sign_pub_key_b64: B64.encode(sign_pub),
                grant_sig_b64: B64.encode(sig),
                created_at: parse_ts(&created)?,
            });
        }
        Ok(out)
    }

    pub fn add_scope_member(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
        role: ScopeRole,
        grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<()> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now = ts_str(Utc::now());

        // Ensure target user is also an org member if this scope belongs to an org.
        let org_id: Option<String> = tx
            .query_row(
                "SELECT org_id FROM scopes WHERE id = ?1",
                params![scope_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(AppError::internal)?
            .flatten();
        if let Some(oid) = org_id {
            tx.execute(
                "INSERT INTO org_members (org_id, user_id, role, joined_at, revoked_at)
                 VALUES (?1, ?2, 'member', ?3, NULL)
                 ON CONFLICT(org_id, user_id) DO UPDATE SET revoked_at = NULL",
                params![oid, target_user_id.to_string(), now],
            )
            .map_err(AppError::internal)?;
        }

        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role, joined_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, NULL)
             ON CONFLICT(scope_id, user_id) DO UPDATE SET role = excluded.role, revoked_at = NULL",
            params![
                scope_id.to_string(),
                target_user_id.to_string(),
                role.as_str(),
                now
            ],
        )
        .map_err(AppError::internal)?;

        for g in grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(scope_id, user_id, key_epoch) DO UPDATE
                 SET ephemeral_pub = excluded.ephemeral_pub, wrapped_key = excluded.wrapped_key, granted_by = excluded.granted_by, grant_sig = excluded.grant_sig",
                params![
                    scope_id.to_string(),
                    target_user_id.to_string(),
                    g.key_epoch as i64,
                    eph,
                    wrapped,
                    actor_id.to_string(),
                    sig,
                    now
                ],
            )
            .map_err(AppError::internal)?;
        }
        tx.commit().map_err(AppError::internal)?;
        Ok(())
    }

    pub fn rotate_scope_key(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        new_epoch: u32,
        revoke_user_ids: Vec<Uuid>,
        new_grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<u32> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let current_epoch: i64 = tx
            .query_row(
                "SELECT current_epoch FROM scopes WHERE id = ?1",
                params![scope_id.to_string()],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?;
        if new_epoch as i64 != current_epoch + 1 {
            return Err(AppError::conflict(format!(
                "new_epoch must equal current_epoch + 1 ({})",
                current_epoch + 1
            )));
        }
        let now = ts_str(Utc::now());
        for uid in &revoke_user_ids {
            tx.execute(
                "UPDATE scope_members SET revoked_at = ?1 WHERE scope_id = ?2 AND user_id = ?3 AND role != 'owner'",
                params![now, scope_id.to_string(), uid.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        for g in new_grants {
            if g.key_epoch != new_epoch {
                return Err(AppError::bad_request("grant key_epoch does not match new_epoch"));
            }
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(scope_id, user_id, key_epoch) DO UPDATE
                 SET ephemeral_pub = excluded.ephemeral_pub, wrapped_key = excluded.wrapped_key, granted_by = excluded.granted_by, grant_sig = excluded.grant_sig",
                params![
                    scope_id.to_string(),
                    g.target_user_id.to_string(),
                    new_epoch as i64,
                    eph,
                    wrapped,
                    actor_id.to_string(),
                    sig,
                    now
                ],
            )
            .map_err(AppError::internal)?;
        }
        tx.execute(
            "UPDATE scopes SET current_epoch = ?1 WHERE id = ?2",
            params![new_epoch as i64, scope_id.to_string()],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(new_epoch)
    }

    pub fn get_changes(
        &self,
        scope_id: Uuid,
        since_seq: i64,
        limit: usize,
    ) -> AppResult<(u32, i64, bool, Vec<ChangeRecord>)> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let (current_epoch, head_seq): (i64, i64) = conn
            .query_row(
                "SELECT current_epoch, head_seq FROM scopes WHERE id = ?1",
                params![scope_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(AppError::internal)?;

        let fetch_limit = (limit.clamp(1, 500) + 1) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at
                 FROM sync_items WHERE scope_id = ?1 AND seq > ?2
                 ORDER BY seq ASC LIMIT ?3",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![scope_id.to_string(), since_seq, fetch_limit], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                ))
            })
            .map_err(AppError::internal)?;

        let mut changes = Vec::new();
        for row in rows {
            let (ns, id, rev, seq, epoch, env, chunks_json, bytes, del, by_u, by_d, upd) =
                row.map_err(AppError::internal)?;
            let blob_chunks: Vec<String> =
                serde_json::from_str(&chunks_json).unwrap_or_default();
            changes.push(ChangeRecord {
                namespace: ns,
                item_id: id,
                rev,
                seq,
                key_epoch: epoch as u32,
                envelope_b64: env.map(|b| B64.encode(b)),
                blob_chunks,
                payload_bytes: bytes,
                deleted_at: del.as_deref().map(parse_ts).transpose()?,
                updated_by_user: parse_uuid(&by_u)?,
                updated_by_dev: parse_uuid(&by_d)?,
                updated_at: parse_ts(&upd)?,
            });
        }
        let has_more = changes.len() > limit.clamp(1, 500);
        if has_more {
            changes.pop();
        }
        Ok((current_epoch as u32, head_seq, has_more, changes))
    }

    pub fn push_batch(&self, p: PushParams) -> AppResult<PushResponse> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;

        // 1. Idempotency replay check
        if let Some(ref idem) = p.idempotency_key {
            let cached: Option<String> = tx
                .query_row(
                    "SELECT response_body FROM idempotency_keys WHERE scope_id = ?1 AND idem_key = ?2",
                    params![p.scope_id.to_string(), idem],
                    |r| r.get(0),
                )
                .optional()
                .map_err(AppError::internal)?;
            if let Some(body) = cached {
                let resp: PushResponse =
                    serde_json::from_str(&body).map_err(AppError::internal)?;
                return Ok(resp);
            }
        }

        // 2. Scope epoch & quota check
        let (mut head_seq, current_epoch, mut used_bytes, org_id, owner_uid): (
            i64,
            i64,
            i64,
            Option<String>,
            String,
        ) = tx
            .query_row(
                "SELECT head_seq, current_epoch, used_bytes, org_id, owner_user_id FROM scopes WHERE id = ?1",
                params![p.scope_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(AppError::internal)?;

        if p.key_epoch as i64 != current_epoch {
            return Err(AppError::stale_key_epoch(current_epoch as u32));
        }

        let quota_limit: i64 = if let Some(ref oid) = org_id {
            tx.query_row(
                "SELECT storage_quota_bytes FROM orgs WHERE id = ?1",
                params![oid],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?
        } else {
            tx.query_row(
                "SELECT storage_quota_bytes FROM users WHERE id = ?1",
                params![owner_uid],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?
        };

        // 3. Bulk delete circuit breaker (RFC-07 §6.1)
        let incoming_deletes = p.items.iter().filter(|it| it.deleted).count();
        if incoming_deletes > 0 {
            let (ratio_pct, min_items): (i32, i32) = tx
                .query_row(
                    "SELECT bulk_delete_ratio_pct, bulk_delete_min_items FROM retention_policies WHERE scope_id = ?1",
                    params![p.scope_id.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((30, 20));
            let active_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM sync_items WHERE scope_id = ?1 AND deleted_at IS NULL",
                    params![p.scope_id.to_string()],
                    |r| r.get(0),
                )
                .map_err(AppError::internal)?;
            let recent_deletes: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM item_revisions WHERE scope_id = ?1 AND updated_by_dev = ?2 AND deleted = 1 AND created_at >= ?3",
                    params![
                        p.scope_id.to_string(),
                        p.device_id.to_string(),
                        ts_str(Utc::now() - Duration::minutes(5))
                    ],
                    |r| r.get(0),
                )
                .map_err(AppError::internal)?;

            let total_del = incoming_deletes + recent_deletes as usize;
            let active_u = active_count.max(1) as usize;
            let triggered = total_del >= min_items.max(1) as usize
                && (total_del * 100) >= (active_u * ratio_pct.max(1) as usize);
            if triggered {
                let confirmed = if let Some(ref challenge) = p.confirm_challenge {
                    let row = tx
                        .query_row(
                            "SELECT expires_at, used_at FROM bulk_delete_challenges WHERE token = ?1 AND scope_id = ?2 AND user_id = ?3",
                            params![challenge, p.scope_id.to_string(), p.user_id.to_string()],
                            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                        )
                        .optional()
                        .map_err(AppError::internal)?;
                    if let Some((exp_s, used)) = row
                        && used.is_none()
                        && parse_ts(&exp_s)? > Utc::now()
                    {
                        tx.execute(
                            "UPDATE bulk_delete_challenges SET used_at = ?1 WHERE token = ?2",
                            params![ts_str(Utc::now()), challenge],
                        )
                        .map_err(AppError::internal)?;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if !confirmed {
                    let token = random_token_b64url(24);
                    let exp = ts_str(Utc::now() + Duration::minutes(5));
                    tx.execute(
                        "INSERT INTO bulk_delete_challenges (token, scope_id, user_id, delete_count, expires_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            token,
                            p.scope_id.to_string(),
                            p.user_id.to_string(),
                            total_del as i64,
                            exp
                        ],
                    )
                    .map_err(AppError::internal)?;
                    tx.commit().map_err(AppError::internal)?;
                    return Err(AppError::bulk_delete_confirm_required(
                        token,
                        total_del,
                        active_count as usize,
                    ));
                }
            }
        }

        // 4. Optimistic-lock batch apply
        let now_dt = Utc::now();
        let now = ts_str(now_dt);
        let mut accepted = Vec::new();
        let mut conflicts = Vec::new();

        for item in &p.items {
            let env_bytes = match item.envelope_b64.as_deref() {
                Some(b64) => Some(decode_b64_field(b64, "envelope_b64")?),
                None => None,
            };
            let existing = tx
                .query_row(
                    "SELECT rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_dev
                     FROM sync_items WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3",
                    params![p.scope_id.to_string(), item.namespace, item.item_id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, String>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(AppError::internal)?;

            let current_rev = existing.as_ref().map(|e| e.0).unwrap_or(0);
            if current_rev != item.base_rev {
                if let Some((s_rev, s_seq, s_epoch, s_env, s_chunks_json, _, s_del, s_dev)) = existing {
                    let s_chunks: Vec<String> =
                        serde_json::from_str(&s_chunks_json).unwrap_or_default();
                    conflicts.push(PushConflictItem {
                        namespace: item.namespace.clone(),
                        item_id: item.item_id.clone(),
                        expected_base_rev: item.base_rev,
                        server_rev: s_rev,
                        server_seq: s_seq,
                        server_key_epoch: s_epoch as u32,
                        server_envelope_b64: s_env.map(|b| B64.encode(b)),
                        server_blob_chunks: s_chunks,
                        server_deleted_at: s_del.as_deref().map(parse_ts).transpose()?,
                        server_updated_by_dev: parse_uuid(&s_dev)?,
                    });
                } else {
                    conflicts.push(PushConflictItem {
                        namespace: item.namespace.clone(),
                        item_id: item.item_id.clone(),
                        expected_base_rev: item.base_rev,
                        server_rev: 0,
                        server_seq: 0,
                        server_key_epoch: current_epoch as u32,
                        server_envelope_b64: None,
                        server_blob_chunks: vec![],
                        server_deleted_at: None,
                        server_updated_by_dev: p.device_id,
                    });
                }
                continue;
            }

            let added_bytes = env_bytes.as_ref().map(|b| b.len() as i64).unwrap_or(0);
            if used_bytes + added_bytes > quota_limit {
                return Err(AppError::quota_exceeded(used_bytes + added_bytes, quota_limit));
            }
            used_bytes += added_bytes;

            // Validate referenced blobs exist and increment ref_count.
            for chunk in &item.blob_chunks {
                let updated = tx
                    .execute(
                        "UPDATE blobs SET ref_count = ref_count + 1, unreferenced_since = NULL
                         WHERE scope_id = ?1 AND chunk_id = ?2 AND committed = 1",
                        params![p.scope_id.to_string(), chunk],
                    )
                    .map_err(AppError::internal)?;
                if updated == 0 {
                    return Err(AppError::bad_request(format!(
                        "referenced blob chunk '{chunk}' not committed in scope"
                    )));
                }
            }

            head_seq += 1;
            let new_rev = current_rev + 1;
            let chunks_json =
                serde_json::to_string(&item.blob_chunks).map_err(AppError::internal)?;
            let deleted_at = if item.deleted { Some(now.clone()) } else { None };

            tx.execute(
                "INSERT INTO sync_items (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
                   rev = excluded.rev, seq = excluded.seq, key_epoch = excluded.key_epoch,
                   envelope = excluded.envelope, blob_chunks = excluded.blob_chunks,
                   payload_bytes = excluded.payload_bytes, deleted_at = excluded.deleted_at,
                   updated_by_user = excluded.updated_by_user, updated_by_dev = excluded.updated_by_dev,
                   updated_at = excluded.updated_at",
                params![
                    p.scope_id.to_string(),
                    item.namespace,
                    item.item_id,
                    new_rev,
                    head_seq,
                    p.key_epoch as i64,
                    env_bytes,
                    chunks_json,
                    item.payload_bytes,
                    deleted_at,
                    p.user_id.to_string(),
                    p.device_id.to_string(),
                    now
                ],
            )
            .map_err(AppError::internal)?;

            tx.execute(
                "INSERT INTO item_revisions (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13)",
                params![
                    p.scope_id.to_string(),
                    item.namespace,
                    item.item_id,
                    new_rev,
                    head_seq,
                    p.key_epoch as i64,
                    env_bytes,
                    chunks_json,
                    item.payload_bytes,
                    item.deleted as i32,
                    p.user_id.to_string(),
                    p.device_id.to_string(),
                    now
                ],
            )
            .map_err(AppError::internal)?;

            accepted.push(PushAcceptedItem {
                namespace: item.namespace.clone(),
                item_id: item.item_id.clone(),
                new_rev,
                seq: head_seq,
            });
        }

        tx.execute(
            "UPDATE scopes SET head_seq = ?1, used_bytes = ?2 WHERE id = ?3",
            params![head_seq, used_bytes, p.scope_id.to_string()],
        )
        .map_err(AppError::internal)?;

        let resp = PushResponse {
            head_seq,
            accepted,
            conflicts,
        };
        if let Some(ref idem) = p.idempotency_key {
            let body = serde_json::to_string(&resp).map_err(AppError::internal)?;
            tx.execute(
                "INSERT OR REPLACE INTO idempotency_keys (scope_id, idem_key, response_status, response_body, created_at)
                 VALUES (?1, ?2, 200, ?3, ?4)",
                params![p.scope_id.to_string(), idem, body, now],
            )
            .map_err(AppError::internal)?;
        }

        tx.commit().map_err(AppError::internal)?;
        Ok(resp)
    }

    pub fn check_blobs(&self, scope_id: Uuid, chunk_ids: &[String]) -> AppResult<Vec<String>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut missing = Vec::new();
        for cid in chunk_ids {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM blobs WHERE scope_id = ?1 AND chunk_id = ?2 AND committed = 1)",
                    params![scope_id.to_string(), cid],
                    |r| r.get(0),
                )
                .map_err(AppError::internal)?;
            if !exists {
                missing.push(cid.clone());
            }
        }
        Ok(missing)
    }

    pub fn register_pending_blob(
        &self,
        scope_id: Uuid,
        chunk_id: &str,
        size_bytes: i64,
        cipher_sha256: &[u8],
    ) -> AppResult<PendingBlobRecord> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let existing: Option<(String, i32)> = tx
            .query_row(
                "SELECT storage_key, committed FROM blobs WHERE scope_id = ?1 AND chunk_id = ?2",
                params![scope_id.to_string(), chunk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(AppError::internal)?;
        if let Some((storage_key, committed)) = existing {
            if committed != 0 {
                return Ok(PendingBlobRecord {
                    storage_key,
                    already_exists: true,
                });
            }
            tx.execute(
                "UPDATE blobs SET size_bytes = ?1, cipher_sha256 = ?2 WHERE scope_id = ?3 AND chunk_id = ?4",
                params![size_bytes, cipher_sha256, scope_id.to_string(), chunk_id],
            )
            .map_err(AppError::internal)?;
            tx.commit().map_err(AppError::internal)?;
            return Ok(PendingBlobRecord {
                storage_key,
                already_exists: false,
            });
        }

        let storage_key = format!("scopes/{scope_id}/blobs/{chunk_id}");
        tx.execute(
            "INSERT INTO blobs (scope_id, chunk_id, storage_key, cipher_sha256, size_bytes, ref_count, committed, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![
                scope_id.to_string(),
                chunk_id,
                storage_key,
                cipher_sha256,
                size_bytes,
                ts_str(Utc::now())
            ],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(PendingBlobRecord {
            storage_key,
            already_exists: false,
        })
    }

    pub fn commit_blob(&self, scope_id: Uuid, chunk_id: &str) -> AppResult<BlobRecord> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let row = tx
            .query_row(
                "SELECT storage_key, cipher_sha256, size_bytes, committed FROM blobs WHERE scope_id = ?1 AND chunk_id = ?2",
                params![scope_id.to_string(), chunk_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i32>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("pending blob not found"))?;
        if row.3 == 0 {
            tx.execute(
                "UPDATE blobs SET committed = 1 WHERE scope_id = ?1 AND chunk_id = ?2",
                params![scope_id.to_string(), chunk_id],
            )
            .map_err(AppError::internal)?;
            tx.execute(
                "UPDATE scopes SET used_bytes = used_bytes + ?1 WHERE id = ?2",
                params![row.2, scope_id.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        tx.commit().map_err(AppError::internal)?;
        Ok(BlobRecord {
            chunk_id: chunk_id.to_owned(),
            storage_key: row.0,
            cipher_sha256: row.1,
            size_bytes: row.2,
        })
    }

    pub fn get_blobs(&self, scope_id: Uuid, chunk_ids: &[String]) -> AppResult<Vec<BlobRecord>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut out = Vec::new();
        for cid in chunk_ids {
            if let Some((storage_key, sha, size)) = conn
                .query_row(
                    "SELECT storage_key, cipher_sha256, size_bytes FROM blobs WHERE scope_id = ?1 AND chunk_id = ?2 AND committed = 1",
                    params![scope_id.to_string(), cid],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?)),
                )
                .optional()
                .map_err(AppError::internal)?
            {
                out.push(BlobRecord {
                    chunk_id: cid.clone(),
                    storage_key,
                    cipher_sha256: sha,
                    size_bytes: size,
                });
            }
        }
        Ok(out)
    }

    pub fn get_retention_policy(&self, scope_id: Uuid) -> AppResult<RetentionPolicyDto> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let row = conn
            .query_row(
                "SELECT soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items
                 FROM retention_policies WHERE scope_id = ?1",
                params![scope_id.to_string()],
                |r| {
                    Ok(RetentionPolicyDto {
                        scope_id,
                        soft_delete_days: r.get(0)?,
                        full_revision_days: r.get(1)?,
                        daily_revision_days: r.get(2)?,
                        weekly_revision_days: r.get(3)?,
                        audit_retain_days: r.get(4)?,
                        bulk_delete_ratio_pct: r.get(5)?,
                        bulk_delete_min_items: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("retention policy not found"))?;
        Ok(row)
    }

    pub fn update_retention_policy(
        &self,
        policy: RetentionPolicyDto,
    ) -> AppResult<RetentionPolicyDto> {
        if !(7..=3650).contains(&policy.soft_delete_days)
            || !(30..=3650).contains(&policy.audit_retain_days)
            || !(5..=100).contains(&policy.bulk_delete_ratio_pct)
            || policy.bulk_delete_min_items < 1
        {
            return Err(AppError::bad_request("retention policy parameter out of safe bounds"));
        }
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        conn.execute(
            "INSERT INTO retention_policies (scope_id, soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(scope_id) DO UPDATE SET
               soft_delete_days = excluded.soft_delete_days,
               full_revision_days = excluded.full_revision_days,
               daily_revision_days = excluded.daily_revision_days,
               weekly_revision_days = excluded.weekly_revision_days,
               audit_retain_days = excluded.audit_retain_days,
               bulk_delete_ratio_pct = excluded.bulk_delete_ratio_pct,
               bulk_delete_min_items = excluded.bulk_delete_min_items",
            params![
                policy.scope_id.to_string(),
                policy.soft_delete_days,
                policy.full_revision_days,
                policy.daily_revision_days,
                policy.weekly_revision_days,
                policy.audit_retain_days,
                policy.bulk_delete_ratio_pct,
                policy.bulk_delete_min_items
            ],
        )
        .map_err(AppError::internal)?;
        Ok(policy)
    }

    pub fn list_trash(&self, scope_id: Uuid, limit: usize) -> AppResult<Vec<TrashItemDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT namespace, item_id, rev, key_epoch, payload_bytes, deleted_at, updated_by_user, updated_by_dev
                 FROM sync_items WHERE scope_id = ?1 AND deleted_at IS NOT NULL
                 ORDER BY deleted_at DESC LIMIT ?2",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![scope_id.to_string(), limit.clamp(1, 500) as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for r in rows {
            let (ns, id, rev, epoch, bytes, del, by_u, by_d) = r.map_err(AppError::internal)?;
            out.push(TrashItemDto {
                namespace: ns,
                item_id: id,
                rev,
                key_epoch: epoch as u32,
                payload_bytes: bytes,
                deleted_at: parse_ts(&del)?,
                updated_by_user: parse_uuid(&by_u)?,
                updated_by_dev: parse_uuid(&by_d)?,
            });
        }
        Ok(out)
    }

    pub fn list_revisions(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
    ) -> AppResult<Vec<RevisionSummaryDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT rev, seq, key_epoch, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at
                 FROM item_revisions WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3
                 ORDER BY rev DESC",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![scope_id.to_string(), namespace, item_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i32>(4)?,
                    r.get::<_, i32>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for r in rows {
            let (rev, seq, epoch, bytes, del, pin, by_u, by_d, created) =
                r.map_err(AppError::internal)?;
            out.push(RevisionSummaryDto {
                namespace: namespace.to_owned(),
                item_id: item_id.to_owned(),
                rev,
                seq,
                key_epoch: epoch as u32,
                payload_bytes: bytes,
                deleted: del != 0,
                pinned: pin != 0,
                updated_by_user: parse_uuid(&by_u)?,
                updated_by_dev: parse_uuid(&by_d)?,
                created_at: parse_ts(&created)?,
            });
        }
        Ok(out)
    }

    pub fn get_revision_detail(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
    ) -> AppResult<RevisionDetailDto> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let row = conn
            .query_row(
                "SELECT seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at
                 FROM item_revisions WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3 AND rev = ?4",
                params![scope_id.to_string(), namespace, item_id, rev],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i32>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("revision not found"))?;
        let chunks: Vec<String> = serde_json::from_str(&row.3).unwrap_or_default();
        Ok(RevisionDetailDto {
            summary: RevisionSummaryDto {
                namespace: namespace.to_owned(),
                item_id: item_id.to_owned(),
                rev,
                seq: row.0,
                key_epoch: row.1 as u32,
                payload_bytes: row.4,
                deleted: row.5 != 0,
                pinned: row.6 != 0,
                updated_by_user: parse_uuid(&row.7)?,
                updated_by_dev: parse_uuid(&row.8)?,
                created_at: parse_ts(&row.9)?,
            },
            envelope_b64: row.2.map(|b| B64.encode(b)),
            blob_chunks: chunks,
        })
    }

    pub fn restore_item(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        target_rev: Option<i64>,
        actor_user: Uuid,
        actor_dev: Uuid,
    ) -> AppResult<ChangeRecord> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;

        let src = if let Some(t_rev) = target_rev {
            tx.query_row(
                "SELECT key_epoch, envelope, blob_chunks, payload_bytes FROM item_revisions
                 WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3 AND rev = ?4",
                params![scope_id.to_string(), namespace, item_id, t_rev],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
        } else {
            tx.query_row(
                "SELECT key_epoch, envelope, blob_chunks, payload_bytes FROM item_revisions
                 WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3 AND deleted = 0
                 ORDER BY rev DESC LIMIT 1",
                params![scope_id.to_string(), namespace, item_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
        }
        .ok_or_else(|| AppError::not_found("restorable revision not found"))?;

        let cur_rev: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(rev), 0) FROM item_revisions WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3",
                params![scope_id.to_string(), namespace, item_id],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?;
        let head_seq: i64 = tx
            .query_row(
                "SELECT head_seq FROM scopes WHERE id = ?1",
                params![scope_id.to_string()],
                |r| r.get(0),
            )
            .map_err(AppError::internal)?;
        let new_seq = head_seq + 1;
        let new_rev = cur_rev + 1;
        let now_dt = Utc::now();
        let now = ts_str(now_dt);

        let blob_chunks: Vec<String> = serde_json::from_str(&src.2).unwrap_or_default();
        for cid in &blob_chunks {
            let _ = tx.execute(
                "UPDATE blobs SET ref_count = ref_count + 1, unreferenced_since = NULL WHERE scope_id = ?1 AND chunk_id = ?2",
                params![scope_id.to_string(), cid],
            );
        }

        tx.execute(
            "INSERT INTO sync_items (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12)
             ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
               rev = excluded.rev, seq = excluded.seq, key_epoch = excluded.key_epoch,
               envelope = excluded.envelope, blob_chunks = excluded.blob_chunks,
               payload_bytes = excluded.payload_bytes, deleted_at = NULL,
               updated_by_user = excluded.updated_by_user, updated_by_dev = excluded.updated_by_dev,
               updated_at = excluded.updated_at",
            params![
                scope_id.to_string(),
                namespace,
                item_id,
                new_rev,
                new_seq,
                src.0,
                src.1,
                src.2,
                src.3,
                actor_user.to_string(),
                actor_dev.to_string(),
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO item_revisions (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, ?10, ?11, ?12)",
            params![
                scope_id.to_string(),
                namespace,
                item_id,
                new_rev,
                new_seq,
                src.0,
                src.1,
                src.2,
                src.3,
                actor_user.to_string(),
                actor_dev.to_string(),
                now
            ],
        )
        .map_err(AppError::internal)?;

        tx.execute(
            "UPDATE scopes SET head_seq = ?1 WHERE id = ?2",
            params![new_seq, scope_id.to_string()],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;

        Ok(ChangeRecord {
            namespace: namespace.to_owned(),
            item_id: item_id.to_owned(),
            rev: new_rev,
            seq: new_seq,
            key_epoch: src.0 as u32,
            envelope_b64: src.1.map(|b| B64.encode(b)),
            blob_chunks,
            payload_bytes: src.3,
            deleted_at: None,
            updated_by_user: actor_user,
            updated_by_dev: actor_dev,
            updated_at: now_dt,
        })
    }

    pub fn pin_revision(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
        pinned: bool,
    ) -> AppResult<()> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let n = conn
            .execute(
                "UPDATE item_revisions SET pinned = ?1 WHERE scope_id = ?2 AND namespace = ?3 AND item_id = ?4 AND rev = ?5",
                params![pinned as i32, scope_id.to_string(), namespace, item_id, rev],
            )
            .map_err(AppError::internal)?;
        if n == 0 {
            return Err(AppError::not_found("revision not found"));
        }
        Ok(())
    }

    pub fn run_retention_sweep(&self, now: DateTime<Utc>) -> AppResult<RetentionSweepReport> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;

        let mut scope_policies: Vec<RetentionPolicyDto> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT scope_id, soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items
                     FROM retention_policies",
                )
                .map_err(AppError::internal)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i32>(1)?,
                        r.get::<_, i32>(2)?,
                        r.get::<_, i32>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, i32>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, i32>(7)?,
                    ))
                })
                .map_err(AppError::internal)?;
            for r in rows {
                let (sid, sd, fr, dr, wr, ar, br, bm) = r.map_err(AppError::internal)?;
                scope_policies.push(RetentionPolicyDto {
                    scope_id: parse_uuid(&sid)?,
                    soft_delete_days: sd,
                    full_revision_days: fr,
                    daily_revision_days: dr,
                    weekly_revision_days: wr,
                    audit_retain_days: ar,
                    bulk_delete_ratio_pct: br,
                    bulk_delete_min_items: bm,
                });
            }
        }

        let mut pruned_revisions = 0u64;
        let mut purged_trash_items = 0u64;
        let mut blob_keys_to_delete = Vec::new();
        let now_str = ts_str(now);

        for pol in &scope_policies {
            let sid_str = pol.scope_id.to_string();

            // 1. GFS revision pruning
            let mut candidates = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT namespace, item_id, rev, pinned, created_at FROM item_revisions WHERE scope_id = ?1",
                    )
                    .map_err(AppError::internal)?;
                let rows = stmt
                    .query_map(params![sid_str], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i32>(3)?,
                            r.get::<_, String>(4)?,
                        ))
                    })
                    .map_err(AppError::internal)?;
                for r in rows {
                    let (ns, id, rev, pin, created) = r.map_err(AppError::internal)?;
                    candidates.push(RevisionGcCandidate {
                        namespace: ns,
                        item_id: id,
                        rev,
                        pinned: pin != 0,
                        created_at: parse_ts(&created)?,
                    });
                }
            }
            for (ns, id, rev) in select_revisions_to_prune(&candidates, pol, now) {
                let n = tx
                    .execute(
                        "DELETE FROM item_revisions WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3 AND rev = ?4 AND pinned = 0",
                        params![sid_str, ns, id, rev],
                    )
                    .map_err(AppError::internal)?;
                pruned_revisions += n as u64;
            }

            // 2. Purge soft-deleted items older than `soft_delete_days` (preserving any pinned revision)
            let trash_cutoff = ts_str(now - Duration::days(pol.soft_delete_days as i64));
            let mut expired_items: Vec<(String, String)> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT namespace, item_id FROM sync_items WHERE scope_id = ?1 AND deleted_at IS NOT NULL AND deleted_at < ?2",
                    )
                    .map_err(AppError::internal)?;
                let rows = stmt
                    .query_map(params![sid_str, trash_cutoff], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })
                    .map_err(AppError::internal)?;
                for r in rows {
                    expired_items.push(r.map_err(AppError::internal)?);
                }
            }
            for (ns, id) in expired_items {
                tx.execute(
                    "DELETE FROM item_revisions WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3 AND pinned = 0",
                    params![sid_str, ns, id],
                )
                .map_err(AppError::internal)?;
                let n = tx
                    .execute(
                        "DELETE FROM sync_items WHERE scope_id = ?1 AND namespace = ?2 AND item_id = ?3",
                        params![sid_str, ns, id],
                    )
                    .map_err(AppError::internal)?;
                purged_trash_items += n as u64;
            }

            // 3. Recompute exact blob references from remaining sync_items + item_revisions,
            // mark newly unreferenced blobs, and physically delete those past grace period.
            let mut active_chunks: HashSet<String> = HashSet::new();
            for q in [
                "SELECT blob_chunks FROM sync_items WHERE scope_id = ?1",
                "SELECT blob_chunks FROM item_revisions WHERE scope_id = ?1",
            ] {
                let mut stmt = tx.prepare(q).map_err(AppError::internal)?;
                let rows = stmt
                    .query_map(params![sid_str], |r| r.get::<_, String>(0))
                    .map_err(AppError::internal)?;
                for r in rows {
                    let s = r.map_err(AppError::internal)?;
                    if let Ok(list) = serde_json::from_str::<Vec<String>>(&s) {
                        for c in list {
                            active_chunks.insert(c);
                        }
                    }
                }
            }

            let mut all_blobs: Vec<(String, String, i64, Option<String>)> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT chunk_id, storage_key, size_bytes, unreferenced_since FROM blobs WHERE scope_id = ?1",
                    )
                    .map_err(AppError::internal)?;
                let rows = stmt
                    .query_map(params![sid_str], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<String>>(3)?,
                        ))
                    })
                    .map_err(AppError::internal)?;
                for r in rows {
                    all_blobs.push(r.map_err(AppError::internal)?);
                }
            }

            let grace_cutoff = now - Duration::days(pol.soft_delete_days as i64);
            for (cid, skey, sz, unref) in all_blobs {
                if active_chunks.contains(&cid) {
                    if unref.is_some() {
                        tx.execute(
                            "UPDATE blobs SET unreferenced_since = NULL, ref_count = MAX(ref_count, 1) WHERE scope_id = ?1 AND chunk_id = ?2",
                            params![sid_str, cid],
                        )
                        .map_err(AppError::internal)?;
                    }
                } else {
                    match unref.as_deref().map(parse_ts).transpose()? {
                        None => {
                            tx.execute(
                                "UPDATE blobs SET ref_count = 0, unreferenced_since = ?1 WHERE scope_id = ?2 AND chunk_id = ?3",
                                params![now_str, sid_str, cid],
                            )
                            .map_err(AppError::internal)?;
                        }
                        Some(since) if since <= grace_cutoff => {
                            tx.execute(
                                "DELETE FROM blobs WHERE scope_id = ?1 AND chunk_id = ?2",
                                params![sid_str, cid],
                            )
                            .map_err(AppError::internal)?;
                            tx.execute(
                                "UPDATE scopes SET used_bytes = MAX(0, used_bytes - ?1) WHERE id = ?2",
                                params![sz, sid_str],
                            )
                            .map_err(AppError::internal)?;
                            blob_keys_to_delete.push(skey);
                        }
                        _ => {}
                    }
                }
            }
        }

        // 4. Clean up expired or revoked shares older than 1 day
        let share_cutoff = ts_str(now - Duration::days(1));
        let mut expired_share_blob_keys = Vec::new();
        let mut expired_share_ids = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, blob_keys FROM shares
                     WHERE (revoked_at IS NOT NULL AND revoked_at < ?1)
                        OR (expires_at IS NOT NULL AND expires_at < ?1)
                        OR (max_views IS NOT NULL AND view_count >= max_views AND updated_at < ?1)",
                )
                .map_err(AppError::internal)?;
            let rows = stmt
                .query_map(params![share_cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(AppError::internal)?;
            for r in rows {
                let (sid, bjson) = r.map_err(AppError::internal)?;
                expired_share_ids.push(sid);
                if let Ok(keys) = serde_json::from_str::<Vec<String>>(&bjson) {
                    expired_share_blob_keys.extend(keys);
                }
            }
        }
        for sid in expired_share_ids {
            tx.execute("DELETE FROM shares WHERE id = ?1", params![sid])
                .map_err(AppError::internal)?;
        }

        tx.commit().map_err(AppError::internal)?;
        Ok(RetentionSweepReport {
            pruned_revisions,
            purged_trash_items,
            blob_keys_to_delete,
            expired_share_blob_keys,
        })
    }

    pub fn register_audit_segment(
        &self,
        input: StoredAuditSegmentInput,
    ) -> AppResult<AuditSegmentMeta> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;

        // Enforce append-only hash chain continuity per (scope_id, segment_type, uploaded_dev).
        let last_hash: Option<Vec<u8>> = tx
            .query_row(
                "SELECT segment_hash FROM audit_segments
                 WHERE scope_id = ?1 AND segment_type = ?2 AND uploaded_dev = ?3 AND committed = 1
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![
                    input.scope_id.to_string(),
                    input.segment_type.as_str(),
                    input.uploaded_dev.to_string()
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(AppError::internal)?;

        let expected_prev = last_hash.unwrap_or_else(|| vec![0u8; 32]);
        if !constant_time_eq(&expected_prev, &input.prev_hash) {
            return Err(AppError::conflict(
                "audit segment prev_hash chain continuity mismatch",
            ));
        }

        let now_dt = Utc::now();
        let now = ts_str(now_dt);
        tx.execute(
            "INSERT INTO audit_segments (id, scope_id, segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, device_sig, storage_key, size_bytes, retain_until, uploaded_by, uploaded_dev, committed, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 0, ?16)",
            params![
                input.id.to_string(),
                input.scope_id.to_string(),
                input.segment_type.as_str(),
                input.key_epoch as i64,
                ts_str(input.time_from),
                ts_str(input.time_to),
                input.entry_count,
                input.prev_hash,
                input.segment_hash,
                input.device_sig,
                input.storage_key,
                input.size_bytes,
                ts_str(input.retain_until),
                input.uploaded_by.to_string(),
                input.uploaded_dev.to_string(),
                now
            ],
        )
        .map_err(AppError::internal)?;
        tx.commit().map_err(AppError::internal)?;

        Ok(AuditSegmentMeta {
            id: input.id,
            scope_id: input.scope_id,
            segment_type: input.segment_type,
            key_epoch: input.key_epoch,
            time_from: input.time_from,
            time_to: input.time_to,
            entry_count: input.entry_count,
            prev_hash_hex: hex::encode(&input.prev_hash),
            segment_hash_hex: hex::encode(&input.segment_hash),
            size_bytes: input.size_bytes,
            retain_until: input.retain_until,
            uploaded_by: input.uploaded_by,
            uploaded_dev: input.uploaded_dev,
            created_at: now_dt,
            download_url: None,
        })
    }

    pub fn commit_audit_segment(
        &self,
        scope_id: Uuid,
        segment_id: Uuid,
    ) -> AppResult<AuditSegmentMeta> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let row = tx
            .query_row(
                "SELECT segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, size_bytes, retain_until, uploaded_by, uploaded_dev, committed, created_at
                 FROM audit_segments WHERE id = ?1 AND scope_id = ?2",
                params![segment_id.to_string(), scope_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, i32>(11)?,
                        r.get::<_, String>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("audit segment not found"))?;
        if row.11 == 0 {
            tx.execute(
                "UPDATE audit_segments SET committed = 1 WHERE id = ?1",
                params![segment_id.to_string()],
            )
            .map_err(AppError::internal)?;
            tx.execute(
                "UPDATE scopes SET used_bytes = used_bytes + ?1 WHERE id = ?2",
                params![row.7, scope_id.to_string()],
            )
            .map_err(AppError::internal)?;
        }
        tx.commit().map_err(AppError::internal)?;
        Ok(AuditSegmentMeta {
            id: segment_id,
            scope_id,
            segment_type: AuditSegmentType::parse(&row.0).unwrap_or(AuditSegmentType::DbSql),
            key_epoch: row.1 as u32,
            time_from: parse_ts(&row.2)?,
            time_to: parse_ts(&row.3)?,
            entry_count: row.4,
            prev_hash_hex: hex::encode(&row.5),
            segment_hash_hex: hex::encode(&row.6),
            size_bytes: row.7,
            retain_until: parse_ts(&row.8)?,
            uploaded_by: parse_uuid(&row.9)?,
            uploaded_dev: parse_uuid(&row.10)?,
            created_at: parse_ts(&row.12)?,
            download_url: None,
        })
    }

    pub fn list_audit_segments(
        &self,
        scope_id: Uuid,
        segment_type: Option<AuditSegmentType>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> AppResult<Vec<(AuditSegmentMeta, String)>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, storage_key, size_bytes, retain_until, uploaded_by, uploaded_dev, created_at
                 FROM audit_segments
                 WHERE scope_id = ?1 AND committed = 1
                   AND (?2 IS NULL OR segment_type = ?2)
                   AND (?3 IS NULL OR time_to >= ?3)
                   AND (?4 IS NULL OR time_from <= ?4)
                 ORDER BY time_from DESC LIMIT 200",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(
                params![
                    scope_id.to_string(),
                    segment_type.map(|t| t.as_str()),
                    from.map(ts_str),
                    to.map(ts_str)
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i32>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                    ))
                },
            )
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for r in rows {
            let (id, stype, epoch, tf, tt, cnt, ph, sh, skey, sz, ru, by_u, by_d, cr) =
                r.map_err(AppError::internal)?;
            out.push((
                AuditSegmentMeta {
                    id: parse_uuid(&id)?,
                    scope_id,
                    segment_type: AuditSegmentType::parse(&stype).unwrap_or(AuditSegmentType::DbSql),
                    key_epoch: epoch as u32,
                    time_from: parse_ts(&tf)?,
                    time_to: parse_ts(&tt)?,
                    entry_count: cnt,
                    prev_hash_hex: hex::encode(ph),
                    segment_hash_hex: hex::encode(sh),
                    size_bytes: sz,
                    retain_until: parse_ts(&ru)?,
                    uploaded_by: parse_uuid(&by_u)?,
                    uploaded_dev: parse_uuid(&by_d)?,
                    created_at: parse_ts(&cr)?,
                    download_url: None,
                },
                skey,
            ));
        }
        Ok(out)
    }

    pub fn create_share(&self, p: CreateShareParams) -> AppResult<()> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now = ts_str(Utc::now());
        let blob_keys_json = serde_json::to_string(&p.blob_keys).map_err(AppError::internal)?;
        let params_json = p
            .access_code_params
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(AppError::internal)?;
        let auto_commit = p.blob_keys.is_empty() as i32;

        tx.execute(
            "INSERT INTO shares (id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, allow_download, committed, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, ?13, ?14, ?15, ?15)",
            params![
                p.share_id,
                p.scope_id.to_string(),
                p.creator_user_id.to_string(),
                p.mode.as_str(),
                p.encrypted_manifest,
                blob_keys_json,
                p.total_bytes,
                p.access_code_salt,
                p.access_code_verifier,
                params_json,
                p.max_views,
                p.expires_at.map(ts_str),
                p.allow_download as i32,
                auto_commit,
                now
            ],
        )
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                AppError::conflict("share_id already exists")
            } else {
                AppError::internal(e)
            }
        })?;

        for g in p.internal_grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO share_grants (share_id, target_user_id, ephemeral_pub, wrapped_key, grant_sig, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    p.share_id,
                    g.target_user_id.to_string(),
                    eph,
                    wrapped,
                    sig,
                    now
                ],
            )
            .map_err(AppError::internal)?;
        }

        tx.commit().map_err(AppError::internal)?;
        Ok(())
    }

    fn read_share_row(conn: &Connection, share_id: &str) -> AppResult<Option<StoredShareRow>> {
        let row = conn
            .query_row(
                "SELECT id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at
                 FROM shares WHERE id = ?1",
                params![share_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<Vec<u8>>>(7)?,
                        r.get::<_, Option<Vec<u8>>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<i32>>(10)?,
                        r.get::<_, i32>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, i32>(14)?,
                        r.get::<_, i32>(15)?,
                        r.get::<_, String>(16)?,
                        r.get::<_, String>(17)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let blob_keys: Vec<String> = serde_json::from_str(&r.5).unwrap_or_default();
        let params: Option<ShareAccessKdfParams> = r
            .9
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(AppError::internal)?;
        Ok(Some(StoredShareRow {
            id: r.0,
            scope_id: parse_uuid(&r.1)?,
            creator_user_id: parse_uuid(&r.2)?,
            mode: ShareMode::parse(&r.3).unwrap_or(ShareMode::PublicSnapshot),
            encrypted_manifest: r.4,
            blob_keys,
            total_bytes: r.6,
            access_code_salt: r.7,
            access_code_verifier: r.8,
            access_code_params: params,
            max_views: r.10,
            view_count: r.11,
            expires_at: r.12.as_deref().map(parse_ts).transpose()?,
            revoked_at: r.13.as_deref().map(parse_ts).transpose()?,
            allow_download: r.14 != 0,
            committed: r.15 != 0,
            created_at: parse_ts(&r.16)?,
            updated_at: parse_ts(&r.17)?,
        }))
    }

    pub fn commit_share(&self, share_id: &str, creator_user_id: Uuid) -> AppResult<StoredShareRow> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let n = conn
            .execute(
                "UPDATE shares SET committed = 1, updated_at = ?1 WHERE id = ?2 AND creator_user_id = ?3",
                params![ts_str(Utc::now()), share_id, creator_user_id.to_string()],
            )
            .map_err(AppError::internal)?;
        if n == 0 {
            return Err(AppError::not_found("share not found"));
        }
        Self::read_share_row(&conn, share_id)?
            .ok_or_else(|| AppError::not_found("share not found"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_share(
        &self,
        share_id: &str,
        creator_user_id: Uuid,
        encrypted_manifest: Vec<u8>,
        blob_keys: Vec<String>,
        total_bytes: i64,
        max_views: Option<Option<i32>>,
        expires_at: Option<Option<DateTime<Utc>>>,
    ) -> AppResult<StoredShareRow> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let existing = Self::read_share_row(&conn, share_id)?
            .ok_or_else(|| AppError::not_found("share not found"))?;
        if existing.creator_user_id != creator_user_id {
            return Err(AppError::forbidden("only share creator may update"));
        }
        if existing.revoked_at.is_some() {
            return Err(AppError::share_gone());
        }
        if existing.mode == ShareMode::PublicSnapshot {
            return Err(AppError::bad_request(
                "public_snapshot shares are immutable; use public_live to update content",
            ));
        }
        let next_max_views = max_views.unwrap_or(existing.max_views);
        let next_expires = expires_at.unwrap_or(existing.expires_at);
        let bjson = serde_json::to_string(&blob_keys).map_err(AppError::internal)?;
        conn.execute(
            "UPDATE shares SET encrypted_manifest = ?1, blob_keys = ?2, total_bytes = ?3, max_views = ?4, expires_at = ?5, updated_at = ?6 WHERE id = ?7",
            params![
                encrypted_manifest,
                bjson,
                total_bytes,
                next_max_views,
                next_expires.map(ts_str),
                ts_str(Utc::now()),
                share_id
            ],
        )
        .map_err(AppError::internal)?;
        Self::read_share_row(&conn, share_id)?
            .ok_or_else(|| AppError::not_found("share not found"))
    }

    pub fn revoke_share(&self, share_id: &str, actor_user_id: Uuid) -> AppResult<Vec<String>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let existing = Self::read_share_row(&conn, share_id)?
            .ok_or_else(|| AppError::not_found("share not found"))?;
        if existing.creator_user_id != actor_user_id {
            // Also allow scope owner/admin to revoke
            let role_s: Option<String> = conn
                .query_row(
                    "SELECT role FROM scope_members WHERE scope_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                    params![existing.scope_id.to_string(), actor_user_id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(AppError::internal)?;
            if !role_s.as_deref().and_then(ScopeRole::parse).is_some_and(|r| r.can_admin()) {
                return Err(AppError::forbidden("not permitted to revoke this share"));
            }
        }
        let now = ts_str(Utc::now());
        conn.execute(
            "UPDATE shares SET revoked_at = ?1, encrypted_manifest = X'', updated_at = ?1 WHERE id = ?2",
            params![now, share_id],
        )
        .map_err(AppError::internal)?;
        Ok(existing.blob_keys)
    }

    pub fn auto_suspend_share(&self, share_id: &str) -> AppResult<()> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let now = ts_str(Utc::now());
        conn.execute(
            "UPDATE shares SET revoked_at = ?1, updated_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now, share_id],
        )
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub fn list_shares(&self, user_id: Uuid) -> AppResult<Vec<ShareSummaryDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, scope_id, creator_user_id, mode, access_code_verifier IS NOT NULL, max_views, view_count, expires_at, revoked_at, allow_download, total_bytes, created_at, updated_at
                 FROM shares WHERE creator_user_id = ?1 ORDER BY created_at DESC LIMIT 200",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![user_id.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i32>(4)?,
                    r.get::<_, Option<i32>>(5)?,
                    r.get::<_, i32>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, i32>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for r in rows {
            let (id, sid, cuid, mode_s, has_code, mv, vc, exp, rev, dl, bytes, cr, up) =
                r.map_err(AppError::internal)?;
            out.push(ShareSummaryDto {
                id,
                scope_id: parse_uuid(&sid)?,
                creator_user_id: parse_uuid(&cuid)?,
                mode: ShareMode::parse(&mode_s).unwrap_or(ShareMode::PublicSnapshot),
                has_access_code: has_code != 0,
                max_views: mv,
                view_count: vc,
                expires_at: exp.as_deref().map(parse_ts).transpose()?,
                revoked_at: rev.as_deref().map(parse_ts).transpose()?,
                allow_download: dl != 0,
                total_bytes: bytes,
                created_at: parse_ts(&cr)?,
                updated_at: parse_ts(&up)?,
            });
        }
        Ok(out)
    }

    pub fn get_public_share_row(&self, share_id: &str) -> AppResult<Option<StoredShareRow>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        Self::read_share_row(&conn, share_id)
    }

    pub fn atomic_consume_public_share(
        &self,
        share_id: &str,
    ) -> AppResult<Option<StoredShareRow>> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now_str = ts_str(Utc::now());
        let updated = tx
            .execute(
                "UPDATE shares
                 SET view_count = view_count + 1, updated_at = ?2
                 WHERE id = ?1
                   AND committed = 1
                   AND mode IN ('public_snapshot', 'public_live')
                   AND revoked_at IS NULL
                   AND (expires_at IS NULL OR expires_at > ?2)
                   AND (max_views IS NULL OR view_count < max_views)",
                params![share_id, now_str],
            )
            .map_err(AppError::internal)?;
        if updated == 0 {
            return Ok(None);
        }
        let row = Self::read_share_row(&tx, share_id)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(row)
    }

    pub fn fetch_internal_share(
        &self,
        share_id: &str,
        recipient_user_id: Uuid,
    ) -> AppResult<Option<StoredInternalShareFetch>> {
        let mut conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AppError::internal)?;
        let now_str = ts_str(Utc::now());
        let grant_row = tx
            .query_row(
                "SELECT g.ephemeral_pub, g.wrapped_key, g.grant_sig, kb.sign_pub_key
                 FROM share_grants g
                 JOIN shares s ON s.id = g.share_id
                 JOIN user_key_bundles kb ON kb.user_id = s.creator_user_id
                 WHERE g.share_id = ?1 AND g.target_user_id = ?2
                   AND s.mode = 'internal' AND s.committed = 1 AND s.revoked_at IS NULL
                   AND (s.expires_at IS NULL OR s.expires_at > ?3)
                   AND (s.max_views IS NULL OR s.view_count < s.max_views)",
                params![share_id, recipient_user_id.to_string(), now_str],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(AppError::internal)?;
        let Some((ephemeral_pub, wrapped_key, grant_sig, creator_sign_pub_key)) = grant_row else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE shares SET view_count = view_count + 1, updated_at = ?2 WHERE id = ?1",
            params![share_id, now_str],
        )
        .map_err(AppError::internal)?;
        let share = Self::read_share_row(&tx, share_id)?
            .ok_or_else(AppError::share_gone)?;
        tx.commit().map_err(AppError::internal)?;
        Ok(Some(StoredInternalShareFetch {
            share,
            creator_sign_pub_key,
            ephemeral_pub,
            wrapped_key,
            grant_sig,
        }))
    }

    pub fn append_security_audit(&self, input: SecurityAuditInput) -> AppResult<()> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let meta = serde_json::to_string(&input.meta_json).unwrap_or_else(|_| "{}".into());
        conn.execute(
            "INSERT INTO security_audit_logs (org_id, scope_id, actor_user, actor_dev, action, target_id, client_ip, meta_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                input.org_id.map(|u| u.to_string()),
                input.scope_id.map(|u| u.to_string()),
                input.actor_user.map(|u| u.to_string()),
                input.actor_dev.map(|u| u.to_string()),
                input.action,
                input.target_id,
                input.client_ip,
                meta,
                ts_str(Utc::now())
            ],
        )
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub fn list_security_audit(
        &self,
        scope_id: Uuid,
        limit: usize,
    ) -> AppResult<Vec<SecurityAuditLogDto>> {
        let conn = self.conn.lock().map_err(|_| AppError::internal("db lock"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, org_id, scope_id, actor_user, actor_dev, action, target_id, client_ip, meta_json, created_at
                 FROM security_audit_logs WHERE scope_id = ?1 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(AppError::internal)?;
        let rows = stmt
            .query_map(params![scope_id.to_string(), limit.clamp(1, 500) as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(AppError::internal)?;
        let mut out = Vec::new();
        for r in rows {
            let (id, oid, sid, au, ad, act, tid, ip, mj, cr) = r.map_err(AppError::internal)?;
            out.push(SecurityAuditLogDto {
                id,
                org_id: oid.as_deref().map(parse_uuid).transpose()?,
                scope_id: sid.as_deref().map(parse_uuid).transpose()?,
                actor_user: au.as_deref().map(parse_uuid).transpose()?,
                actor_dev: ad.as_deref().map(parse_uuid).transpose()?,
                action: act,
                target_id: tid,
                client_ip: ip,
                meta_json: serde_json::from_str(&mj).unwrap_or_else(|_| serde_json::json!({})),
                created_at: parse_ts(&cr)?,
            });
        }
        Ok(out)
    }
}
