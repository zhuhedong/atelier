//! Dual-engine persistence layer for `atelier-sync-server`:
//! - `SqliteStore`: zero-dependency single-node self-hosting & deterministic E2E testing
//! - `PostgresStore`: multi-node production PostgreSQL 16 (pure-Rust `tokio-postgres` + `rustls/ring`)

pub mod postgres;
pub mod sqlite;

use crate::config::DatabaseConfig;
use crate::error::AppResult;
use atelier_sync_proto::{
    Argon2Params, AuditSegmentMeta, AuditSegmentType, ChangeRecord, DeviceInfo, KeyBundleDto,
    OrgInfo, PushItemInput, PushResponse, RetentionPolicyDto, RevisionDetailDto,
    RevisionSummaryDto, ScopeInfo, ScopeKeyGrantDto, ScopeKeyGrantInput, ScopeKind, ScopeRole,
    SecurityAuditLogDto, ShareAccessKdfParams, ShareMode, ShareSummaryDto, TrashItemDto,
    api::{
        InternalShareGrantInput, UpdateOrgPolicyRequest, UserPublicIdentityDto,
    },
};
use chrono::{DateTime, Datelike, Duration, Utc};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct StoredUserAuth {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub auth_verifier: Vec<u8>,
    pub server_auth_salt: Vec<u8>,
    pub client_kdf_salt: Vec<u8>,
    pub client_kdf_params: Argon2Params,
    pub storage_quota_bytes: i64,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct RegisterUserParams {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub auth_verifier: Vec<u8>,
    pub server_auth_salt: Vec<u8>,
    pub client_kdf_salt: Vec<u8>,
    pub client_kdf_params: Argon2Params,
    pub encrypted_root_bundle: Vec<u8>,
    pub recovery_bundle: Vec<u8>,
    pub sign_pub_key: Vec<u8>,
    pub box_pub_key: Vec<u8>,
    pub personal_scope_id: Uuid,
    pub personal_scope_name_ct: Vec<u8>,
    pub personal_scope_grant: ScopeKeyGrantInput,
    pub device_id: Uuid,
    pub device_name: String,
    pub device_os: String,
    pub app_version: String,
    pub device_pub_key: Vec<u8>,
    pub refresh_token_hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CreateDeviceParams {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub device_name: String,
    pub device_os: String,
    pub app_version: String,
    pub device_pub_key: Vec<u8>,
    pub refresh_token_hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PendingBlobRecord {
    pub storage_key: String,
    pub already_exists: bool,
}

#[derive(Debug, Clone)]
pub struct BlobRecord {
    pub chunk_id: String,
    pub storage_key: String,
    pub cipher_sha256: Vec<u8>,
    pub size_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct PushParams {
    pub scope_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub key_epoch: u32,
    pub confirm_challenge: Option<String>,
    pub idempotency_key: Option<String>,
    pub items: Vec<PushItemInput>,
}

#[derive(Debug, Clone)]
pub struct RetentionSweepReport {
    pub pruned_revisions: u64,
    pub purged_trash_items: u64,
    pub blob_keys_to_delete: Vec<String>,
    pub expired_share_blob_keys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CreateShareParams {
    pub share_id: String,
    pub scope_id: Uuid,
    pub creator_user_id: Uuid,
    pub mode: ShareMode,
    pub encrypted_manifest: Vec<u8>,
    pub blob_keys: Vec<String>,
    pub total_bytes: i64,
    pub access_code_salt: Option<Vec<u8>>,
    pub access_code_verifier: Option<Vec<u8>>,
    pub access_code_params: Option<ShareAccessKdfParams>,
    pub max_views: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub allow_download: bool,
    pub internal_grants: Vec<InternalShareGrantInput>,
}

#[derive(Debug, Clone)]
pub struct StoredShareRow {
    pub id: String,
    pub scope_id: Uuid,
    pub creator_user_id: Uuid,
    pub mode: ShareMode,
    pub encrypted_manifest: Vec<u8>,
    pub blob_keys: Vec<String>,
    pub total_bytes: i64,
    pub access_code_salt: Option<Vec<u8>>,
    pub access_code_verifier: Option<Vec<u8>>,
    pub access_code_params: Option<ShareAccessKdfParams>,
    pub max_views: Option<i32>,
    pub view_count: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub allow_download: bool,
    pub committed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct StoredInternalShareFetch {
    pub share: StoredShareRow,
    pub creator_sign_pub_key: Vec<u8>,
    pub ephemeral_pub: Vec<u8>,
    pub wrapped_key: Vec<u8>,
    pub grant_sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StoredAuditSegmentInput {
    pub id: Uuid,
    pub scope_id: Uuid,
    pub segment_type: AuditSegmentType,
    pub key_epoch: u32,
    pub time_from: DateTime<Utc>,
    pub time_to: DateTime<Utc>,
    pub entry_count: i32,
    pub prev_hash: Vec<u8>,
    pub segment_hash: Vec<u8>,
    pub device_sig: Vec<u8>,
    pub storage_key: String,
    pub size_bytes: i64,
    pub retain_until: DateTime<Utc>,
    pub uploaded_by: Uuid,
    pub uploaded_dev: Uuid,
}

#[derive(Debug, Clone)]
pub struct SecurityAuditInput {
    pub org_id: Option<Uuid>,
    pub scope_id: Option<Uuid>,
    pub actor_user: Option<Uuid>,
    pub actor_dev: Option<Uuid>,
    pub action: String,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub meta_json: serde_json::Value,
}

/// Candidate revision metadata used by the shared Grandfather-Father-Son (GFS) pruner.
#[derive(Debug, Clone)]
pub struct RevisionGcCandidate {
    pub namespace: String,
    pub item_id: String,
    pub rev: i64,
    pub pinned: bool,
    pub created_at: DateTime<Utc>,
}

/// Pure GFS revision pruning policy shared identically between SQLite and PostgreSQL backends:
/// - Always keeps `pinned == true` and the newest revision per `(namespace, item_id)`
/// - Keeps every revision newer than `now - full_revision_days`
/// - Keeps the latest revision per UTC day within `(daily_revision_days, full_revision_days]`
/// - Keeps the latest revision per ISO week within `(weekly_revision_days, daily_revision_days]`
/// - Prunes older non-pinned revisions.
pub fn select_revisions_to_prune(
    candidates: &[RevisionGcCandidate],
    policy: &RetentionPolicyDto,
    now: DateTime<Utc>,
) -> Vec<(String, String, i64)> {
    let mut by_item: BTreeMap<(&str, &str), Vec<&RevisionGcCandidate>> = BTreeMap::new();
    for c in candidates {
        by_item
            .entry((c.namespace.as_str(), c.item_id.as_str()))
            .or_default()
            .push(c);
    }

    let full_cutoff = now - Duration::days(policy.full_revision_days.max(1) as i64);
    let daily_cutoff = now - Duration::days(policy.daily_revision_days.max(policy.full_revision_days) as i64);
    let weekly_cutoff = now - Duration::days(policy.weekly_revision_days.max(policy.daily_revision_days) as i64);

    let mut prune = Vec::new();
    for ((ns, id), mut revs) in by_item {
        revs.sort_by_key(|r| r.rev);
        let newest_rev = revs.last().map(|r| r.rev).unwrap_or(-1);
        let mut kept_days: HashSet<(i32, u32)> = HashSet::new();
        let mut kept_weeks: HashSet<(i32, u32)> = HashSet::new();

        // Walk newest -> oldest so daily/weekly buckets retain the latest snapshot in each bucket.
        for r in revs.into_iter().rev() {
            if r.pinned || r.rev == newest_rev || r.created_at >= full_cutoff {
                continue;
            }
            if r.created_at >= daily_cutoff {
                let day_key = (r.created_at.year(), r.created_at.ordinal());
                if kept_days.insert(day_key) {
                    continue;
                }
            } else if r.created_at >= weekly_cutoff {
                let iso = r.created_at.iso_week();
                let week_key = (iso.year(), iso.week());
                if kept_weeks.insert(week_key) {
                    continue;
                }
            }
            prune.push((ns.to_owned(), id.to_owned(), r.rev));
        }
    }
    prune
}

#[derive(Clone)]
pub enum Store {
    Sqlite(sqlite::SqliteStore),
    Postgres(postgres::PostgresStore),
}

impl Store {
    pub async fn connect(cfg: &DatabaseConfig) -> AppResult<Self> {
        match cfg {
            DatabaseConfig::Sqlite { path } => Ok(Self::Sqlite(sqlite::SqliteStore::open(path)?)),
            DatabaseConfig::Postgres { url, ca_pem_path } => {
                let pg = postgres::PostgresStore::connect(url, ca_pem_path.as_deref()).await?;
                Ok(Self::Postgres(pg))
            }
        }
    }

    pub async fn health_check(&self) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.health_check(),
            Self::Postgres(p) => p.health_check().await,
        }
    }

    pub async fn register_user(&self, params: RegisterUserParams) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.register_user(params),
            Self::Postgres(p) => p.register_user(params).await,
        }
    }

    pub async fn find_user_by_email(&self, email: &str) -> AppResult<Option<StoredUserAuth>> {
        match self {
            Self::Sqlite(s) => s.find_user_by_email(email),
            Self::Postgres(p) => p.find_user_by_email(email).await,
        }
    }

    pub async fn find_user_public_by_email(
        &self,
        email: &str,
    ) -> AppResult<Option<UserPublicIdentityDto>> {
        match self {
            Self::Sqlite(s) => s.find_user_public_by_email(email),
            Self::Postgres(p) => p.find_user_public_by_email(email).await,
        }
    }

    pub async fn create_device(&self, params: CreateDeviceParams) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.create_device(params),
            Self::Postgres(p) => p.create_device(params).await,
        }
    }

    pub async fn verify_active_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        match self {
            Self::Sqlite(s) => s.verify_active_device(user_id, device_id),
            Self::Postgres(p) => p.verify_active_device(user_id, device_id).await,
        }
    }

    pub async fn get_device_pub_key(&self, user_id: Uuid, device_id: Uuid) -> AppResult<Vec<u8>> {
        match self {
            Self::Sqlite(s) => s.get_device_pub_key(user_id, device_id),
            Self::Postgres(p) => p.get_device_pub_key(user_id, device_id).await,
        }
    }

    pub async fn list_devices(
        &self,
        user_id: Uuid,
        current_device_id: Uuid,
    ) -> AppResult<Vec<DeviceInfo>> {
        match self {
            Self::Sqlite(s) => s.list_devices(user_id, current_device_id),
            Self::Postgres(p) => p.list_devices(user_id, current_device_id).await,
        }
    }

    pub async fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        match self {
            Self::Sqlite(s) => s.revoke_device(user_id, device_id),
            Self::Postgres(p) => p.revoke_device(user_id, device_id).await,
        }
    }

    pub async fn rotate_refresh_token(
        &self,
        old_hash: &[u8],
        new_hash: &[u8],
    ) -> AppResult<Option<(Uuid, Uuid)>> {
        match self {
            Self::Sqlite(s) => s.rotate_refresh_token(old_hash, new_hash),
            Self::Postgres(p) => p.rotate_refresh_token(old_hash, new_hash).await,
        }
    }

    pub async fn get_key_bundle(&self, user_id: Uuid) -> AppResult<KeyBundleDto> {
        match self {
            Self::Sqlite(s) => s.get_key_bundle(user_id),
            Self::Postgres(p) => p.get_key_bundle(user_id).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_key_bundle(
        &self,
        user_id: Uuid,
        encrypted_root_bundle: Vec<u8>,
        recovery_bundle: Option<Vec<u8>>,
        new_auth_verifier: Option<(Vec<u8>, Vec<u8>)>,
        new_client_kdf: Option<(Vec<u8>, Argon2Params)>,
    ) -> AppResult<KeyBundleDto> {
        match self {
            Self::Sqlite(s) => s.update_key_bundle(
                user_id,
                encrypted_root_bundle,
                recovery_bundle,
                new_auth_verifier,
                new_client_kdf,
            ),
            Self::Postgres(p) => {
                p.update_key_bundle(
                    user_id,
                    encrypted_root_bundle,
                    recovery_bundle,
                    new_auth_verifier,
                    new_client_kdf,
                )
                .await
            }
        }
    }

    pub async fn create_org(
        &self,
        owner_id: Uuid,
        name: String,
        allow_public_share: bool,
        allow_ai_exclude_share: bool,
        storage_quota_bytes: i64,
    ) -> AppResult<OrgInfo> {
        match self {
            Self::Sqlite(s) => s.create_org(
                owner_id,
                name,
                allow_public_share,
                allow_ai_exclude_share,
                storage_quota_bytes,
            ),
            Self::Postgres(p) => {
                p.create_org(
                    owner_id,
                    name,
                    allow_public_share,
                    allow_ai_exclude_share,
                    storage_quota_bytes,
                )
                .await
            }
        }
    }

    pub async fn list_orgs(&self, user_id: Uuid) -> AppResult<Vec<OrgInfo>> {
        match self {
            Self::Sqlite(s) => s.list_orgs(user_id),
            Self::Postgres(p) => p.list_orgs(user_id).await,
        }
    }

    pub async fn update_org_policy(
        &self,
        org_id: Uuid,
        actor_id: Uuid,
        req: UpdateOrgPolicyRequest,
    ) -> AppResult<OrgInfo> {
        match self {
            Self::Sqlite(s) => s.update_org_policy(org_id, actor_id, req),
            Self::Postgres(p) => p.update_org_policy(org_id, actor_id, req).await,
        }
    }

    pub async fn get_scope_share_policy(&self, scope_id: Uuid) -> AppResult<(bool, bool)> {
        match self {
            Self::Sqlite(s) => s.get_scope_share_policy(scope_id),
            Self::Postgres(p) => p.get_scope_share_policy(scope_id).await,
        }
    }

    pub async fn create_scope(
        &self,
        scope_id: Uuid,
        org_id: Option<Uuid>,
        owner_user_id: Uuid,
        kind: ScopeKind,
        name_ciphertext: Vec<u8>,
        initial_grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<ScopeInfo> {
        match self {
            Self::Sqlite(s) => s.create_scope(
                scope_id,
                org_id,
                owner_user_id,
                kind,
                name_ciphertext,
                initial_grants,
            ),
            Self::Postgres(p) => {
                p.create_scope(
                    scope_id,
                    org_id,
                    owner_user_id,
                    kind,
                    name_ciphertext,
                    initial_grants,
                )
                .await
            }
        }
    }

    pub async fn list_scopes_for_user(&self, user_id: Uuid) -> AppResult<Vec<ScopeInfo>> {
        match self {
            Self::Sqlite(s) => s.list_scopes_for_user(user_id),
            Self::Postgres(p) => p.list_scopes_for_user(user_id).await,
        }
    }

    pub async fn get_scope_role(
        &self,
        scope_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Option<ScopeRole>> {
        match self {
            Self::Sqlite(s) => s.get_scope_role(scope_id, user_id),
            Self::Postgres(p) => p.get_scope_role(scope_id, user_id).await,
        }
    }

    pub async fn get_scope_key_grants(
        &self,
        scope_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Vec<ScopeKeyGrantDto>> {
        match self {
            Self::Sqlite(s) => s.get_scope_key_grants(scope_id, user_id),
            Self::Postgres(p) => p.get_scope_key_grants(scope_id, user_id).await,
        }
    }

    pub async fn add_scope_member(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
        role: ScopeRole,
        grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.add_scope_member(scope_id, actor_id, target_user_id, role, grants),
            Self::Postgres(p) => {
                p.add_scope_member(scope_id, actor_id, target_user_id, role, grants)
                    .await
            }
        }
    }

    pub async fn rotate_scope_key(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        new_epoch: u32,
        revoke_user_ids: Vec<Uuid>,
        new_grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<u32> {
        match self {
            Self::Sqlite(s) => {
                s.rotate_scope_key(scope_id, actor_id, new_epoch, revoke_user_ids, new_grants)
            }
            Self::Postgres(p) => {
                p.rotate_scope_key(scope_id, actor_id, new_epoch, revoke_user_ids, new_grants)
                    .await
            }
        }
    }

    pub async fn get_changes(
        &self,
        scope_id: Uuid,
        since_seq: i64,
        limit: usize,
    ) -> AppResult<(u32, i64, bool, Vec<ChangeRecord>)> {
        match self {
            Self::Sqlite(s) => s.get_changes(scope_id, since_seq, limit),
            Self::Postgres(p) => p.get_changes(scope_id, since_seq, limit).await,
        }
    }

    pub async fn push_batch(&self, params: PushParams) -> AppResult<PushResponse> {
        match self {
            Self::Sqlite(s) => s.push_batch(params),
            Self::Postgres(p) => p.push_batch(params).await,
        }
    }

    pub async fn check_blobs(
        &self,
        scope_id: Uuid,
        chunk_ids: &[String],
    ) -> AppResult<Vec<String>> {
        match self {
            Self::Sqlite(s) => s.check_blobs(scope_id, chunk_ids),
            Self::Postgres(p) => p.check_blobs(scope_id, chunk_ids).await,
        }
    }

    pub async fn register_pending_blob(
        &self,
        scope_id: Uuid,
        chunk_id: &str,
        size_bytes: i64,
        cipher_sha256: &[u8],
    ) -> AppResult<PendingBlobRecord> {
        match self {
            Self::Sqlite(s) => s.register_pending_blob(scope_id, chunk_id, size_bytes, cipher_sha256),
            Self::Postgres(p) => {
                p.register_pending_blob(scope_id, chunk_id, size_bytes, cipher_sha256)
                    .await
            }
        }
    }

    pub async fn commit_blob(
        &self,
        scope_id: Uuid,
        chunk_id: &str,
    ) -> AppResult<BlobRecord> {
        match self {
            Self::Sqlite(s) => s.commit_blob(scope_id, chunk_id),
            Self::Postgres(p) => p.commit_blob(scope_id, chunk_id).await,
        }
    }

    pub async fn get_blobs(
        &self,
        scope_id: Uuid,
        chunk_ids: &[String],
    ) -> AppResult<Vec<BlobRecord>> {
        match self {
            Self::Sqlite(s) => s.get_blobs(scope_id, chunk_ids),
            Self::Postgres(p) => p.get_blobs(scope_id, chunk_ids).await,
        }
    }

    pub async fn get_retention_policy(&self, scope_id: Uuid) -> AppResult<RetentionPolicyDto> {
        match self {
            Self::Sqlite(s) => s.get_retention_policy(scope_id),
            Self::Postgres(p) => p.get_retention_policy(scope_id).await,
        }
    }

    pub async fn update_retention_policy(
        &self,
        policy: RetentionPolicyDto,
    ) -> AppResult<RetentionPolicyDto> {
        match self {
            Self::Sqlite(s) => s.update_retention_policy(policy),
            Self::Postgres(p) => p.update_retention_policy(policy).await,
        }
    }

    pub async fn list_trash(&self, scope_id: Uuid, limit: usize) -> AppResult<Vec<TrashItemDto>> {
        match self {
            Self::Sqlite(s) => s.list_trash(scope_id, limit),
            Self::Postgres(p) => p.list_trash(scope_id, limit).await,
        }
    }

    pub async fn list_revisions(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
    ) -> AppResult<Vec<RevisionSummaryDto>> {
        match self {
            Self::Sqlite(s) => s.list_revisions(scope_id, namespace, item_id),
            Self::Postgres(p) => p.list_revisions(scope_id, namespace, item_id).await,
        }
    }

    pub async fn get_revision_detail(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
    ) -> AppResult<RevisionDetailDto> {
        match self {
            Self::Sqlite(s) => s.get_revision_detail(scope_id, namespace, item_id, rev),
            Self::Postgres(p) => p.get_revision_detail(scope_id, namespace, item_id, rev).await,
        }
    }

    pub async fn restore_item(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        target_rev: Option<i64>,
        actor_user: Uuid,
        actor_dev: Uuid,
    ) -> AppResult<ChangeRecord> {
        match self {
            Self::Sqlite(s) => {
                s.restore_item(scope_id, namespace, item_id, target_rev, actor_user, actor_dev)
            }
            Self::Postgres(p) => {
                p.restore_item(scope_id, namespace, item_id, target_rev, actor_user, actor_dev)
                    .await
            }
        }
    }

    pub async fn pin_revision(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
        pinned: bool,
    ) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.pin_revision(scope_id, namespace, item_id, rev, pinned),
            Self::Postgres(p) => p.pin_revision(scope_id, namespace, item_id, rev, pinned).await,
        }
    }

    pub async fn run_retention_sweep(&self, now: DateTime<Utc>) -> AppResult<RetentionSweepReport> {
        match self {
            Self::Sqlite(s) => s.run_retention_sweep(now),
            Self::Postgres(p) => p.run_retention_sweep(now).await,
        }
    }

    pub async fn register_audit_segment(
        &self,
        input: StoredAuditSegmentInput,
    ) -> AppResult<AuditSegmentMeta> {
        match self {
            Self::Sqlite(s) => s.register_audit_segment(input),
            Self::Postgres(p) => p.register_audit_segment(input).await,
        }
    }

    pub async fn commit_audit_segment(
        &self,
        scope_id: Uuid,
        segment_id: Uuid,
    ) -> AppResult<AuditSegmentMeta> {
        match self {
            Self::Sqlite(s) => s.commit_audit_segment(scope_id, segment_id),
            Self::Postgres(p) => p.commit_audit_segment(scope_id, segment_id).await,
        }
    }

    pub async fn list_audit_segments(
        &self,
        scope_id: Uuid,
        segment_type: Option<AuditSegmentType>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> AppResult<Vec<(AuditSegmentMeta, String)>> {
        match self {
            Self::Sqlite(s) => s.list_audit_segments(scope_id, segment_type, from, to),
            Self::Postgres(p) => p.list_audit_segments(scope_id, segment_type, from, to).await,
        }
    }

    pub async fn create_share(&self, params: CreateShareParams) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.create_share(params),
            Self::Postgres(p) => p.create_share(params).await,
        }
    }

    pub async fn commit_share(&self, share_id: &str, creator_user_id: Uuid) -> AppResult<StoredShareRow> {
        match self {
            Self::Sqlite(s) => s.commit_share(share_id, creator_user_id),
            Self::Postgres(p) => p.commit_share(share_id, creator_user_id).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_share(
        &self,
        share_id: &str,
        creator_user_id: Uuid,
        encrypted_manifest: Vec<u8>,
        blob_keys: Vec<String>,
        total_bytes: i64,
        max_views: Option<Option<i32>>,
        expires_at: Option<Option<DateTime<Utc>>>,
    ) -> AppResult<StoredShareRow> {
        match self {
            Self::Sqlite(s) => s.update_share(
                share_id,
                creator_user_id,
                encrypted_manifest,
                blob_keys,
                total_bytes,
                max_views,
                expires_at,
            ),
            Self::Postgres(p) => {
                p.update_share(
                    share_id,
                    creator_user_id,
                    encrypted_manifest,
                    blob_keys,
                    total_bytes,
                    max_views,
                    expires_at,
                )
                .await
            }
        }
    }

    pub async fn revoke_share(&self, share_id: &str, actor_user_id: Uuid) -> AppResult<Vec<String>> {
        match self {
            Self::Sqlite(s) => s.revoke_share(share_id, actor_user_id),
            Self::Postgres(p) => p.revoke_share(share_id, actor_user_id).await,
        }
    }

    pub async fn auto_suspend_share(&self, share_id: &str) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.auto_suspend_share(share_id),
            Self::Postgres(p) => p.auto_suspend_share(share_id).await,
        }
    }

    pub async fn list_shares(&self, user_id: Uuid) -> AppResult<Vec<ShareSummaryDto>> {
        match self {
            Self::Sqlite(s) => s.list_shares(user_id),
            Self::Postgres(p) => p.list_shares(user_id).await,
        }
    }

    pub async fn get_public_share_row(&self, share_id: &str) -> AppResult<Option<StoredShareRow>> {
        match self {
            Self::Sqlite(s) => s.get_public_share_row(share_id),
            Self::Postgres(p) => p.get_public_share_row(share_id).await,
        }
    }

    /// Atomically checks active status, expiry, and `view_count < max_views`, increments `view_count`,
    /// and returns the share row. Returns `None` if gone/exhausted (prevents concurrent burn-after-read races).
    pub async fn atomic_consume_public_share(
        &self,
        share_id: &str,
    ) -> AppResult<Option<StoredShareRow>> {
        match self {
            Self::Sqlite(s) => s.atomic_consume_public_share(share_id),
            Self::Postgres(p) => p.atomic_consume_public_share(share_id).await,
        }
    }

    pub async fn fetch_internal_share(
        &self,
        share_id: &str,
        recipient_user_id: Uuid,
    ) -> AppResult<Option<StoredInternalShareFetch>> {
        match self {
            Self::Sqlite(s) => s.fetch_internal_share(share_id, recipient_user_id),
            Self::Postgres(p) => p.fetch_internal_share(share_id, recipient_user_id).await,
        }
    }

    pub async fn append_security_audit(&self, input: SecurityAuditInput) -> AppResult<()> {
        match self {
            Self::Sqlite(s) => s.append_security_audit(input),
            Self::Postgres(p) => p.append_security_audit(input).await,
        }
    }

    pub async fn list_security_audit(
        &self,
        scope_id: Uuid,
        limit: usize,
    ) -> AppResult<Vec<SecurityAuditLogDto>> {
        match self {
            Self::Sqlite(s) => s.list_security_audit(scope_id, limit),
            Self::Postgres(p) => p.list_security_audit(scope_id, limit).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gfs_retention_pruner_keeps_pinned_full_daily_and_weekly_buckets() {
        // Use a fixed midday UTC timestamp so `-1h` / `-2h` never straddle midnight UTC.
        let now = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let policy = RetentionPolicyDto {
            scope_id: Uuid::new_v4(),
            soft_delete_days: 30,
            full_revision_days: 7,
            daily_revision_days: 30,
            weekly_revision_days: 365,
            audit_retain_days: 180,
            bulk_delete_ratio_pct: 30,
            bulk_delete_min_items: 20,
        };
        let candidates = vec![
            // Older than 400 days: pinned must stay, unpinned pruned
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 1,
                pinned: true,
                created_at: now - Duration::days(420),
            },
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 2,
                pinned: false,
                created_at: now - Duration::days(410),
            },
            // Same day 15 days ago: rev 3 pruned, rev 4 kept (latest in day)
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 3,
                pinned: false,
                created_at: now - Duration::days(15) - Duration::hours(2),
            },
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 4,
                pinned: false,
                created_at: now - Duration::days(15) - Duration::hours(1),
            },
            // Within 7 days: both kept
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 5,
                pinned: false,
                created_at: now - Duration::days(2),
            },
            RevisionGcCandidate {
                namespace: "kb_doc".into(),
                item_id: "doc1".into(),
                rev: 6,
                pinned: false,
                created_at: now - Duration::hours(1),
            },
        ];

        let pruned = select_revisions_to_prune(&candidates, &policy, now);
        let pruned_revs: Vec<i64> = pruned.into_iter().map(|(_, _, r)| r).collect();
        assert_eq!(pruned_revs, vec![3, 2]);
    }
}
