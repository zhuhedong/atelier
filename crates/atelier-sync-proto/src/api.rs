//! RFC-07 §4 & §8: Canonical namespaces, error codes, REST API DTOs and real-time WS/SSE events.

use crate::crypto::Argon2Params;
use crate::share::{ShareAccessKdfParams, ShareMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Standardized sync namespaces covering L1 (structured), L2 (knowledge/assets) and L3 (audit).
pub mod namespaces {
    // L1: Credentials & structured workbench assets
    pub const VAULT_SECRET: &str = "vault_secret";
    pub const SSH_HOST: &str = "ssh_host";
    pub const SSH_GATEWAY: &str = "ssh_gateway";
    pub const DB_CONN: &str = "db_conn";
    pub const RDP_HOST: &str = "rdp_host";
    pub const PROJECT: &str = "project";
    pub const PRESET: &str = "preset";
    pub const AI_PROFILE: &str = "ai_profile";
    pub const HOST_SETTINGS: &str = "host_settings";

    // L1: Knowledge non-derived user state & live share registry
    pub const KB_SPACE: &str = "kb_space";
    pub const KB_HIGHLIGHT: &str = "kb_highlight";
    pub const KB_ITEM_STATE: &str = "kb_item_state";
    pub const KB_READ_STATE: &str = "kb_read_state";
    pub const KB_FEED: &str = "kb_feed";
    pub const SHARE_REGISTRY: &str = "share_registry";

    // L2: Knowledge documents & large binary assets
    pub const KB_DOC: &str = "kb_doc";
    pub const KB_ASSET: &str = "kb_asset";

    // L3: Append-only audit streams (dedicated endpoints)
    pub const AUDIT_DB_SQL: &str = "audit_db_sql";
    pub const AUDIT_SSH_LOG: &str = "audit_ssh_log";

    pub const ALL_SYNC_NAMESPACES: &[&str] = &[
        VAULT_SECRET,
        SSH_HOST,
        SSH_GATEWAY,
        DB_CONN,
        RDP_HOST,
        PROJECT,
        PRESET,
        AI_PROFILE,
        HOST_SETTINGS,
        KB_SPACE,
        KB_HIGHLIGHT,
        KB_ITEM_STATE,
        KB_READ_STATE,
        KB_FEED,
        SHARE_REGISTRY,
        KB_DOC,
        KB_ASSET,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ErrBadRequest,
    ErrUnauthorized,
    ErrDeviceRevoked,
    ErrForbidden,
    ErrNotFound,
    ErrConflict,
    ErrRevConflict,
    ErrStaleKeyEpoch,
    ErrSharePolicyDenied,
    ErrShareGone,
    ErrQuotaExceeded,
    ErrBulkDeleteConfirmRequired,
    ErrRateLimited,
    ErrInternal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
}

impl OrgRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub fn can_manage(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Personal,
    Team,
}

impl ScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Team => "team",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "personal" => Some(Self::Personal),
            "team" => Some(Self::Team),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRole {
    Owner,
    Admin,
    Editor,
    Viewer,
}

impl ScopeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Editor => "editor",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "editor" => Some(Self::Editor),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Editor)
    }

    pub fn can_admin(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSegmentType {
    DbSql,
    SshSession,
}

impl AuditSegmentType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DbSql => "db_sql",
            Self::SshSession => "ssh_session",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "db_sql" => Some(Self::DbSql),
            "ssh_session" => Some(Self::SshSession),
            _ => None,
        }
    }
}

// ============================================================
// Auth, Keys & Device DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParamsRequest {
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParamsResponse {
    pub client_kdf_salt_b64: String,
    pub client_kdf_params: Argon2Params,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    pub auth_key_b64: String,
    pub client_kdf_salt_b64: String,
    pub client_kdf_params: Argon2Params,
    /// Client pre-generates `user_id` so the root bundle AAD can already be bound to it.
    pub user_id: Uuid,
    pub encrypted_root_bundle_b64: String,
    pub recovery_bundle_b64: String,
    pub sign_pub_key_b64: String,
    pub box_pub_key_b64: String,
    /// Initial personal scope metadata encrypted under personal scope key.
    pub personal_scope_id: Uuid,
    pub personal_scope_name_ct_b64: String,
    pub personal_scope_grant: ScopeKeyGrantInput,
    pub device_name: String,
    pub device_os: String,
    #[serde(default)]
    pub app_version: String,
    pub device_pub_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub personal_scope_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub auth_key_b64: String,
    pub device_name: String,
    pub device_os: String,
    #[serde(default)]
    pub app_version: String,
    pub device_pub_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub device_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
    pub key_bundle: KeyBundleDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyBundleDto {
    pub user_id: Uuid,
    pub encrypted_root_bundle_b64: String,
    pub recovery_bundle_b64: String,
    pub sign_pub_key_b64: String,
    pub box_pub_key_b64: String,
    pub key_version: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateKeyBundleRequest {
    pub encrypted_root_bundle_b64: String,
    #[serde(default)]
    pub recovery_bundle_b64: Option<String>,
    #[serde(default)]
    pub new_auth_key_b64: Option<String>,
    #[serde(default)]
    pub new_client_kdf_salt_b64: Option<String>,
    #[serde(default)]
    pub new_client_kdf_params: Option<Argon2Params>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPublicIdentityDto {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub sign_pub_key_b64: String,
    pub box_pub_key_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: Uuid,
    pub device_name: String,
    pub device_os: String,
    pub app_version: String,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub is_current: bool,
}

// ============================================================
// Orgs, Scopes & Key Grants DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateOrgRequest {
    pub name: String,
    #[serde(default = "default_true")]
    pub allow_public_share: bool,
    #[serde(default)]
    pub allow_ai_exclude_share: bool,
    #[serde(default)]
    pub storage_quota_bytes: Option<i64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateOrgPolicyRequest {
    pub allow_public_share: Option<bool>,
    pub allow_ai_exclude_share: Option<bool>,
    pub storage_quota_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgInfo {
    pub id: Uuid,
    pub name: String,
    pub role: OrgRole,
    pub allow_public_share: bool,
    pub allow_ai_exclude_share: bool,
    pub storage_quota_bytes: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeKeyGrantInput {
    pub target_user_id: Uuid,
    pub key_epoch: u32,
    pub ephemeral_pub_b64: String,
    pub wrapped_key_b64: String,
    pub grant_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeKeyGrantDto {
    pub scope_id: Uuid,
    pub user_id: Uuid,
    pub key_epoch: u32,
    pub ephemeral_pub_b64: String,
    pub wrapped_key_b64: String,
    pub granted_by: Uuid,
    pub grantor_sign_pub_key_b64: String,
    pub grant_sig_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateScopeRequest {
    pub scope_id: Uuid,
    pub org_id: Option<Uuid>,
    pub kind: ScopeKind,
    pub name_ciphertext_b64: String,
    pub initial_grants: Vec<ScopeKeyGrantInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeInfo {
    pub id: Uuid,
    pub org_id: Option<Uuid>,
    pub owner_user_id: Uuid,
    pub kind: ScopeKind,
    pub role: ScopeRole,
    pub name_ciphertext_b64: String,
    pub head_seq: i64,
    pub current_epoch: u32,
    pub used_bytes: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeMemberRequest {
    pub user_id: Uuid,
    pub role: ScopeRole,
    pub key_grants: Vec<ScopeKeyGrantInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKeyRequest {
    pub new_epoch: u32,
    #[serde(default)]
    pub revoke_user_ids: Vec<Uuid>,
    pub new_grants: Vec<ScopeKeyGrantInput>,
}

// ============================================================
// Sync Ledger (Changes & Push) DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub namespace: String,
    pub item_id: String,
    pub rev: i64,
    pub seq: i64,
    pub key_epoch: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_b64: Option<String>,
    #[serde(default)]
    pub blob_chunks: Vec<String>,
    pub payload_bytes: i64,
    pub deleted_at: Option<DateTime<Utc>>,
    pub updated_by_user: Uuid,
    pub updated_by_dev: Uuid,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangesResponse {
    pub scope_id: Uuid,
    pub current_epoch: u32,
    pub head_seq: i64,
    pub has_more: bool,
    pub changes: Vec<ChangeRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushItemInput {
    pub namespace: String,
    pub item_id: String,
    pub base_rev: i64,
    pub deleted: bool,
    #[serde(default)]
    pub envelope_b64: Option<String>,
    #[serde(default)]
    pub blob_chunks: Vec<String>,
    pub payload_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRequest {
    pub key_epoch: u32,
    #[serde(default)]
    pub confirm_challenge: Option<String>,
    pub items: Vec<PushItemInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushAcceptedItem {
    pub namespace: String,
    pub item_id: String,
    pub new_rev: i64,
    pub seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushConflictItem {
    pub namespace: String,
    pub item_id: String,
    pub expected_base_rev: i64,
    pub server_rev: i64,
    pub server_seq: i64,
    pub server_key_epoch: u32,
    #[serde(default)]
    pub server_envelope_b64: Option<String>,
    #[serde(default)]
    pub server_blob_chunks: Vec<String>,
    pub server_deleted_at: Option<DateTime<Utc>>,
    pub server_updated_by_dev: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushResponse {
    pub head_seq: i64,
    pub accepted: Vec<PushAcceptedItem>,
    pub conflicts: Vec<PushConflictItem>,
}

// ============================================================
// CAS Blobs DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobCheckRequest {
    pub chunk_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobCheckResponse {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPresignUploadRequest {
    pub chunk_id: String,
    pub size_bytes: i64,
    pub cipher_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPresignUploadResponse {
    pub chunk_id: String,
    pub upload_url: String,
    pub expires_in_secs: u64,
    pub already_exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobCommitRequest {
    pub chunk_id: String,
    pub size_bytes: i64,
    pub cipher_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPresignDownloadRequest {
    pub chunk_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobDownloadEntry {
    pub chunk_id: String,
    pub download_url: String,
    pub cipher_sha256_hex: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPresignDownloadResponse {
    pub downloads: Vec<BlobDownloadEntry>,
    pub expires_in_secs: u64,
}

// ============================================================
// Retention, Trash & Revision History DTOs
// ============================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicyDto {
    pub scope_id: Uuid,
    pub soft_delete_days: i32,
    pub full_revision_days: i32,
    pub daily_revision_days: i32,
    pub weekly_revision_days: i32,
    pub audit_retain_days: i32,
    pub bulk_delete_ratio_pct: i32,
    pub bulk_delete_min_items: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashItemDto {
    pub namespace: String,
    pub item_id: String,
    pub rev: i64,
    pub key_epoch: u32,
    pub payload_bytes: i64,
    pub deleted_at: DateTime<Utc>,
    pub updated_by_user: Uuid,
    pub updated_by_dev: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionSummaryDto {
    pub namespace: String,
    pub item_id: String,
    pub rev: i64,
    pub seq: i64,
    pub key_epoch: u32,
    pub payload_bytes: i64,
    pub deleted: bool,
    pub pinned: bool,
    pub updated_by_user: Uuid,
    pub updated_by_dev: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionDetailDto {
    pub summary: RevisionSummaryDto,
    pub envelope_b64: Option<String>,
    pub blob_chunks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreItemRequest {
    /// If set, restores this specific historical revision; otherwise restores latest non-deleted revision.
    #[serde(default)]
    pub target_rev: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinRevisionRequest {
    pub pinned: bool,
}

// ============================================================
// L3 Append-Only Audit Segments & Security Audit DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPresignRequest {
    pub segment_id: Uuid,
    pub segment_type: AuditSegmentType,
    pub key_epoch: u32,
    pub time_from: DateTime<Utc>,
    pub time_to: DateTime<Utc>,
    pub entry_count: i32,
    pub prev_hash_hex: String,
    pub segment_hash_hex: String,
    pub device_sig_b64: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPresignResponse {
    pub segment_id: Uuid,
    pub upload_url: String,
    pub retain_until: DateTime<Utc>,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSegmentMeta {
    pub id: Uuid,
    pub scope_id: Uuid,
    pub segment_type: AuditSegmentType,
    pub key_epoch: u32,
    pub time_from: DateTime<Utc>,
    pub time_to: DateTime<Utc>,
    pub entry_count: i32,
    pub prev_hash_hex: String,
    pub segment_hash_hex: String,
    pub size_bytes: i64,
    pub retain_until: DateTime<Utc>,
    pub uploaded_by: Uuid,
    pub uploaded_dev: Uuid,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditLogDto {
    pub id: i64,
    pub org_id: Option<Uuid>,
    pub scope_id: Option<Uuid>,
    pub actor_user: Option<Uuid>,
    pub actor_dev: Option<Uuid>,
    pub action: String,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub meta_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

// ============================================================
// Zero-Knowledge Share Link DTOs
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAssetUploadSpec {
    pub blob_key: String,
    pub size_bytes: i64,
    pub cipher_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalShareGrantInput {
    pub target_user_id: Uuid,
    pub ephemeral_pub_b64: String,
    pub wrapped_key_b64: String,
    pub grant_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShareRequest {
    pub scope_id: Uuid,
    pub mode: ShareMode,
    /// Optional client-chosen high-entropy Base62 ID (so client can bind manifest AAD before POST).
    pub share_id: String,
    pub encrypted_manifest_b64: String,
    #[serde(default)]
    pub assets: Vec<ShareAssetUploadSpec>,
    #[serde(default)]
    pub access_code_salt_b64: Option<String>,
    #[serde(default)]
    pub access_code_proof_b64: Option<String>,
    #[serde(default)]
    pub access_code_params: Option<ShareAccessKdfParams>,
    #[serde(default)]
    pub max_views: Option<i32>,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub allow_download: bool,
    /// Marks whether source document had `ai_exclude: true` so server enforces org policy.
    #[serde(default)]
    pub source_ai_exclude: bool,
    #[serde(default)]
    pub internal_grants: Vec<InternalShareGrantInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAssetUploadUrl {
    pub blob_key: String,
    pub upload_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShareResponse {
    pub share_id: String,
    pub mode: ShareMode,
    pub expires_at: Option<DateTime<Utc>>,
    pub asset_uploads: Vec<ShareAssetUploadUrl>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateShareRequest {
    pub encrypted_manifest_b64: String,
    #[serde(default)]
    pub assets: Vec<ShareAssetUploadSpec>,
    #[serde(default)]
    pub max_views: Option<Option<i32>>,
    #[serde(default)]
    pub expires_in_secs: Option<Option<u64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareSummaryDto {
    pub id: String,
    pub scope_id: Uuid,
    pub creator_user_id: Uuid,
    pub mode: ShareMode,
    pub has_access_code: bool,
    pub max_views: Option<i32>,
    pub view_count: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub allow_download: bool,
    pub total_bytes: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicShareMetaResponse {
    pub share_id: String,
    pub mode: ShareMode,
    pub requires_access_code: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_code_salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_code_params: Option<ShareAccessKdfParams>,
    pub allow_download: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub remaining_views: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicShareFetchRequest {
    #[serde(default)]
    pub access_code_proof_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAssetDownloadUrl {
    pub blob_key: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicShareFetchResponse {
    pub share_id: String,
    pub encrypted_manifest_b64: String,
    pub asset_downloads: Vec<ShareAssetDownloadUrl>,
    pub allow_download: bool,
    pub view_count: i32,
    pub max_views: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalShareFetchResponse {
    pub share_id: String,
    pub creator_user_id: Uuid,
    pub creator_sign_pub_key_b64: String,
    pub ephemeral_pub_b64: String,
    pub wrapped_key_b64: String,
    pub grant_sig_b64: String,
    pub encrypted_manifest_b64: String,
    pub asset_downloads: Vec<ShareAssetDownloadUrl>,
    pub allow_download: bool,
    pub expires_at: Option<DateTime<Utc>>,
}

// ============================================================
// Real-time WebSocket / SSE Event Frames
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerEvent {
    ScopeUpdated {
        scope_id: Uuid,
        head_seq: i64,
        origin_device_id: Uuid,
    },
    KeyRotated {
        scope_id: Uuid,
        new_epoch: u32,
    },
    DeviceRevoked {
        device_id: Uuid,
    },
    ShareRevoked {
        share_id: String,
    },
    Heartbeat {
        server_time: DateTime<Utc>,
    },
}
