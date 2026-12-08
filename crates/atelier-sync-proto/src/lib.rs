//! RFC-07 shared protocol & zero-knowledge cryptography primitives (`atelier-sync-proto`).
//!
//! Shared by both client (`atelier-sync`) and server (`atelier-sync-server`) with strictly
//! zero database or network transport dependencies.

pub mod api;
pub mod crypto;
pub mod share;

pub use api::{
    ApiErrorBody, AuditSegmentMeta, AuditSegmentType, BlobCheckRequest, BlobCheckResponse,
    BlobCommitRequest, BlobPresignDownloadRequest, BlobPresignDownloadResponse,
    BlobPresignUploadRequest, BlobPresignUploadResponse, ChangeRecord, ChangesResponse,
    CreateOrgRequest, CreateScopeRequest, CreateShareRequest, CreateShareResponse, DeviceInfo,
    ErrorCode, InternalShareFetchResponse, KeyBundleDto, LoginRequest, LoginResponse, OrgInfo,
    OrgRole, PublicShareFetchRequest, PublicShareFetchResponse, PushAcceptedItem,
    PushConflictItem, PushItemInput, PushRequest, PushResponse, RefreshRequest, RegisterRequest,
    RegisterResponse, RetentionPolicyDto, RevisionDetailDto, RevisionSummaryDto, RotateKeyRequest,
    ScopeInfo, ScopeKeyGrantDto, ScopeKeyGrantInput, ScopeKind, ScopeMemberRequest, ScopeRole,
    SecurityAuditLogDto,
    ShareSummaryDto, TrashItemDto, UpdateShareRequest, WsServerEvent, namespaces,
};
pub use crypto::{
    Argon2Params, CAS_CHUNK_SIZE, CryptoError, EncryptedEnvelopeV2, Key32, ScopeKeyGrantCrypto,
    UserIdentityMaterial, compute_scope_chunk_id, constant_time_eq, decrypt_envelope,
    derive_auth_key, derive_dedup_key, derive_item_key, derive_kek, derive_master_seed,
    encrypt_envelope, format_audit_aad, format_blob_aad, format_item_aad, generate_recovery_key,
    parse_recovery_key, sha256_bytes, split_into_chunks, unwrap_recovery_bundle,
    unwrap_scope_key, unwrap_user_bundle, wrap_recovery_bundle, wrap_scope_key, wrap_user_bundle,
};
pub use share::{
    DEFAULT_SHARE_PBKDF2_ITERS, ShareAccessKdfParams, ShareAssetRef, ShareBundlePayload,
    ShareHighlight, ShareManifestEnvelope, ShareMode, build_public_share_url,
    compute_access_code_proof, decrypt_share_asset, decrypt_share_manifest,
    derive_share_content_key, encrypt_share_asset, encrypt_share_manifest, parse_public_share_url,
    redact_runbook_markdown, unwrap_internal_share_key, wrap_internal_share_key,
};
