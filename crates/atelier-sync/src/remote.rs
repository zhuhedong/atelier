//! RFC-07 Remote Multi-User Zero-Knowledge Sync, Retention, Audit & Safe Share Client Engine.
//!
//! Works strictly zero-knowledge: all L1/L2/L3 items and share bundles are encrypted client-side
//! with ChaCha20-Poly1305 + mandatory AAD before leaving the device.

use crate::outbox::{AuditWatermark, SyncStateStore};
use crate::{SyncError, build_http};
use atelier_ai::NetworkClientConfig;
use atelier_sync_proto::{
    ApiErrorBody, Argon2Params, AuditSegmentMeta, AuditSegmentType, BlobCheckRequest,
    BlobCheckResponse, BlobCommitRequest, BlobPresignDownloadRequest, BlobPresignDownloadResponse,
    BlobPresignUploadRequest, BlobPresignUploadResponse, ChangesResponse, CreateOrgRequest,
    CreateScopeRequest, CreateShareRequest, CreateShareResponse, DeviceInfo, EncryptedEnvelopeV2,
    ErrorCode, InternalShareFetchResponse, Key32, LoginRequest, LoginResponse, OrgInfo,
    PushItemInput, PushRequest, PushResponse, RefreshRequest, RegisterRequest, RegisterResponse,
    RetentionPolicyDto, RevisionDetailDto, RevisionSummaryDto, RotateKeyRequest, ScopeInfo,
    ScopeKeyGrantCrypto, ScopeKeyGrantDto, ScopeKeyGrantInput, ScopeKind, ScopeMemberRequest,
    ScopeRole, SecurityAuditLogDto, ShareAccessKdfParams, ShareAssetRef, ShareBundlePayload,
    ShareHighlight, ShareMode, ShareSummaryDto, TrashItemDto, UpdateShareRequest,
    UserIdentityMaterial, WsServerEvent,
    api::{
        AuditPresignRequest, AuditPresignResponse, InternalShareGrantInput, KdfParamsRequest,
        KdfParamsResponse, PinRevisionRequest, RestoreItemRequest, ShareAssetUploadSpec,
        UserPublicIdentityDto,
    },
    build_public_share_url, compute_access_code_proof, compute_scope_chunk_id,
    crypto::INLINE_ENVELOPE_MAX_BYTES,
    decrypt_envelope, decrypt_share_manifest, derive_auth_key, derive_dedup_key, derive_item_key,
    derive_kek, derive_master_seed, derive_share_content_key, encrypt_envelope, encrypt_share_asset,
    encrypt_share_manifest, format_audit_aad, format_blob_aad, format_item_aad,
    generate_recovery_key, namespaces, redact_runbook_markdown, sha256_bytes, split_into_chunks,
    unwrap_internal_share_key, unwrap_recovery_bundle, unwrap_scope_key, unwrap_user_bundle,
    wrap_internal_share_key, wrap_recovery_bundle, wrap_scope_key, wrap_user_bundle,
};
use atelier_vault::{SyncedSecretRecord, VaultManager};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::StreamExt;
use mod_knowledge::{
    KnowledgeIndex, LocalSpaceMounts, LogicalSpaceMeta, SyncedDocReadState, SyncedItemState,
    model::{Highlight, SpaceConfig},
};
use rand::RngCore;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Client-side authenticated zero-knowledge session (persisted ONLY inside `atelier-vault`
/// under `SecretScope::Sync`, never in plaintext `config.json`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RemoteSyncSession {
    #[zeroize(skip)]
    pub server_url: String,
    #[zeroize(skip)]
    pub user_id: Uuid,
    #[zeroize(skip)]
    pub email: String,
    #[zeroize(skip)]
    pub device_id: Uuid,
    #[zeroize(skip)]
    pub personal_scope_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
    pub identity: UserIdentityMaterial,
    pub device_sign_secret: [u8; 32],
    /// Decrypted `ScopeKey` cache keyed by `"<scope_id>:<epoch>"` (base64 32B).
    #[zeroize(skip)]
    pub cached_scope_keys_b64: BTreeMap<String, String>,
}

impl std::fmt::Debug for RemoteSyncSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSyncSession")
            .field("server_url", &self.server_url)
            .field("email", &self.email)
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("tokens", &"***REDACTED***")
            .finish()
    }
}

impl RemoteSyncSession {
    pub fn to_vault_json(&self) -> Result<String, SyncError> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn from_vault_json(raw: &str) -> Result<Self, SyncError> {
        Ok(serde_json::from_str(raw)?)
    }

    pub fn put_scope_key(&mut self, scope_id: Uuid, epoch: u32, key: &Key32) {
        self.cached_scope_keys_b64
            .insert(format!("{scope_id}:{epoch}"), B64.encode(key.as_bytes()));
    }

    pub fn get_scope_key(&self, scope_id: Uuid, epoch: u32) -> Option<Key32> {
        let b64 = self.cached_scope_keys_b64.get(&format!("{scope_id}:{epoch}"))?;
        let raw = B64.decode(b64).ok()?;
        Key32::try_from_slice(&raw).ok()
    }

    pub fn latest_scope_key(&self, scope_id: Uuid) -> Option<(u32, Key32)> {
        let prefix = format!("{scope_id}:");
        let mut best: Option<(u32, String)> = None;
        for (k, v) in &self.cached_scope_keys_b64 {
            if let Some(ep_s) = k.strip_prefix(&prefix)
                && let Ok(ep) = ep_s.parse::<u32>()
                && best.as_ref().is_none_or(|(b_ep, _)| ep > *b_ep)
            {
                best = Some((ep, v.clone()));
            }
        }
        let (ep, b64) = best?;
        let raw = B64.decode(b64).ok()?;
        Some((ep, Key32::try_from_slice(&raw).ok()?))
    }

    pub fn device_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.device_sign_secret)
    }
}

/// Summary of one full bidirectional L1+L2+L3 sync cycle against `atelier-sync-server`.
#[derive(Debug, Clone, Default)]
pub struct RemoteSyncReport {
    pub scope_id: Uuid,
    pub pulled_items: usize,
    pub pushed_items: usize,
    pub blobs_uploaded: usize,
    pub blobs_dedup_skipped: usize,
    pub conflicts_saved: Vec<PathBuf>,
    pub audit_segments_uploaded: usize,
    pub head_seq: i64,
    pub timestamp: DateTime<Utc>,
}

/// Options for creating a zero-knowledge share link from a Knowledge Hub document.
#[derive(Debug, Clone)]
pub struct CreateKnowledgeShareOptions {
    pub mode: ShareMode,
    pub title: String,
    pub markdown: String,
    pub tags: Vec<String>,
    pub author_display: String,
    pub ai_exclude: bool,
    pub allow_ai_exclude_override: bool,
    pub redact_runbook: bool,
    pub allow_download: bool,
    pub access_code: Option<String>,
    pub max_views: Option<i32>,
    pub expires_in_secs: Option<u64>,
    pub highlights: Vec<ShareHighlight>,
    /// Local `(logical_rel_path, disk_path, mime_type)` assets referenced by the document.
    pub local_assets: Vec<(String, PathBuf, String)>,
    /// Target organization member emails (used only when `mode == ShareMode::Internal`).
    pub internal_recipient_emails: Vec<String>,
    /// Optional custom share base URL (defaults to `session.server_url`).
    pub share_base_url: Option<String>,
    /// PBKDF2 iterations when `access_code` is set (defaults to `DEFAULT_SHARE_PBKDF2_ITERS`).
    pub pbkdf2_iterations: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedShareLink {
    pub share_id: String,
    pub share_url: String,
    pub mode: ShareMode,
    pub share_key_b64: String,
    pub has_access_code: bool,
    pub access_code_salt_b64: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub redacted_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedDocPayload {
    space_id: String,
    rel_path: String,
    content_utf8: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedAssetMetaPayload {
    space_id: String,
    rel_path: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedFilePayload {
    rel_path: String,
    bytes_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedSpaceHighlightPayload {
    space_id: String,
    highlight: Highlight,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedSpaceItemStatePayload {
    space_id: String,
    item_state: SyncedItemState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncedSpaceReadStatePayload {
    space_id: String,
    read_state: SyncedDocReadState,
}

/// High-level client for `atelier-sync-server` supporting full RFC-07 operations.
#[derive(Clone)]
pub struct RemoteSyncClient {
    http: Client,
    fast_kdf_for_tests: bool,
}

impl RemoteSyncClient {
    pub fn new(net: &NetworkClientConfig) -> Result<Self, SyncError> {
        Ok(Self {
            http: build_http(net)?,
            fast_kdf_for_tests: false,
        })
    }

    pub fn with_fast_kdf_for_tests(mut self) -> Self {
        self.fast_kdf_for_tests = true;
        self
    }

    fn map_api_error(status: StatusCode, body_text: &str) -> SyncError {
        if let Ok(api_err) = serde_json::from_str::<ApiErrorBody>(body_text) {
            if api_err.code == ErrorCode::ErrBulkDeleteConfirmRequired
                && let Some(details) = api_err.details
            {
                let challenge = details["confirm_challenge"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let delete_count = details["delete_count"].as_u64().unwrap_or(0) as usize;
                let active_count = details["active_count"].as_u64().unwrap_or(0) as usize;
                return SyncError::BulkDeleteConfirmRequired {
                    challenge,
                    delete_count,
                    active_count,
                };
            }
            if api_err.code == ErrorCode::ErrDeviceRevoked {
                return SyncError::DeviceRevoked;
            }
            return SyncError::RemoteApi {
                status: status.as_u16(),
                code: format!("{:?}", api_err.code),
                message: api_err.message,
            };
        }
        SyncError::RemoteApi {
            status: status.as_u16(),
            code: "HTTP_ERROR".into(),
            message: body_text.to_owned(),
        }
    }

    async fn parse_json<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
    ) -> Result<T, SyncError> {
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::map_api_error(status, &text));
        }
        Ok(serde_json::from_str(&text)?)
    }

    async fn ensure_ok(resp: reqwest::Response) -> Result<(), SyncError> {
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(Self::map_api_error(status, &text))
    }

    /// Registers a brand-new zero-knowledge account, creating the user's identity keypair,
    /// `UserRootKey`, `RecoveryKey`, and personal scope key locally before sending only ciphertexts.
    /// Returns `(RemoteSyncSession, human_readable_recovery_key)`.
    pub async fn register(
        &self,
        server_url: &str,
        email: &str,
        display_name: &str,
        passphrase: &str,
        device_name: &str,
    ) -> Result<(RemoteSyncSession, String), SyncError> {
        let base = server_url.trim_end_matches('/').to_owned();
        let user_id = Uuid::new_v4();
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let kdf_params = if self.fast_kdf_for_tests {
            Argon2Params::fast_for_tests()
        } else {
            Argon2Params::default()
        };

        let seed = derive_master_seed(passphrase, &salt, kdf_params)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let auth_key = derive_auth_key(&seed);
        let kek = derive_kek(&seed);

        let identity = UserIdentityMaterial::generate();
        let root_bundle = wrap_user_bundle(&identity, &kek, user_id)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let (rec_key, rec_display) = generate_recovery_key();
        let rec_bundle = wrap_recovery_bundle(&identity, &rec_key, user_id)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;

        let personal_scope_id = Uuid::new_v4();
        let personal_scope_key = Key32::generate();
        let grant = wrap_scope_key(
            personal_scope_id,
            user_id,
            1,
            &personal_scope_key,
            &identity.box_pub_key(),
            &identity,
        )
        .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let item_key = derive_item_key(&personal_scope_key);
        let name_aad = format_item_aad(personal_scope_id, "scope_meta", "name", 1, 1);
        let name_ct = encrypt_envelope(b"Personal", &item_key, 1, name_aad.as_bytes(), false)
            .map_err(|e| SyncError::Crypto(e.to_string()))?
            .to_bytes();

        let mut dev_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dev_secret);
        let dev_pub = SigningKey::from_bytes(&dev_secret).verifying_key().to_bytes();

        let req = RegisterRequest {
            email: email.trim().to_ascii_lowercase(),
            display_name: display_name.trim().to_owned(),
            auth_key_b64: B64.encode(auth_key.as_bytes()),
            client_kdf_salt_b64: B64.encode(salt),
            client_kdf_params: kdf_params,
            user_id,
            encrypted_root_bundle_b64: B64.encode(root_bundle),
            recovery_bundle_b64: B64.encode(rec_bundle),
            sign_pub_key_b64: B64.encode(identity.sign_pub_key()),
            box_pub_key_b64: B64.encode(identity.box_pub_key()),
            personal_scope_id,
            personal_scope_name_ct_b64: B64.encode(name_ct),
            personal_scope_grant: ScopeKeyGrantInput {
                target_user_id: user_id,
                key_epoch: 1,
                ephemeral_pub_b64: B64.encode(grant.ephemeral_pub),
                wrapped_key_b64: B64.encode(grant.wrapped_key),
                grant_sig_b64: B64.encode(grant.grant_sig),
            },
            device_name: device_name.to_owned(),
            device_os: std::env::consts::OS.to_owned(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            device_pub_key_b64: B64.encode(dev_pub),
        };

        let resp = self
            .http
            .post(format!("{base}/v1/auth/register"))
            .json(&req)
            .send()
            .await?;
        let reg: RegisterResponse = Self::parse_json(resp).await?;

        let mut session = RemoteSyncSession {
            server_url: base,
            user_id: reg.user_id,
            email: email.trim().to_ascii_lowercase(),
            device_id: reg.device_id,
            personal_scope_id: reg.personal_scope_id,
            access_token: reg.access_token,
            refresh_token: reg.refresh_token,
            identity,
            device_sign_secret: dev_secret,
            cached_scope_keys_b64: BTreeMap::new(),
        };
        session.put_scope_key(personal_scope_id, 1, &personal_scope_key);
        Ok((session, rec_display))
    }

    /// Logs in on a new or existing device, unwraps `UserIdentityMaterial` locally using KEK,
    /// and loads the user's personal scope key.
    pub async fn login(
        &self,
        server_url: &str,
        email: &str,
        passphrase: &str,
        device_name: &str,
    ) -> Result<RemoteSyncSession, SyncError> {
        let base = server_url.trim_end_matches('/').to_owned();
        let kdf_resp = self
            .http
            .post(format!("{base}/v1/auth/kdf-params"))
            .json(&KdfParamsRequest {
                email: email.trim().to_ascii_lowercase(),
            })
            .send()
            .await?;
        let kdf: KdfParamsResponse = Self::parse_json(kdf_resp).await?;
        let salt = B64
            .decode(&kdf.client_kdf_salt_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        let seed = derive_master_seed(passphrase, &salt, kdf.client_kdf_params)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let auth_key = derive_auth_key(&seed);
        let kek = derive_kek(&seed);

        let mut dev_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dev_secret);
        let dev_pub = SigningKey::from_bytes(&dev_secret).verifying_key().to_bytes();

        let login_resp = self
            .http
            .post(format!("{base}/v1/auth/login"))
            .json(&LoginRequest {
                email: email.trim().to_ascii_lowercase(),
                auth_key_b64: B64.encode(auth_key.as_bytes()),
                device_name: device_name.to_owned(),
                device_os: std::env::consts::OS.to_owned(),
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                device_pub_key_b64: B64.encode(dev_pub),
            })
            .send()
            .await?;
        let body: LoginResponse = Self::parse_json(login_resp).await?;

        let root_bundle_raw = B64
            .decode(&body.key_bundle.encrypted_root_bundle_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        let identity = unwrap_user_bundle(&root_bundle_raw, &kek, body.user_id)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;

        let mut session = RemoteSyncSession {
            server_url: base,
            user_id: body.user_id,
            email: body.email,
            device_id: body.device_id,
            personal_scope_id: Uuid::nil(),
            access_token: body.access_token,
            refresh_token: body.refresh_token,
            identity,
            device_sign_secret: dev_secret,
            cached_scope_keys_b64: BTreeMap::new(),
        };

        let scopes = self.list_scopes(&session).await?;
        if let Some(personal) = scopes.iter().find(|s| s.kind == ScopeKind::Personal) {
            session.personal_scope_id = personal.id;
        }
        for s in &scopes {
            let _ = self.load_scope_keys(&mut session, s.id).await;
        }
        Ok(session)
    }

    /// Unwraps a user's `UserIdentityMaterial` using their offline `RecoveryKey`.
    pub fn recover_identity_from_bundle(
        recovery_bundle_b64: &str,
        recovery_key_str: &str,
        user_id: Uuid,
    ) -> Result<UserIdentityMaterial, SyncError> {
        let rec_key = atelier_sync_proto::parse_recovery_key(recovery_key_str)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let raw = B64
            .decode(recovery_bundle_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        unwrap_recovery_bundle(&raw, &rec_key, user_id)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)
    }

    pub async fn refresh_tokens(&self, session: &mut RemoteSyncSession) -> Result<(), SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/refresh", session.server_url))
            .json(&RefreshRequest {
                refresh_token: session.refresh_token.clone(),
            })
            .send()
            .await?;
        let body: serde_json::Value = Self::parse_json(resp).await?;
        if let Some(at) = body["access_token"].as_str() {
            session.access_token = at.to_owned();
        }
        if let Some(rt) = body["refresh_token"].as_str() {
            session.refresh_token = rt.to_owned();
        }
        Ok(())
    }

    pub async fn list_devices(
        &self,
        session: &RemoteSyncSession,
    ) -> Result<Vec<DeviceInfo>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/devices", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn revoke_device(
        &self,
        session: &RemoteSyncSession,
        device_id: Uuid,
    ) -> Result<(), SyncError> {
        let resp = self
            .http
            .delete(format!("{}/v1/devices/{device_id}", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::ensure_ok(resp).await
    }

    pub async fn lookup_user(
        &self,
        session: &RemoteSyncSession,
        email: &str,
    ) -> Result<UserPublicIdentityDto, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/users/lookup", session.server_url))
            .query(&[("email", email.trim())])
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn create_org(
        &self,
        session: &RemoteSyncSession,
        name: &str,
        allow_public_share: bool,
        allow_ai_exclude_share: bool,
    ) -> Result<OrgInfo, SyncError> {
        let resp = self
            .http
            .post(format!("{}/v1/orgs", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&CreateOrgRequest {
                name: name.to_owned(),
                allow_public_share,
                allow_ai_exclude_share,
                storage_quota_bytes: None,
            })
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_orgs(&self, session: &RemoteSyncSession) -> Result<Vec<OrgInfo>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/orgs", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_scopes(
        &self,
        session: &RemoteSyncSession,
    ) -> Result<Vec<ScopeInfo>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/scopes", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn create_team_scope(
        &self,
        session: &mut RemoteSyncSession,
        org_id: Uuid,
        plain_name: &str,
    ) -> Result<ScopeInfo, SyncError> {
        let scope_id = Uuid::new_v4();
        let scope_key = Key32::generate();
        let item_key = derive_item_key(&scope_key);
        let aad = format_item_aad(scope_id, "scope_meta", "name", 1, 1);
        let name_ct = encrypt_envelope(plain_name.as_bytes(), &item_key, 1, aad.as_bytes(), false)
            .map_err(|e| SyncError::Crypto(e.to_string()))?
            .to_bytes();
        let grant = wrap_scope_key(
            scope_id,
            session.user_id,
            1,
            &scope_key,
            &session.identity.box_pub_key(),
            &session.identity,
        )
        .map_err(|e| SyncError::Crypto(e.to_string()))?;

        let resp = self
            .http
            .post(format!("{}/v1/scopes", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&CreateScopeRequest {
                scope_id,
                org_id: Some(org_id),
                kind: ScopeKind::Team,
                name_ciphertext_b64: B64.encode(name_ct),
                initial_grants: vec![ScopeKeyGrantInput {
                    target_user_id: session.user_id,
                    key_epoch: 1,
                    ephemeral_pub_b64: B64.encode(grant.ephemeral_pub),
                    wrapped_key_b64: B64.encode(grant.wrapped_key),
                    grant_sig_b64: B64.encode(grant.grant_sig),
                }],
            })
            .send()
            .await?;
        let info: ScopeInfo = Self::parse_json(resp).await?;
        session.put_scope_key(scope_id, 1, &scope_key);
        Ok(info)
    }

    /// Fetches all key grants for `scope_id`, verifies grantor Ed25519 signatures, and caches keys.
    pub async fn load_scope_keys(
        &self,
        session: &mut RemoteSyncSession,
        scope_id: Uuid,
    ) -> Result<u32, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/scopes/{scope_id}/keys", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        let grants: Vec<ScopeKeyGrantDto> = Self::parse_json(resp).await?;
        let mut max_epoch = 0u32;
        for g in grants {
            let eph: [u8; 32] = B64
                .decode(&g.ephemeral_pub_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
                .try_into()
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
            let wrapped = B64
                .decode(&g.wrapped_key_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
            let sig: [u8; 64] = B64
                .decode(&g.grant_sig_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
                .try_into()
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
            let grantor_pub: [u8; 32] = B64
                .decode(&g.grantor_sign_pub_key_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
                .try_into()
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
            let key = unwrap_scope_key(
                scope_id,
                session.user_id,
                g.key_epoch,
                &ScopeKeyGrantCrypto {
                    ephemeral_pub: eph,
                    wrapped_key: wrapped,
                    grant_sig: sig,
                },
                &grantor_pub,
                &session.identity,
            )
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
            session.put_scope_key(scope_id, g.key_epoch, &key);
            max_epoch = max_epoch.max(g.key_epoch);
        }
        Ok(max_epoch)
    }

    pub async fn invite_member_by_email(
        &self,
        session: &mut RemoteSyncSession,
        scope_id: Uuid,
        target_email: &str,
        role: ScopeRole,
    ) -> Result<Uuid, SyncError> {
        let target = self.lookup_user(session, target_email).await?;
        let target_box_pub: [u8; 32] = B64
            .decode(&target.box_pub_key_b64)
            .map_err(|_| SyncError::Crypto("invalid target box_pub_key".into()))?
            .try_into()
            .map_err(|_| SyncError::Crypto("invalid target box_pub_key len".into()))?;

        // Grant all known epochs of `scope_id` to the newly invited member
        let prefix = format!("{scope_id}:");
        let mut grants = Vec::new();
        for (k, v) in &session.cached_scope_keys_b64 {
            if let Some(ep_s) = k.strip_prefix(&prefix)
                && let Ok(epoch) = ep_s.parse::<u32>()
                && let Ok(raw) = B64.decode(v)
                && let Ok(skey) = Key32::try_from_slice(&raw)
            {
                let g = wrap_scope_key(
                    scope_id,
                    target.user_id,
                    epoch,
                    &skey,
                    &target_box_pub,
                    &session.identity,
                )
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
                grants.push(ScopeKeyGrantInput {
                    target_user_id: target.user_id,
                    key_epoch: epoch,
                    ephemeral_pub_b64: B64.encode(g.ephemeral_pub),
                    wrapped_key_b64: B64.encode(g.wrapped_key),
                    grant_sig_b64: B64.encode(g.grant_sig),
                });
            }
        }
        if grants.is_empty() {
            return Err(SyncError::Crypto("scope key not loaded locally".into()));
        }

        let resp = self
            .http
            .post(format!("{}/v1/scopes/{scope_id}/members", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&ScopeMemberRequest {
                user_id: target.user_id,
                role,
                key_grants: grants,
            })
            .send()
            .await?;
        Self::ensure_ok(resp).await?;
        Ok(target.user_id)
    }

    pub async fn rotate_scope_key_and_evict(
        &self,
        session: &mut RemoteSyncSession,
        scope_id: Uuid,
        revoke_user_ids: Vec<Uuid>,
        remaining_recipients: &[(Uuid, [u8; 32])],
    ) -> Result<u32, SyncError> {
        let (cur_epoch, _) = session
            .latest_scope_key(scope_id)
            .ok_or_else(|| SyncError::Crypto("scope key not cached".into()))?;
        let new_epoch = cur_epoch + 1;
        let new_key = Key32::generate();

        let mut new_grants = Vec::new();
        // Always grant to self
        let self_grant = wrap_scope_key(
            scope_id,
            session.user_id,
            new_epoch,
            &new_key,
            &session.identity.box_pub_key(),
            &session.identity,
        )
        .map_err(|e| SyncError::Crypto(e.to_string()))?;
        new_grants.push(ScopeKeyGrantInput {
            target_user_id: session.user_id,
            key_epoch: new_epoch,
            ephemeral_pub_b64: B64.encode(self_grant.ephemeral_pub),
            wrapped_key_b64: B64.encode(self_grant.wrapped_key),
            grant_sig_b64: B64.encode(self_grant.grant_sig),
        });
        for &(uid, ref box_pub) in remaining_recipients {
            if uid == session.user_id {
                continue;
            }
            let g = wrap_scope_key(
                scope_id,
                uid,
                new_epoch,
                &new_key,
                box_pub,
                &session.identity,
            )
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
            new_grants.push(ScopeKeyGrantInput {
                target_user_id: uid,
                key_epoch: new_epoch,
                ephemeral_pub_b64: B64.encode(g.ephemeral_pub),
                wrapped_key_b64: B64.encode(g.wrapped_key),
                grant_sig_b64: B64.encode(g.grant_sig),
            });
        }

        let resp = self
            .http
            .post(format!("{}/v1/scopes/{scope_id}/rotate-key", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&RotateKeyRequest {
                new_epoch,
                revoke_user_ids,
                new_grants,
            })
            .send()
            .await?;
        Self::ensure_ok(resp).await?;
        session.put_scope_key(scope_id, new_epoch, &new_key);
        Ok(new_epoch)
    }

    // =====================================================================
    // Full Bidirectional L1 + L2 + L3 Zero-Knowledge Sync Engine
    // =====================================================================

    /// Performs a full incremental bidirectional sync for `scope_id`:
    /// 1. Pulls remote cursor changes and applies L1 (Vault items, workbench configs,
    ///    knowledge user state) & L2 (`.md` docs + 4 MiB CAS `assets/*`), creating `.conflict-*`
    ///    safety copies whenever concurrent modifications collide.
    /// 2. Scans local L1/L2 state against `SyncStateStore`, uploads missing CAS chunks with
    ///    within-scope deduplication, and pushes deltas with optimistic locking (`Idempotency-Key`).
    /// 3. Optionally uploads incremental L3 SQL/SSH append-only audit segments.
    #[allow(clippy::too_many_arguments)]
    pub async fn sync_scope_full(
        &self,
        session: &mut RemoteSyncSession,
        scope_id: Uuid,
        data_dir: &Path,
        cache_dir: &Path,
        vault: Option<&mut VaultManager>,
        exclude_vault_ids: &[&str],
        spaces: &[SpaceConfig],
        sync_audit_logs: bool,
        confirm_challenge: Option<String>,
    ) -> Result<RemoteSyncReport, SyncError> {
        if session.latest_scope_key(scope_id).is_none() {
            self.load_scope_keys(session, scope_id).await?;
        }
        let state_db = SyncStateStore::open(data_dir)
            .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;

        let mut report = RemoteSyncReport {
            scope_id,
            timestamp: Utc::now(),
            ..Default::default()
        };

        let mut vault_opt = vault;
        let mut mounts = LocalSpaceMounts::load(data_dir);
        let mut known_spaces: BTreeMap<String, SpaceConfig> = spaces
            .iter()
            .map(|s| (s.id.clone(), s.clone()))
            .collect();
        for s in spaces {
            mounts.mounts.entry(s.id.clone()).or_insert_with(|| s.root_dir.clone());
        }

        // ---- Step 1: Incremental Pull from cursor ----
        let (mut since_seq, _prev_epoch) = state_db
            .get_cursor(scope_id)
            .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;

        loop {
            let resp = self
                .http
                .get(format!("{}/v1/scopes/{scope_id}/changes", session.server_url))
                .query(&[("since_seq", since_seq.to_string()), ("limit", "200".into())])
                .bearer_auth(&session.access_token)
                .send()
                .await?;
            let page: ChangesResponse = Self::parse_json(resp).await?;
            let cur_epoch = page.current_epoch;
            if session.get_scope_key(scope_id, cur_epoch).is_none() {
                self.load_scope_keys(session, scope_id).await?;
            }

            for ch in &page.changes {
                if session.get_scope_key(scope_id, ch.key_epoch).is_none() {
                    self.load_scope_keys(session, scope_id).await?;
                }
                let Some(scope_key) = session.get_scope_key(scope_id, ch.key_epoch) else {
                    continue;
                };
                let item_key = derive_item_key(&scope_key);

                if ch.deleted_at.is_some() {
                    self.apply_remote_tombstone(
                        &ch.namespace,
                        &ch.item_id,
                        data_dir,
                        cache_dir,
                        vault_opt.as_deref_mut(),
                        &known_spaces,
                    )?;
                    state_db
                        .upsert_item_state(scope_id, &ch.namespace, &ch.item_id, ch.rev, "", true)
                        .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
                    report.pulled_items += 1;
                    since_seq = since_seq.max(ch.seq);
                    continue;
                }

                let Some(env_b64) = ch.envelope_b64.as_deref() else {
                    since_seq = since_seq.max(ch.seq);
                    continue;
                };
                let env_raw = B64
                    .decode(env_b64)
                    .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
                let env = EncryptedEnvelopeV2::from_bytes(&env_raw)
                    .map_err(|e| SyncError::Crypto(e.to_string()))?;
                let aad = format_item_aad(scope_id, &ch.namespace, &ch.item_id, ch.rev, ch.key_epoch);
                let plaintext = decrypt_envelope(&env, &item_key, aad.as_bytes())
                    .map_err(|e| SyncError::Crypto(e.to_string()))?;
                let content_sha = hex::encode(sha256_bytes(&plaintext));

                // Download CAS chunks if referenced (L2 large docs or binary assets)
                let cas_bytes = if !ch.blob_chunks.is_empty() {
                    Some(
                        self.download_cas_chunks(
                            session,
                            scope_id,
                            &ch.blob_chunks,
                            ch.key_epoch,
                            &item_key,
                        )
                        .await?,
                    )
                } else {
                    None
                };

                if let Some(conflict_path) = self.apply_remote_item(
                    &ch.namespace,
                    &ch.item_id,
                    &plaintext,
                    cas_bytes.as_deref(),
                    data_dir,
                    cache_dir,
                    vault_opt.as_deref_mut(),
                    &mut mounts,
                    &mut known_spaces,
                )? {
                    report.conflicts_saved.push(conflict_path);
                }

                state_db
                    .upsert_item_state(
                        scope_id,
                        &ch.namespace,
                        &ch.item_id,
                        ch.rev,
                        &content_sha,
                        false,
                    )
                    .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
                report.pulled_items += 1;
                since_seq = since_seq.max(ch.seq);
            }

            report.head_seq = page.head_seq;
            state_db
                .set_cursor(scope_id, since_seq.max(page.head_seq), cur_epoch)
                .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
            if !page.has_more {
                break;
            }
        }

        // Load known local item states after pull
        let item_states = state_db
            .list_item_states(scope_id)
            .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;

        // ---- Step 2: Collect local L1 & L2 items and compute delta ----
        let (push_epoch, push_scope_key) = session
            .latest_scope_key(scope_id)
            .ok_or_else(|| SyncError::Crypto("missing scope key for push".into()))?;
        let push_item_key = derive_item_key(&push_scope_key);
        let push_dedup_key = derive_dedup_key(&push_scope_key);

        let local_items = self.collect_local_items(
            data_dir,
            cache_dir,
            vault_opt,
            exclude_vault_ids,
            &known_spaces,
        )?;

        let mut push_inputs = Vec::new();
        let mut pending_hashes: BTreeMap<(String, String), (String, bool)> = BTreeMap::new();
        let mut present_keys: BTreeSet<(String, String)> = BTreeSet::new();

        for (ns, item_id, meta_bytes, large_blob_opt) in local_items {
            present_keys.insert((ns.clone(), item_id.clone()));
            let combined_sha = if let Some(ref raw_blob) = large_blob_opt {
                let mut h = Vec::with_capacity(meta_bytes.len() + 32);
                h.extend_from_slice(&meta_bytes);
                h.extend_from_slice(&sha256_bytes(raw_blob));
                hex::encode(sha256_bytes(&h))
            } else {
                hex::encode(sha256_bytes(&meta_bytes))
            };

            let prev = item_states.get(&(ns.clone(), item_id.clone()));
            if let Some(st) = prev
                && !st.deleted
                && st.content_sha256 == combined_sha
            {
                continue;
            }
            let base_rev = prev.map(|s| s.rev).unwrap_or(0);
            let next_rev = base_rev + 1;

            // Upload CAS chunks if large payload or binary asset
            let mut blob_chunks = Vec::new();
            let (envelope_plaintext, extra_bytes) = if let Some(raw_blob) = large_blob_opt {
                let (cids, uploaded, skipped) = self
                    .upload_cas_chunks(
                        session,
                        scope_id,
                        &raw_blob,
                        push_epoch,
                        &push_item_key,
                        &push_dedup_key,
                    )
                    .await?;
                report.blobs_uploaded += uploaded;
                report.blobs_dedup_skipped += skipped;
                blob_chunks = cids;
                (meta_bytes, raw_blob.len() as i64)
            } else if meta_bytes.len() > INLINE_ENVELOPE_MAX_BYTES {
                let (cids, uploaded, skipped) = self
                    .upload_cas_chunks(
                        session,
                        scope_id,
                        &meta_bytes,
                        push_epoch,
                        &push_item_key,
                        &push_dedup_key,
                    )
                    .await?;
                report.blobs_uploaded += uploaded;
                report.blobs_dedup_skipped += skipped;
                blob_chunks = cids;
                (b"{}".to_vec(), meta_bytes.len() as i64)
            } else {
                (meta_bytes, 0)
            };

            let aad = format_item_aad(scope_id, &ns, &item_id, next_rev, push_epoch);
            let env_wire = encrypt_envelope(
                &envelope_plaintext,
                &push_item_key,
                push_epoch,
                aad.as_bytes(),
                true,
            )
            .map_err(|e| SyncError::Crypto(e.to_string()))?
            .to_bytes();

            let payload_bytes = env_wire.len() as i64 + extra_bytes;
            pending_hashes.insert((ns.clone(), item_id.clone()), (combined_sha, false));
            push_inputs.push(PushItemInput {
                namespace: ns,
                item_id,
                base_rev,
                deleted: false,
                envelope_b64: Some(B64.encode(env_wire)),
                blob_chunks,
                payload_bytes,
            });
        }

        // Emit tombstones for previously synced items that were deleted locally
        for ((ns, id), prev) in &item_states {
            if !prev.deleted && !present_keys.contains(&(ns.clone(), id.clone())) {
                pending_hashes.insert((ns.clone(), id.clone()), (String::new(), true));
                push_inputs.push(PushItemInput {
                    namespace: ns.clone(),
                    item_id: id.clone(),
                    base_rev: prev.rev,
                    deleted: true,
                    envelope_b64: None,
                    blob_chunks: vec![],
                    payload_bytes: 0,
                });
            }
        }

        if !push_inputs.is_empty() {
            let idem_key = Uuid::new_v4().to_string();
            let resp = self
                .http
                .post(format!("{}/v1/scopes/{scope_id}/push", session.server_url))
                .bearer_auth(&session.access_token)
                .header("Idempotency-Key", idem_key)
                .json(&PushRequest {
                    key_epoch: push_epoch,
                    confirm_challenge,
                    items: push_inputs,
                })
                .send()
                .await?;
            let push_res: PushResponse = Self::parse_json(resp).await?;

            for acc in &push_res.accepted {
                if let Some((sha, del)) =
                    pending_hashes.get(&(acc.namespace.clone(), acc.item_id.clone()))
                {
                    state_db
                        .upsert_item_state(
                            scope_id,
                            &acc.namespace,
                            &acc.item_id,
                            acc.new_rev,
                            sha,
                            *del,
                        )
                        .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
                }
                report.pushed_items += 1;
            }

            // Preserve safety copies for any 409 conflicts without silently losing data
            for conf in &push_res.conflicts {
                if let Some(ref s_env_b64) = conf.server_envelope_b64
                    && let Some(skey) = session.get_scope_key(scope_id, conf.server_key_epoch)
                    && let Ok(raw_env) = B64.decode(s_env_b64)
                    && let Ok(env) = EncryptedEnvelopeV2::from_bytes(&raw_env)
                {
                    let s_ik = derive_item_key(&skey);
                    let aad = format_item_aad(
                        scope_id,
                        &conf.namespace,
                        &conf.item_id,
                        conf.server_rev,
                        conf.server_key_epoch,
                    );
                    if let Ok(plain) = decrypt_envelope(&env, &s_ik, aad.as_bytes()) {
                        let conflict_dir = data_dir.join("sync-conflicts");
                        let _ = std::fs::create_dir_all(&conflict_dir);
                        let safe_id: String = conf
                            .item_id
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                            .take(48)
                            .collect();
                        let path = conflict_dir.join(format!(
                            "{}-{}-rev{}-{}.json",
                            conf.namespace,
                            safe_id,
                            conf.server_rev,
                            Utc::now().format("%Y%m%d%H%M%S")
                        ));
                        let _ = std::fs::write(&path, &plain);
                        report.conflicts_saved.push(path);
                        let sha = hex::encode(sha256_bytes(&plain));
                        let _ = state_db.upsert_item_state(
                            scope_id,
                            &conf.namespace,
                            &conf.item_id,
                            conf.server_rev,
                            &sha,
                            conf.server_deleted_at.is_some(),
                        );
                    }
                }
            }

            report.head_seq = push_res.head_seq;
            state_db
                .set_cursor(scope_id, push_res.head_seq, push_epoch)
                .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
        }

        // ---- Step 3: L3 Append-Only Audit Segments (SQL JSONL + SSH Logs) ----
        if sync_audit_logs {
            let uploaded_audit = self
                .upload_pending_audit_segments(
                    session,
                    scope_id,
                    push_epoch,
                    &push_item_key,
                    data_dir,
                    &state_db,
                )
                .await?;
            report.audit_segments_uploaded = uploaded_audit;
        }

        Ok(report)
    }

    async fn upload_cas_chunks(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        raw_bytes: &[u8],
        key_epoch: u32,
        item_key: &Key32,
        dedup_key: &Key32,
    ) -> Result<(Vec<String>, usize, usize), SyncError> {
        let chunks = split_into_chunks(raw_bytes);
        if chunks.is_empty() {
            return Ok((vec![], 0, 0));
        }
        let chunk_ids: Vec<String> = chunks
            .iter()
            .map(|c| compute_scope_chunk_id(dedup_key, c))
            .collect();

        let check_resp: BlobCheckResponse = Self::parse_json(
            self.http
                .post(format!("{}/v1/scopes/{scope_id}/blobs/check", session.server_url))
                .bearer_auth(&session.access_token)
                .json(&BlobCheckRequest {
                    chunk_ids: chunk_ids.clone(),
                })
                .send()
                .await?,
        )
        .await?;
        let missing_set: BTreeSet<String> = check_resp.missing.into_iter().collect();
        let mut uploaded = 0usize;
        let mut skipped = 0usize;

        for (chunk_data, cid) in chunks.into_iter().zip(chunk_ids.iter()) {
            if !missing_set.contains(cid) {
                skipped += 1;
                continue;
            }
            let aad = format_blob_aad(scope_id, cid, key_epoch);
            let enc = encrypt_envelope(chunk_data, item_key, key_epoch, aad.as_bytes(), true)
                .map_err(|e| SyncError::Crypto(e.to_string()))?
                .to_bytes();
            let sha_hex = hex::encode(sha256_bytes(&enc));

            let presign: BlobPresignUploadResponse = Self::parse_json(
                self.http
                    .post(format!(
                        "{}/v1/scopes/{scope_id}/blobs/presign-upload",
                        session.server_url
                    ))
                    .bearer_auth(&session.access_token)
                    .json(&BlobPresignUploadRequest {
                        chunk_id: cid.clone(),
                        size_bytes: enc.len() as i64,
                        cipher_sha256_hex: sha_hex.clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;

            if !presign.already_exists {
                let put_resp = self.http.put(&presign.upload_url).body(enc.clone()).send().await?;
                Self::ensure_ok(put_resp).await?;
                let commit_resp = self
                    .http
                    .post(format!(
                        "{}/v1/scopes/{scope_id}/blobs/commit",
                        session.server_url
                    ))
                    .bearer_auth(&session.access_token)
                    .json(&BlobCommitRequest {
                        chunk_id: cid.clone(),
                        size_bytes: enc.len() as i64,
                        cipher_sha256_hex: sha_hex,
                    })
                    .send()
                    .await?;
                Self::ensure_ok(commit_resp).await?;
                uploaded += 1;
            } else {
                skipped += 1;
            }
        }
        Ok((chunk_ids, uploaded, skipped))
    }

    async fn download_cas_chunks(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        chunk_ids: &[String],
        key_epoch: u32,
        item_key: &Key32,
    ) -> Result<Vec<u8>, SyncError> {
        let dl: BlobPresignDownloadResponse = Self::parse_json(
            self.http
                .post(format!(
                    "{}/v1/scopes/{scope_id}/blobs/presign-download",
                    session.server_url
                ))
                .bearer_auth(&session.access_token)
                .json(&BlobPresignDownloadRequest {
                    chunk_ids: chunk_ids.to_vec(),
                })
                .send()
                .await?,
        )
        .await?;
        let url_map: BTreeMap<&str, &str> = dl
            .downloads
            .iter()
            .map(|d| (d.chunk_id.as_str(), d.download_url.as_str()))
            .collect();
        let mut combined = Vec::new();
        for cid in chunk_ids {
            let url = url_map
                .get(cid.as_str())
                .ok_or(SyncError::RemoteNotFound)?;
            let resp = self.http.get(*url).send().await?;
            let status = resp.status();
            let raw = resp.bytes().await?;
            if !status.is_success() {
                return Err(SyncError::RemoteApi {
                    status: status.as_u16(),
                    code: "BLOB_DOWNLOAD_FAILED".into(),
                    message: format!("blob download {cid} failed"),
                });
            }
            let env = EncryptedEnvelopeV2::from_bytes(&raw)
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
            let aad = format_blob_aad(scope_id, cid, key_epoch);
            let plain = decrypt_envelope(&env, item_key, aad.as_bytes())
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
            combined.extend_from_slice(&plain);
        }
        Ok(combined)
    }

    #[allow(clippy::type_complexity)]
    fn collect_local_items(
        &self,
        data_dir: &Path,
        cache_dir: &Path,
        vault: Option<&mut VaultManager>,
        exclude_vault_ids: &[&str],
        spaces: &BTreeMap<String, SpaceConfig>,
    ) -> Result<Vec<(String, String, Vec<u8>, Option<Vec<u8>>)>, SyncError> {
        let mut items = Vec::new();

        // 1. L1 Vault secrets (per-item, strictly excluding device-local sync tokens)
        if let Some(v) = vault
            && !v.is_locked()
            && let Ok(records) = v.export_syncable_secrets(exclude_vault_ids)
        {
            for rec in records {
                let bytes = serde_json::to_vec(&rec)?;
                items.push((namespaces::VAULT_SECRET.into(), rec.id.clone(), bytes, None));
            }
        }

        // 2. L1 Structured workbench config files (stripped of device-private local paths)
        for &(ns, rel) in &[
            (namespaces::SSH_HOST, "ssh_assets.toml"),
            (namespaces::DB_CONN, "db/connections.json"),
            (namespaces::RDP_HOST, "rdp_assets.toml"),
        ] {
            let full = data_dir.join(rel);
            if full.is_file() {
                let raw = std::fs::read(&full)?;
                let payload = SyncedFilePayload {
                    rel_path: rel.to_owned(),
                    bytes_b64: B64.encode(raw),
                };
                items.push((ns.into(), rel.to_owned(), serde_json::to_vec(&payload)?, None));
            }
        }

        // Host settings (strip device-specific `sync` local paths & `window_layout` geometry)
        let cfg_path = data_dir.join("config.json");
        if cfg_path.is_file()
            && let Ok(raw) = std::fs::read(&cfg_path)
            && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&raw)
        {
            if let Some(obj) = val.as_object_mut() {
                obj.remove("window_layout");
                if let Some(sync_obj) = obj.get_mut("sync").and_then(|s| s.as_object_mut()) {
                    sync_obj.remove("device_id");
                    sync_obj.remove("local_folder");
                    sync_obj.remove("git_repo_dir");
                    sync_obj.remove("last_backup_path");
                    sync_obj.remove("server_device_id");
                    sync_obj.remove("server_session_secret_id");
                }
            }
            items.push((
                namespaces::HOST_SETTINGS.into(),
                "singleton".into(),
                serde_json::to_vec(&val)?,
                None,
            ));
        }

        // 3. L1 + L2 Knowledge Spaces (logical meta, non-derived user states, `.md` docs & CAS `assets/*`)
        for space in spaces.values() {
            let logical = LogicalSpaceMeta::from_space_config(space);
            items.push((
                namespaces::KB_SPACE.into(),
                space.id.clone(),
                serde_json::to_vec(&logical)?,
                None,
            ));

            let db_path = cache_dir.join("knowledge").join(format!("{}.db", space.id));
            if let Ok(idx) = KnowledgeIndex::open(space.clone(), &db_path) {
                if let Ok(hls) = idx.export_all_highlights() {
                    for hl in hls {
                        let id = format!("{}:{}", space.id, hl.id);
                        let p = SyncedSpaceHighlightPayload {
                            space_id: space.id.clone(),
                            highlight: hl,
                        };
                        items.push((namespaces::KB_HIGHLIGHT.into(), id, serde_json::to_vec(&p)?, None));
                    }
                }
                if let Ok(states) = idx.export_all_item_states() {
                    for st in states {
                        let id = format!("{}:{}", space.id, st.doc_id);
                        let p = SyncedSpaceItemStatePayload {
                            space_id: space.id.clone(),
                            item_state: st,
                        };
                        items.push((namespaces::KB_ITEM_STATE.into(), id, serde_json::to_vec(&p)?, None));
                    }
                }
                if let Ok(reads) = idx.export_all_read_states() {
                    for rs in reads {
                        let id = format!("{}:{}", space.id, rs.doc_id);
                        let p = SyncedSpaceReadStatePayload {
                            space_id: space.id.clone(),
                            read_state: rs,
                        };
                        items.push((namespaces::KB_READ_STATE.into(), id, serde_json::to_vec(&p)?, None));
                    }
                }
                if let Ok((docs, assets)) = idx.list_syncable_docs_and_assets() {
                    for (doc_id, rel_path, full) in docs {
                        if let Ok(content_utf8) = std::fs::read_to_string(&full) {
                            let p = SyncedDocPayload {
                                space_id: space.id.clone(),
                                rel_path,
                                content_utf8,
                            };
                            items.push((
                                namespaces::KB_DOC.into(),
                                format!("{}:{}", space.id, doc_id),
                                serde_json::to_vec(&p)?,
                                None,
                            ));
                        }
                    }
                    for (rel_path, full) in assets {
                        if let Ok(raw) = std::fs::read(&full) {
                            let meta = SyncedAssetMetaPayload {
                                space_id: space.id.clone(),
                                rel_path: rel_path.clone(),
                                size_bytes: raw.len() as u64,
                            };
                            let rel_hash = hex::encode(&sha256_bytes(rel_path.as_bytes())[..12]);
                            items.push((
                                namespaces::KB_ASSET.into(),
                                format!("{}:{}", space.id, rel_hash),
                                serde_json::to_vec(&meta)?,
                                Some(raw),
                            ));
                        }
                    }
                }
            }
        }

        Ok(items)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_remote_item(
        &self,
        namespace: &str,
        _item_id: &str,
        plaintext: &[u8],
        cas_bytes: Option<&[u8]>,
        data_dir: &Path,
        cache_dir: &Path,
        vault: Option<&mut VaultManager>,
        mounts: &mut LocalSpaceMounts,
        known_spaces: &mut BTreeMap<String, SpaceConfig>,
    ) -> Result<Option<PathBuf>, SyncError> {
        match namespace {
            namespaces::VAULT_SECRET => {
                if let Some(v) = vault
                    && !v.is_locked()
                {
                    let rec: SyncedSecretRecord = serde_json::from_slice(plaintext)?;
                    let _ = v.merge_synced_secret(rec);
                }
            }
            namespaces::SSH_HOST | namespaces::DB_CONN | namespaces::RDP_HOST => {
                let file: SyncedFilePayload = serde_json::from_slice(plaintext)?;
                if !file.rel_path.contains("..") && !Path::new(&file.rel_path).is_absolute() {
                    let bytes = B64
                        .decode(&file.bytes_b64)
                        .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
                    let target = data_dir.join(&file.rel_path);
                    if let Some(p) = target.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    let tmp = target.with_extension("sync.tmp");
                    std::fs::write(&tmp, bytes)?;
                    std::fs::rename(&tmp, &target)?;
                }
            }
            namespaces::KB_SPACE => {
                let logical: LogicalSpaceMeta = serde_json::from_slice(plaintext)?;
                let root_dir = mounts.resolve_or_assign(data_dir, &logical)?;
                known_spaces.insert(logical.id.clone(), logical.to_space_config(root_dir));
            }
            namespaces::KB_DOC => {
                let doc: SyncedDocPayload = serde_json::from_slice(plaintext)?;
                if doc.rel_path.contains("..") || Path::new(&doc.rel_path).is_absolute() {
                    return Ok(None);
                }
                let root_dir = if let Some(sp) = known_spaces.get(&doc.space_id) {
                    sp.root_dir.clone()
                } else {
                    let fallback = LogicalSpaceMeta {
                        id: doc.space_id.clone(),
                        name: doc.space_id.clone(),
                        default_ai_exclude: false,
                        auto_embed_feeds: false,
                        localize_images: true,
                    };
                    let dir = mounts.resolve_or_assign(data_dir, &fallback)?;
                    known_spaces.insert(fallback.id.clone(), fallback.to_space_config(dir.clone()));
                    dir
                };
                let target = root_dir.join(&doc.rel_path);
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p)?;
                }
                let mut conflict_copy = None;
                if target.is_file()
                    && let Ok(existing) = std::fs::read_to_string(&target)
                    && existing != doc.content_utf8
                {
                    let stem = target
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("note");
                    let cp = target.with_file_name(format!(
                        "{stem}.conflict-remote-{}.md",
                        Utc::now().format("%Y%m%d%H%M%S")
                    ));
                    std::fs::write(&cp, existing)?;
                    conflict_copy = Some(cp);
                }
                let tmp = target.with_extension("md.tmp");
                std::fs::write(&tmp, doc.content_utf8.as_bytes())?;
                std::fs::rename(&tmp, &target)?;
                if let Some(sp) = known_spaces.get(&doc.space_id) {
                    let db_path = cache_dir.join("knowledge").join(format!("{}.db", sp.id));
                    if let Ok(mut idx) = KnowledgeIndex::open(sp.clone(), &db_path) {
                        let _ = idx.sync_workspace_from_disk(sp.default_ai_exclude);
                    }
                }
                return Ok(conflict_copy);
            }
            namespaces::KB_ASSET => {
                let meta: SyncedAssetMetaPayload = serde_json::from_slice(plaintext)?;
                if meta.rel_path.contains("..") || Path::new(&meta.rel_path).is_absolute() {
                    return Ok(None);
                }
                if let (Some(sp), Some(raw)) = (known_spaces.get(&meta.space_id), cas_bytes) {
                    let target = sp.root_dir.join(&meta.rel_path);
                    if let Some(p) = target.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    let tmp = target.with_extension("asset.tmp");
                    std::fs::write(&tmp, raw)?;
                    std::fs::rename(&tmp, &target)?;
                }
            }
            namespaces::KB_HIGHLIGHT => {
                let p: SyncedSpaceHighlightPayload = serde_json::from_slice(plaintext)?;
                if let Some(sp) = known_spaces.get(&p.space_id) {
                    let db_path = cache_dir.join("knowledge").join(format!("{}.db", sp.id));
                    if let Ok(idx) = KnowledgeIndex::open(sp.clone(), &db_path) {
                        let _ = idx.upsert_synced_highlight(&p.highlight);
                    }
                }
            }
            namespaces::KB_ITEM_STATE => {
                let p: SyncedSpaceItemStatePayload = serde_json::from_slice(plaintext)?;
                if let Some(sp) = known_spaces.get(&p.space_id) {
                    let db_path = cache_dir.join("knowledge").join(format!("{}.db", sp.id));
                    if let Ok(idx) = KnowledgeIndex::open(sp.clone(), &db_path) {
                        let _ = idx.upsert_synced_item_state(&p.item_state);
                    }
                }
            }
            namespaces::KB_READ_STATE => {
                let p: SyncedSpaceReadStatePayload = serde_json::from_slice(plaintext)?;
                if let Some(sp) = known_spaces.get(&p.space_id) {
                    let db_path = cache_dir.join("knowledge").join(format!("{}.db", sp.id));
                    if let Ok(idx) = KnowledgeIndex::open(sp.clone(), &db_path) {
                        let _ = idx.upsert_synced_read_state(&p.read_state);
                    }
                }
            }
            _ => {}
        }
        Ok(None)
    }

    fn apply_remote_tombstone(
        &self,
        namespace: &str,
        item_id: &str,
        _data_dir: &Path,
        cache_dir: &Path,
        vault: Option<&mut VaultManager>,
        known_spaces: &BTreeMap<String, SpaceConfig>,
    ) -> Result<(), SyncError> {
        match namespace {
            namespaces::VAULT_SECRET => {
                if let Some(v) = vault
                    && !v.is_locked()
                {
                    let _ = v.delete_synced_secret_if_present(item_id);
                }
            }
            namespaces::KB_HIGHLIGHT => {
                if let Some((sp_id, hl_id)) = item_id.split_once(':')
                    && let Some(sp) = known_spaces.get(sp_id)
                {
                    let db_path = cache_dir.join("knowledge").join(format!("{}.db", sp.id));
                    if let Ok(idx) = KnowledgeIndex::open(sp.clone(), &db_path) {
                        let _ = idx.delete_synced_highlight(hl_id);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    // =====================================================================
    // L3 Append-Only Audit Segment Upload & Decrypted Retrieval
    // =====================================================================

    async fn upload_pending_audit_segments(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        key_epoch: u32,
        item_key: &Key32,
        data_dir: &Path,
        state_db: &SyncStateStore,
    ) -> Result<usize, SyncError> {
        let mut uploaded = 0usize;
        let sources = [
            (AuditSegmentType::DbSql, data_dir.join("db").join("audit"), "jsonl"),
            (AuditSegmentType::SshSession, data_dir.join("ssh").join("logs"), "log"),
        ];

        for (seg_type, dir, ext) in sources {
            if !dir.is_dir() {
                continue;
            }
            let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext))
                .collect();
            files.sort();
            if files.is_empty() {
                continue;
            }
            let mut wm = state_db
                .get_audit_watermark(scope_id, seg_type.as_str())
                .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;

            for path in files {
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_owned();
                if !wm.last_file.is_empty() && fname < wm.last_file {
                    continue;
                }
                let raw = std::fs::read(&path)?;
                let start_off = if fname == wm.last_file {
                    (wm.last_offset as usize).min(raw.len())
                } else {
                    0
                };
                if start_off >= raw.len() {
                    continue;
                }
                let delta = &raw[start_off..];
                let entry_count = delta.iter().filter(|&&b| b == b'\n').count().max(1) as i32;
                let seg_id = Uuid::new_v4();
                let aad = format_audit_aad(scope_id, seg_type.as_str(), seg_id, key_epoch);
                let enc_wire =
                    encrypt_envelope(delta, item_key, key_epoch, aad.as_bytes(), true)
                        .map_err(|e| SyncError::Crypto(e.to_string()))?
                        .to_bytes();
                let seg_hash = sha256_bytes(&enc_wire);
                let prev_hash = hex::decode(&wm.last_segment_hash_hex)
                    .map_err(|_| SyncError::Crypto("corrupted audit watermark hash".into()))?;
                let mut sig_msg = Vec::with_capacity(16 + 32 + 32);
                sig_msg.extend_from_slice(seg_id.as_bytes());
                sig_msg.extend_from_slice(&prev_hash);
                sig_msg.extend_from_slice(&seg_hash);
                let sig = session.device_signing_key().sign(&sig_msg).to_bytes();

                let now = Utc::now();
                let presign: AuditPresignResponse = Self::parse_json(
                    self.http
                        .post(format!(
                            "{}/v1/scopes/{scope_id}/audit/presign",
                            session.server_url
                        ))
                        .bearer_auth(&session.access_token)
                        .json(&AuditPresignRequest {
                            segment_id: seg_id,
                            segment_type: seg_type,
                            key_epoch,
                            time_from: now,
                            time_to: now,
                            entry_count,
                            prev_hash_hex: wm.last_segment_hash_hex.clone(),
                            segment_hash_hex: hex::encode(seg_hash),
                            device_sig_b64: B64.encode(sig),
                            size_bytes: enc_wire.len() as i64,
                        })
                        .send()
                        .await?,
                )
                .await?;

                Self::ensure_ok(self.http.put(&presign.upload_url).body(enc_wire).send().await?)
                    .await?;
                Self::ensure_ok(
                    self.http
                        .post(format!(
                            "{}/v1/scopes/{scope_id}/audit/{seg_id}/commit",
                            session.server_url
                        ))
                        .bearer_auth(&session.access_token)
                        .send()
                        .await?,
                )
                .await?;

                wm = AuditWatermark {
                    last_file: fname,
                    last_offset: raw.len() as u64,
                    last_segment_hash_hex: hex::encode(seg_hash),
                };
                state_db
                    .set_audit_watermark(scope_id, seg_type.as_str(), &wm)
                    .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?;
                uploaded += 1;
            }
        }
        Ok(uploaded)
    }

    pub async fn list_audit_segments(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        segment_type: Option<AuditSegmentType>,
    ) -> Result<Vec<AuditSegmentMeta>, SyncError> {
        let mut req = self
            .http
            .get(format!("{}/v1/scopes/{scope_id}/audit/segments", session.server_url))
            .bearer_auth(&session.access_token);
        if let Some(t) = segment_type {
            req = req.query(&[("type", t.as_str())]);
        }
        Self::parse_json(req.send().await?).await
    }

    pub async fn download_and_decrypt_audit_segment(
        &self,
        session: &RemoteSyncSession,
        meta: &AuditSegmentMeta,
    ) -> Result<String, SyncError> {
        let url = meta.download_url.as_deref().ok_or(SyncError::RemoteNotFound)?;
        let skey = session
            .get_scope_key(meta.scope_id, meta.key_epoch)
            .ok_or_else(|| SyncError::Crypto("missing scope key for audit epoch".into()))?;
        let raw = self.http.get(url).send().await?.bytes().await?;
        let env = EncryptedEnvelopeV2::from_bytes(&raw)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let aad = format_audit_aad(
            meta.scope_id,
            meta.segment_type.as_str(),
            meta.id,
            meta.key_epoch,
        );
        let plain = decrypt_envelope(&env, &derive_item_key(&skey), aad.as_bytes())
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    // =====================================================================
    // Retention, Trash, Revision History & Security Audit
    // =====================================================================

    pub async fn get_retention_policy(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
    ) -> Result<RetentionPolicyDto, SyncError> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/scopes/{scope_id}/retention-policy",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn update_retention_policy(
        &self,
        session: &RemoteSyncSession,
        policy: &RetentionPolicyDto,
    ) -> Result<RetentionPolicyDto, SyncError> {
        let resp = self
            .http
            .put(format!(
                "{}/v1/scopes/{}/retention-policy",
                session.server_url, policy.scope_id
            ))
            .bearer_auth(&session.access_token)
            .json(policy)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_trash(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
    ) -> Result<Vec<TrashItemDto>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/scopes/{scope_id}/trash", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn list_revisions(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
    ) -> Result<Vec<RevisionSummaryDto>, SyncError> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/scopes/{scope_id}/items/{namespace}/{item_id}/revisions",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn get_revision_detail(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
    ) -> Result<RevisionDetailDto, SyncError> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/scopes/{scope_id}/items/{namespace}/{item_id}/revisions/{rev}",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn restore_item(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        target_rev: Option<i64>,
    ) -> Result<atelier_sync_proto::ChangeRecord, SyncError> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/scopes/{scope_id}/items/{namespace}/{item_id}/restore",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .json(&RestoreItemRequest { target_rev })
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn pin_revision(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
        pinned: bool,
    ) -> Result<(), SyncError> {
        let resp = self
            .http
            .patch(format!(
                "{}/v1/scopes/{scope_id}/items/{namespace}/{item_id}/revisions/{rev}/pin",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .json(&PinRevisionRequest { pinned })
            .send()
            .await?;
        Self::ensure_ok(resp).await
    }

    pub async fn list_security_audit(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
    ) -> Result<Vec<SecurityAuditLogDto>, SyncError> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/scopes/{scope_id}/security-audit",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    // =====================================================================
    // Zero-Knowledge Share Link Creation, Live Update, Internal Fetch & Revoke
    // =====================================================================

    pub async fn create_knowledge_share(
        &self,
        session: &RemoteSyncSession,
        scope_id: Uuid,
        opts: CreateKnowledgeShareOptions,
    ) -> Result<CreatedShareLink, SyncError> {
        if opts.ai_exclude && !opts.allow_ai_exclude_override {
            return Err(SyncError::RemoteApi {
                status: 403,
                code: "AI_EXCLUDE_GUARD".into(),
                message: "该文档已标记仅本机隐私隔离（ai_exclude），请先显式确认放行后再创建分享链接"
                    .into(),
            });
        }

        let (markdown, redacted_count) = if opts.redact_runbook {
            redact_runbook_markdown(&opts.markdown)
        } else {
            (opts.markdown.clone(), 0)
        };

        let share_id = generate_share_id();
        let share_key = Key32::generate();
        let access_code = opts
            .access_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (salt_opt, proof_opt, kdf_params_opt, content_key) = if let Some(code) = access_code {
            let mut salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            let iters = opts.pbkdf2_iterations.unwrap_or(if self.fast_kdf_for_tests {
                5_000
            } else {
                atelier_sync_proto::DEFAULT_SHARE_PBKDF2_ITERS
            });
            let ck = derive_share_content_key(&share_key, Some(code), Some(&salt), iters)
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
            let proof = compute_access_code_proof(&share_id, code);
            (
                Some(salt.to_vec()),
                Some(proof.to_vec()),
                Some(ShareAccessKdfParams {
                    kdf: "pbkdf2-sha256".into(),
                    iterations: iters,
                }),
                ck,
            )
        } else {
            (None, None, None, share_key.clone())
        };

        // Encrypt referenced local assets
        let mut asset_refs = Vec::new();
        let mut upload_specs = Vec::new();
        let mut encrypted_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (idx, (rel_path, disk_path, mime_type)) in opts.local_assets.iter().enumerate() {
            if !disk_path.is_file() {
                continue;
            }
            let raw = std::fs::read(disk_path)?;
            let blob_key = format!("asset_{idx}_{}", hex::encode(&sha256_bytes(rel_path.as_bytes())[..6]));
            let (nonce, ct, sha_hex) = encrypt_share_asset(&raw, &share_id, &blob_key, &content_key)
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
            asset_refs.push(ShareAssetRef {
                rel_path: rel_path.clone(),
                mime_type: mime_type.clone(),
                blob_key: blob_key.clone(),
                nonce_b64: B64.encode(nonce),
                size_bytes: raw.len() as u64,
                cipher_sha256_hex: sha_hex.clone(),
            });
            upload_specs.push(ShareAssetUploadSpec {
                blob_key: blob_key.clone(),
                size_bytes: ct.len() as i64,
                cipher_sha256_hex: sha_hex,
            });
            encrypted_blobs.insert(blob_key, ct);
        }

        let bundle = ShareBundlePayload {
            version: 1,
            title: opts.title,
            markdown,
            tags: opts.tags,
            updated_at: Utc::now(),
            author_display: opts.author_display,
            allow_download: opts.allow_download,
            highlights: opts.highlights,
            assets: asset_refs,
        };
        let manifest_wire = encrypt_share_manifest(&bundle, &share_id, &content_key, true)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;

        // Build internal X25519 grants when `ShareMode::Internal`
        let mut internal_grants = Vec::new();
        if opts.mode == ShareMode::Internal {
            for email in &opts.internal_recipient_emails {
                let target = self.lookup_user(session, email).await?;
                let box_pub: [u8; 32] = B64
                    .decode(&target.box_pub_key_b64)
                    .map_err(|_| SyncError::Crypto("invalid recipient box pub".into()))?
                    .try_into()
                    .map_err(|_| SyncError::Crypto("invalid recipient box pub len".into()))?;
                let g = wrap_internal_share_key(
                    &share_id,
                    target.user_id,
                    &share_key,
                    &box_pub,
                    &session.identity,
                )
                .map_err(|e| SyncError::Crypto(e.to_string()))?;
                internal_grants.push(InternalShareGrantInput {
                    target_user_id: target.user_id,
                    ephemeral_pub_b64: B64.encode(g.ephemeral_pub),
                    wrapped_key_b64: B64.encode(g.wrapped_key),
                    grant_sig_b64: B64.encode(g.grant_sig),
                });
            }
        }

        let created: CreateShareResponse = Self::parse_json(
            self.http
                .post(format!("{}/v1/shares", session.server_url))
                .bearer_auth(&session.access_token)
                .json(&CreateShareRequest {
                    scope_id,
                    mode: opts.mode,
                    share_id: share_id.clone(),
                    encrypted_manifest_b64: B64.encode(manifest_wire),
                    assets: upload_specs,
                    access_code_salt_b64: salt_opt.as_ref().map(|s| B64.encode(s)),
                    access_code_proof_b64: proof_opt.as_ref().map(|p| B64.encode(p)),
                    access_code_params: kdf_params_opt,
                    max_views: opts.max_views,
                    expires_in_secs: opts.expires_in_secs,
                    allow_download: opts.allow_download,
                    source_ai_exclude: opts.ai_exclude,
                    internal_grants,
                })
                .send()
                .await?,
        )
        .await?;

        for up in &created.asset_uploads {
            if let Some(ct) = encrypted_blobs.remove(&up.blob_key) {
                Self::ensure_ok(self.http.put(&up.upload_url).body(ct).send().await?).await?;
            }
        }
        if !created.asset_uploads.is_empty() {
            Self::ensure_ok(
                self.http
                    .post(format!("{}/v1/shares/{share_id}/commit", session.server_url))
                    .bearer_auth(&session.access_token)
                    .send()
                    .await?,
            )
            .await?;
        }

        let base = opts
            .share_base_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&session.server_url);
        let share_url = if opts.mode == ShareMode::Internal {
            format!("{}/internal-share/{share_id}", base.trim_end_matches('/'))
        } else {
            build_public_share_url(base, &share_id, &share_key)
        };

        Ok(CreatedShareLink {
            share_id,
            share_url,
            mode: opts.mode,
            share_key_b64: B64.encode(share_key.as_bytes()),
            has_access_code: access_code.is_some(),
            access_code_salt_b64: salt_opt.map(|s| B64.encode(s)),
            expires_at: created.expires_at,
            redacted_count,
        })
    }

    /// Re-encrypts and updates a `PublicLive` share under the exact same `share_id` and `ShareKey`.
    pub async fn update_live_share(
        &self,
        session: &RemoteSyncSession,
        share_id: &str,
        share_key_b64: &str,
        access_code: Option<&str>,
        access_code_salt_b64: Option<&str>,
        bundle: &ShareBundlePayload,
    ) -> Result<(), SyncError> {
        let key_raw = B64
            .decode(share_key_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        let share_key =
            Key32::try_from_slice(&key_raw).map_err(|e| SyncError::Crypto(e.to_string()))?;
        let salt_bytes = access_code_salt_b64
            .map(|s| B64.decode(s))
            .transpose()
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        let iters = if self.fast_kdf_for_tests {
            5_000
        } else {
            atelier_sync_proto::DEFAULT_SHARE_PBKDF2_ITERS
        };
        let ck = derive_share_content_key(&share_key, access_code, salt_bytes.as_deref(), iters)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let manifest_wire = encrypt_share_manifest(bundle, share_id, &ck, true)
            .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let resp = self
            .http
            .put(format!("{}/v1/shares/{share_id}", session.server_url))
            .bearer_auth(&session.access_token)
            .json(&UpdateShareRequest {
                encrypted_manifest_b64: B64.encode(manifest_wire),
                assets: vec![],
                max_views: None,
                expires_in_secs: None,
            })
            .send()
            .await?;
        Self::ensure_ok(resp).await
    }

    pub async fn list_shares(
        &self,
        session: &RemoteSyncSession,
    ) -> Result<Vec<ShareSummaryDto>, SyncError> {
        let resp = self
            .http
            .get(format!("{}/v1/shares", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    pub async fn revoke_share(
        &self,
        session: &RemoteSyncSession,
        share_id: &str,
    ) -> Result<(), SyncError> {
        let resp = self
            .http
            .delete(format!("{}/v1/shares/{share_id}", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        Self::ensure_ok(resp).await
    }

    pub async fn fetch_and_decrypt_internal_share(
        &self,
        session: &RemoteSyncSession,
        share_id: &str,
    ) -> Result<ShareBundlePayload, SyncError> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/shares/{share_id}/internal-fetch",
                session.server_url
            ))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        let fetched: InternalShareFetchResponse = Self::parse_json(resp).await?;
        let grant = ScopeKeyGrantCrypto {
            ephemeral_pub: B64
                .decode(&fetched.ephemeral_pub_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
                .try_into()
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?,
            wrapped_key: B64
                .decode(&fetched.wrapped_key_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?,
            grant_sig: B64
                .decode(&fetched.grant_sig_b64)
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
                .try_into()
                .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?,
        };
        let creator_pub: [u8; 32] = B64
            .decode(&fetched.creator_sign_pub_key_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?
            .try_into()
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        let share_key = unwrap_internal_share_key(
            share_id,
            session.user_id,
            &grant,
            &creator_pub,
            &session.identity,
        )
        .map_err(|e| SyncError::Crypto(e.to_string()))?;
        let manifest_raw = B64
            .decode(&fetched.encrypted_manifest_b64)
            .map_err(|_| SyncError::InvalidPassphraseOrCorrupted)?;
        decrypt_share_manifest(&manifest_raw, share_id, &share_key)
            .map_err(|e| SyncError::Crypto(e.to_string()))
    }

    /// Streams real-time server push notifications over `/v1/events` (SSE over `reqwest`,
    /// automatically honoring `NetworkProfile` proxies & enterprise custom CA certificates).
    pub async fn subscribe_events_sse<F>(
        &self,
        session: &RemoteSyncSession,
        mut on_event: F,
    ) -> Result<(), SyncError>
    where
        F: FnMut(WsServerEvent) -> bool,
    {
        let resp = self
            .http
            .get(format!("{}/v1/events", session.server_url))
            .bearer_auth(&session.access_token)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(Self::map_api_error(status, &txt));
        }
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(idx) = buf.find('\n') {
                let line = buf[..idx].trim_end_matches('\r').to_owned();
                buf.drain(..=idx);
                if let Some(data) = line.strip_prefix("data:")
                    && let Ok(ev) = serde_json::from_str::<WsServerEvent>(data.trim())
                    && !on_event(ev)
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

fn generate_share_id() -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rnd = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut rnd);
    let mut out = String::with_capacity(24);
    out.push_str("shr_");
    for b in rnd {
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    out
}
