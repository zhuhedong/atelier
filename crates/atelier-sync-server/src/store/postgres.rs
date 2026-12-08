//! Multi-node production PostgreSQL 16 persistence backend using pure-Rust `tokio-postgres`
//! + `tokio-rustls` (`ring` only — zero `openssl-sys`, zero `aws-lc-rs`).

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
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::collections::HashSet;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Client, NoTls};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const INIT_MIGRATION_SQL: &str = include_str!("../../migrations/0001_init.sql");
const PG_RETENTION_ADVISORY_LOCK_KEY: i64 = 0x4154_454C_5245_544E; // "ATELRETN"

#[derive(Clone)]
pub struct PostgresStore {
    client: Arc<Mutex<Client>>,
}

struct RingMakeTlsConnect {
    config: Arc<ClientConfig>,
}

struct RingTlsConnect {
    config: Arc<ClientConfig>,
    domain: ServerName<'static>,
}

struct RingTlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RingTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RingTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RingTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> MakeTlsConnect<S> for RingMakeTlsConnect {
    type Stream = RingTlsStream<S>;
    type TlsConnect = RingTlsConnect;
    type Error = std::io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        let server_name = ServerName::try_from(domain.to_owned())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(RingTlsConnect {
            config: self.config.clone(),
            domain: server_name,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for RingTlsConnect {
    type Stream = RingTlsStream<S>;
    type Error = std::io::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        let connector = TlsConnector::from(self.config);
        Box::pin(async move {
            let tls = connector.connect(self.domain, stream).await?;
            Ok(RingTlsStream(tls))
        })
    }
}

#[allow(deprecated)] // Repository red-line locks ring-only TLS (zero aws-lc-rs).
fn build_rustls_ring_config(ca_pem_path: Option<&Path>) -> AppResult<Arc<ClientConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = ca_pem_path {
        let pem = std::fs::read(ca_path).map_err(AppError::internal)?;
        let mut cursor = std::io::Cursor::new(pem);
        for cert in rustls_pemfile::certs(&mut cursor) {
            let cert = cert.map_err(AppError::internal)?;
            roots.add(cert).map_err(AppError::internal)?;
        }
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(AppError::internal)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn decode_b64_field(s: &str, name: &str) -> AppResult<Vec<u8>> {
    B64.decode(s)
        .map_err(|_| AppError::bad_request(format!("invalid base64 in {name}")))
}

impl PostgresStore {
    pub async fn connect(url: &str, ca_pem_path: Option<&Path>) -> AppResult<Self> {
        let use_tls = url.contains("sslmode=require")
            || url.contains("sslmode=verify-ca")
            || url.contains("sslmode=verify-full")
            || ca_pem_path.is_some();

        let client = if use_tls {
            let tls = RingMakeTlsConnect {
                config: build_rustls_ring_config(ca_pem_path)?,
            };
            let (client, connection) = tokio_postgres::connect(url, tls)
                .await
                .map_err(|e| AppError::internal(format!("postgres TLS connect failed: {e}")))?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::error!("postgres TLS connection closed: {e}");
                }
            });
            client
        } else {
            let (client, connection) = tokio_postgres::connect(url, NoTls)
                .await
                .map_err(|e| AppError::internal(format!("postgres connect failed: {e}")))?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::error!("postgres connection closed: {e}");
                }
            });
            client
        };

        client
            .batch_execute(INIT_MIGRATION_SQL)
            .await
            .map_err(|e| AppError::internal(format!("postgres migration failed: {e}")))?;

        Ok(Self {
            client: Arc::new(Mutex::new(client)),
        })
    }

    pub async fn health_check(&self) -> AppResult<()> {
        let c = self.client.lock().await;
        c.simple_query("SELECT 1").await.map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn register_user(&self, p: RegisterUserParams) -> AppResult<()> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let email = p.email.trim().to_ascii_lowercase();
        let exists: bool = tx
            .query_one("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)", &[&email])
            .await
            .map_err(AppError::internal)?
            .get(0);
        if exists {
            return Err(AppError::conflict("email already registered"));
        }
        let kdf_val = serde_json::to_value(p.client_kdf_params).map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO users (id, email, display_name, auth_verifier, server_auth_salt, client_kdf_salt, client_kdf_params_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &p.user_id,
                &email,
                &p.display_name,
                &p.auth_verifier,
                &p.server_auth_salt,
                &p.client_kdf_salt,
                &kdf_val,
            ],
        )
        .await
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO user_key_bundles (user_id, encrypted_root_bundle, recovery_bundle, sign_pub_key, box_pub_key)
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &p.user_id,
                &p.encrypted_root_bundle,
                &p.recovery_bundle,
                &p.sign_pub_key,
                &p.box_pub_key,
            ],
        )
        .await
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO devices (id, user_id, device_name, device_os, app_version, device_pub_key, refresh_token_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &p.device_id,
                &p.user_id,
                &p.device_name,
                &p.device_os,
                &p.app_version,
                &p.device_pub_key,
                &p.refresh_token_hash,
            ],
        )
        .await
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO scopes (id, org_id, owner_user_id, kind, name_ciphertext)
             VALUES ($1, NULL, $2, 'personal', $3)",
            &[&p.personal_scope_id, &p.user_id, &p.personal_scope_name_ct],
        )
        .await
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&p.personal_scope_id, &p.user_id],
        )
        .await
        .map_err(AppError::internal)?;

        tx.execute(
            "INSERT INTO retention_policies (scope_id) VALUES ($1)",
            &[&p.personal_scope_id],
        )
        .await
        .map_err(AppError::internal)?;

        let eph = decode_b64_field(&p.personal_scope_grant.ephemeral_pub_b64, "ephemeral_pub_b64")?;
        let wrapped = decode_b64_field(&p.personal_scope_grant.wrapped_key_b64, "wrapped_key_b64")?;
        let sig = decode_b64_field(&p.personal_scope_grant.grant_sig_b64, "grant_sig_b64")?;
        let epoch_i32 = p.personal_scope_grant.key_epoch as i32;
        tx.execute(
            "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig)
             VALUES ($1, $2, $3, $4, $5, $2, $6)",
            &[&p.personal_scope_id, &p.user_id, &epoch_i32, &eph, &wrapped, &sig],
        )
        .await
        .map_err(AppError::internal)?;

        tx.commit().await.map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn find_user_by_email(&self, email: &str) -> AppResult<Option<StoredUserAuth>> {
        let c = self.client.lock().await;
        let norm = email.trim().to_ascii_lowercase();
        let row = c
            .query_opt(
                "SELECT id, email, display_name, auth_verifier, server_auth_salt, client_kdf_salt, client_kdf_params_json, storage_quota_bytes, status
                 FROM users WHERE email = $1",
                &[&norm],
            )
            .await
            .map_err(AppError::internal)?;
        match row {
            None => Ok(None),
            Some(r) => {
                let kdf_val: serde_json::Value = r.get(6);
                let client_kdf_params: Argon2Params =
                    serde_json::from_value(kdf_val).map_err(AppError::internal)?;
                Ok(Some(StoredUserAuth {
                    id: r.get(0),
                    email: r.get(1),
                    display_name: r.get(2),
                    auth_verifier: r.get(3),
                    server_auth_salt: r.get(4),
                    client_kdf_salt: r.get(5),
                    client_kdf_params,
                    storage_quota_bytes: r.get(7),
                    status: r.get(8),
                }))
            }
        }
    }

    pub async fn find_user_public_by_email(
        &self,
        email: &str,
    ) -> AppResult<Option<UserPublicIdentityDto>> {
        let c = self.client.lock().await;
        let norm = email.trim().to_ascii_lowercase();
        let row = c
            .query_opt(
                "SELECT u.id, u.email, u.display_name, kb.sign_pub_key, kb.box_pub_key
                 FROM users u JOIN user_key_bundles kb ON u.id = kb.user_id
                 WHERE u.email = $1 AND u.status = 'active'",
                &[&norm],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(row.map(|r| UserPublicIdentityDto {
            user_id: r.get(0),
            email: r.get(1),
            display_name: r.get(2),
            sign_pub_key_b64: B64.encode(r.get::<_, Vec<u8>>(3)),
            box_pub_key_b64: B64.encode(r.get::<_, Vec<u8>>(4)),
        }))
    }

    pub async fn create_device(&self, p: CreateDeviceParams) -> AppResult<()> {
        let c = self.client.lock().await;
        c.execute(
            "INSERT INTO devices (id, user_id, device_name, device_os, app_version, device_pub_key, refresh_token_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &p.device_id,
                &p.user_id,
                &p.device_name,
                &p.device_os,
                &p.app_version,
                &p.device_pub_key,
                &p.refresh_token_hash,
            ],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn verify_active_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        let c = self.client.lock().await;
        let n = c
            .execute(
                "UPDATE devices SET last_seen_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
                &[&device_id, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(n > 0)
    }

    pub async fn get_device_pub_key(&self, user_id: Uuid, device_id: Uuid) -> AppResult<Vec<u8>> {
        let c = self.client.lock().await;
        c.query_opt(
            "SELECT device_pub_key FROM devices WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
            &[&device_id, &user_id],
        )
        .await
        .map_err(AppError::internal)?
        .map(|r| r.get(0))
        .ok_or_else(AppError::device_revoked)
    }

    pub async fn list_devices(
        &self,
        user_id: Uuid,
        current_device_id: Uuid,
    ) -> AppResult<Vec<DeviceInfo>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT id, device_name, device_os, app_version, last_seen_at, created_at, revoked_at
                 FROM devices WHERE user_id = $1 ORDER BY created_at DESC",
                &[&user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let id: Uuid = r.get(0);
                DeviceInfo {
                    id,
                    device_name: r.get(1),
                    device_os: r.get(2),
                    app_version: r.get(3),
                    last_seen_at: r.get(4),
                    created_at: r.get(5),
                    revoked_at: r.get(6),
                    is_current: id == current_device_id,
                }
            })
            .collect())
    }

    pub async fn revoke_device(&self, user_id: Uuid, device_id: Uuid) -> AppResult<bool> {
        let c = self.client.lock().await;
        let n = c
            .execute(
                "UPDATE devices SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
                &[&device_id, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(n > 0)
    }

    pub async fn rotate_refresh_token(
        &self,
        old_hash: &[u8],
        new_hash: &[u8],
    ) -> AppResult<Option<(Uuid, Uuid)>> {
        let c = self.client.lock().await;
        let row = c
            .query_opt(
                "UPDATE devices SET refresh_token_hash = $2, last_seen_at = NOW()
                 WHERE refresh_token_hash = $1 AND revoked_at IS NULL
                 RETURNING user_id, id",
                &[&old_hash, &new_hash],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    pub async fn get_key_bundle(&self, user_id: Uuid) -> AppResult<KeyBundleDto> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "SELECT encrypted_root_bundle, recovery_bundle, sign_pub_key, box_pub_key, key_version, updated_at
                 FROM user_key_bundles WHERE user_id = $1",
                &[&user_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("key bundle not found"))?;
        Ok(KeyBundleDto {
            user_id,
            encrypted_root_bundle_b64: B64.encode(r.get::<_, Vec<u8>>(0)),
            recovery_bundle_b64: B64.encode(r.get::<_, Vec<u8>>(1)),
            sign_pub_key_b64: B64.encode(r.get::<_, Vec<u8>>(2)),
            box_pub_key_b64: B64.encode(r.get::<_, Vec<u8>>(3)),
            key_version: r.get(4),
            updated_at: r.get(5),
        })
    }

    pub async fn update_key_bundle(
        &self,
        user_id: Uuid,
        encrypted_root_bundle: Vec<u8>,
        recovery_bundle: Option<Vec<u8>>,
        new_auth_verifier: Option<(Vec<u8>, Vec<u8>)>,
        new_client_kdf: Option<(Vec<u8>, Argon2Params)>,
    ) -> AppResult<KeyBundleDto> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        if let Some(rec) = recovery_bundle {
            tx.execute(
                "UPDATE user_key_bundles SET encrypted_root_bundle = $1, recovery_bundle = $2, key_version = key_version + 1, updated_at = NOW() WHERE user_id = $3",
                &[&encrypted_root_bundle, &rec, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        } else {
            tx.execute(
                "UPDATE user_key_bundles SET encrypted_root_bundle = $1, key_version = key_version + 1, updated_at = NOW() WHERE user_id = $2",
                &[&encrypted_root_bundle, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        }
        if let Some((verifier, salt)) = new_auth_verifier {
            tx.execute(
                "UPDATE users SET auth_verifier = $1, server_auth_salt = $2 WHERE id = $3",
                &[&verifier, &salt, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        }
        if let Some((salt, kdf_params)) = new_client_kdf {
            let kdf_val = serde_json::to_value(kdf_params).map_err(AppError::internal)?;
            tx.execute(
                "UPDATE users SET client_kdf_salt = $1, client_kdf_params_json = $2 WHERE id = $3",
                &[&salt, &kdf_val, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        drop(c);
        self.get_key_bundle(user_id).await
    }

    pub async fn create_org(
        &self,
        owner_id: Uuid,
        name: String,
        allow_public_share: bool,
        allow_ai_exclude_share: bool,
        storage_quota_bytes: i64,
    ) -> AppResult<OrgInfo> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let org_id = Uuid::new_v4();
        let row = tx
            .query_one(
                "INSERT INTO orgs (id, name, allow_public_share, allow_ai_exclude_share, storage_quota_bytes)
                 VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
                &[
                    &org_id,
                    &name,
                    &allow_public_share,
                    &allow_ai_exclude_share,
                    &storage_quota_bytes,
                ],
            )
            .await
            .map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&org_id, &owner_id],
        )
        .await
        .map_err(AppError::internal)?;
        tx.commit().await.map_err(AppError::internal)?;
        Ok(OrgInfo {
            id: org_id,
            name,
            role: OrgRole::Owner,
            allow_public_share,
            allow_ai_exclude_share,
            storage_quota_bytes,
            created_at: row.get(0),
        })
    }

    pub async fn list_orgs(&self, user_id: Uuid) -> AppResult<Vec<OrgInfo>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT o.id, o.name, m.role, o.allow_public_share, o.allow_ai_exclude_share, o.storage_quota_bytes, o.created_at
                 FROM orgs o JOIN org_members m ON o.id = m.org_id
                 WHERE m.user_id = $1 AND m.revoked_at IS NULL ORDER BY o.created_at ASC",
                &[&user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let role_s: String = r.get(2);
                OrgInfo {
                    id: r.get(0),
                    name: r.get(1),
                    role: OrgRole::parse(&role_s).unwrap_or(OrgRole::Member),
                    allow_public_share: r.get(3),
                    allow_ai_exclude_share: r.get(4),
                    storage_quota_bytes: r.get(5),
                    created_at: r.get(6),
                }
            })
            .collect())
    }

    pub async fn update_org_policy(
        &self,
        org_id: Uuid,
        actor_id: Uuid,
        req: UpdateOrgPolicyRequest,
    ) -> AppResult<OrgInfo> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let role_row = tx
            .query_opt(
                "SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL",
                &[&org_id, &actor_id],
            )
            .await
            .map_err(AppError::internal)?;
        let role = role_row
            .and_then(|r| OrgRole::parse(r.get::<_, &str>(0)))
            .ok_or_else(|| AppError::forbidden("not an org member"))?;
        if !role.can_manage() {
            return Err(AppError::forbidden("org owner/admin required"));
        }
        let r = tx
            .query_one(
                "UPDATE orgs SET
                   allow_public_share = COALESCE($2, allow_public_share),
                   allow_ai_exclude_share = COALESCE($3, allow_ai_exclude_share),
                   storage_quota_bytes = COALESCE($4, storage_quota_bytes)
                 WHERE id = $1
                 RETURNING name, allow_public_share, allow_ai_exclude_share, storage_quota_bytes, created_at",
                &[
                    &org_id,
                    &req.allow_public_share,
                    &req.allow_ai_exclude_share,
                    &req.storage_quota_bytes,
                ],
            )
            .await
            .map_err(AppError::internal)?;
        tx.commit().await.map_err(AppError::internal)?;
        Ok(OrgInfo {
            id: org_id,
            name: r.get(0),
            role,
            allow_public_share: r.get(1),
            allow_ai_exclude_share: r.get(2),
            storage_quota_bytes: r.get(3),
            created_at: r.get(4),
        })
    }

    pub async fn get_scope_share_policy(&self, scope_id: Uuid) -> AppResult<(bool, bool)> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "SELECT o.allow_public_share, o.allow_ai_exclude_share
                 FROM scopes s LEFT JOIN orgs o ON s.org_id = o.id WHERE s.id = $1",
                &[&scope_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("scope not found"))?;
        let allow_pub: Option<bool> = r.get(0);
        let allow_ai: Option<bool> = r.get(1);
        Ok((allow_pub.unwrap_or(true), allow_ai.unwrap_or(true)))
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
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        if let Some(oid) = org_id {
            let ok: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL)",
                    &[&oid, &owner_user_id],
                )
                .await
                .map_err(AppError::internal)?
                .get(0);
            if !ok {
                return Err(AppError::forbidden("not a member of the organization"));
            }
        }
        let kind_s = kind.as_str();
        let row = tx
            .query_one(
                "INSERT INTO scopes (id, org_id, owner_user_id, kind, name_ciphertext)
                 VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
                &[&scope_id, &org_id, &owner_user_id, &kind_s, &name_ciphertext],
            )
            .await
            .map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&scope_id, &owner_user_id],
        )
        .await
        .map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO retention_policies (scope_id) VALUES ($1)",
            &[&scope_id],
        )
        .await
        .map_err(AppError::internal)?;
        for g in initial_grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            let epoch = g.key_epoch as i32;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[&scope_id, &g.target_user_id, &epoch, &eph, &wrapped, &owner_user_id, &sig],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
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
            created_at: row.get(0),
        })
    }

    pub async fn list_scopes_for_user(&self, user_id: Uuid) -> AppResult<Vec<ScopeInfo>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT s.id, s.org_id, s.owner_user_id, s.kind, m.role, s.name_ciphertext, s.head_seq, s.current_epoch, s.used_bytes, s.created_at
                 FROM scopes s JOIN scope_members m ON s.id = m.scope_id
                 WHERE m.user_id = $1 AND m.revoked_at IS NULL ORDER BY s.created_at ASC",
                &[&user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let kind_s: String = r.get(3);
                let role_s: String = r.get(4);
                let epoch: i32 = r.get(7);
                ScopeInfo {
                    id: r.get(0),
                    org_id: r.get(1),
                    owner_user_id: r.get(2),
                    kind: ScopeKind::parse(&kind_s).unwrap_or(ScopeKind::Personal),
                    role: ScopeRole::parse(&role_s).unwrap_or(ScopeRole::Viewer),
                    name_ciphertext_b64: B64.encode(r.get::<_, Vec<u8>>(5)),
                    head_seq: r.get(6),
                    current_epoch: epoch as u32,
                    used_bytes: r.get(8),
                    created_at: r.get(9),
                }
            })
            .collect())
    }

    pub async fn get_scope_role(
        &self,
        scope_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Option<ScopeRole>> {
        let c = self.client.lock().await;
        let row = c
            .query_opt(
                "SELECT role FROM scope_members WHERE scope_id = $1 AND user_id = $2 AND revoked_at IS NULL",
                &[&scope_id, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(row.and_then(|r| ScopeRole::parse(r.get::<_, &str>(0))))
    }

    pub async fn get_scope_key_grants(
        &self,
        scope_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Vec<ScopeKeyGrantDto>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT g.key_epoch, g.ephemeral_pub, g.wrapped_key, g.granted_by, kb.sign_pub_key, g.grant_sig, g.created_at
                 FROM scope_key_grants g JOIN user_key_bundles kb ON g.granted_by = kb.user_id
                 WHERE g.scope_id = $1 AND g.user_id = $2 ORDER BY g.key_epoch ASC",
                &[&scope_id, &user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let epoch: i32 = r.get(0);
                ScopeKeyGrantDto {
                    scope_id,
                    user_id,
                    key_epoch: epoch as u32,
                    ephemeral_pub_b64: B64.encode(r.get::<_, Vec<u8>>(1)),
                    wrapped_key_b64: B64.encode(r.get::<_, Vec<u8>>(2)),
                    granted_by: r.get(3),
                    grantor_sign_pub_key_b64: B64.encode(r.get::<_, Vec<u8>>(4)),
                    grant_sig_b64: B64.encode(r.get::<_, Vec<u8>>(5)),
                    created_at: r.get(6),
                }
            })
            .collect())
    }

    pub async fn add_scope_member(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        target_user_id: Uuid,
        role: ScopeRole,
        grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<()> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let org_id: Option<Uuid> = tx
            .query_one("SELECT org_id FROM scopes WHERE id = $1", &[&scope_id])
            .await
            .map_err(AppError::internal)?
            .get(0);
        if let Some(oid) = org_id {
            tx.execute(
                "INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'member')
                 ON CONFLICT(org_id, user_id) DO UPDATE SET revoked_at = NULL",
                &[&oid, &target_user_id],
            )
            .await
            .map_err(AppError::internal)?;
        }
        let role_s = role.as_str();
        tx.execute(
            "INSERT INTO scope_members (scope_id, user_id, role) VALUES ($1, $2, $3)
             ON CONFLICT(scope_id, user_id) DO UPDATE SET role = EXCLUDED.role, revoked_at = NULL",
            &[&scope_id, &target_user_id, &role_s],
        )
        .await
        .map_err(AppError::internal)?;
        for g in grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            let epoch = g.key_epoch as i32;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT(scope_id, user_id, key_epoch) DO UPDATE
                 SET ephemeral_pub = EXCLUDED.ephemeral_pub, wrapped_key = EXCLUDED.wrapped_key, granted_by = EXCLUDED.granted_by, grant_sig = EXCLUDED.grant_sig",
                &[&scope_id, &target_user_id, &epoch, &eph, &wrapped, &actor_id, &sig],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn rotate_scope_key(
        &self,
        scope_id: Uuid,
        actor_id: Uuid,
        new_epoch: u32,
        revoke_user_ids: Vec<Uuid>,
        new_grants: Vec<ScopeKeyGrantInput>,
    ) -> AppResult<u32> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let current_epoch: i32 = tx
            .query_one(
                "SELECT current_epoch FROM scopes WHERE id = $1 FOR UPDATE",
                &[&scope_id],
            )
            .await
            .map_err(AppError::internal)?
            .get(0);
        if new_epoch as i32 != current_epoch + 1 {
            return Err(AppError::conflict("new_epoch must equal current_epoch + 1"));
        }
        for uid in &revoke_user_ids {
            tx.execute(
                "UPDATE scope_members SET revoked_at = NOW() WHERE scope_id = $1 AND user_id = $2 AND role != 'owner'",
                &[&scope_id, uid],
            )
            .await
            .map_err(AppError::internal)?;
        }
        let epoch_i32 = new_epoch as i32;
        for g in new_grants {
            if g.key_epoch != new_epoch {
                return Err(AppError::bad_request("grant key_epoch mismatch"));
            }
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO scope_key_grants (scope_id, user_id, key_epoch, ephemeral_pub, wrapped_key, granted_by, grant_sig)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT(scope_id, user_id, key_epoch) DO UPDATE
                 SET ephemeral_pub = EXCLUDED.ephemeral_pub, wrapped_key = EXCLUDED.wrapped_key, granted_by = EXCLUDED.granted_by, grant_sig = EXCLUDED.grant_sig",
                &[&scope_id, &g.target_user_id, &epoch_i32, &eph, &wrapped, &actor_id, &sig],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.execute(
            "UPDATE scopes SET current_epoch = $1 WHERE id = $2",
            &[&epoch_i32, &scope_id],
        )
        .await
        .map_err(AppError::internal)?;
        tx.commit().await.map_err(AppError::internal)?;
        Ok(new_epoch)
    }

    pub async fn get_changes(
        &self,
        scope_id: Uuid,
        since_seq: i64,
        limit: usize,
    ) -> AppResult<(u32, i64, bool, Vec<ChangeRecord>)> {
        let c = self.client.lock().await;
        let sr = c
            .query_one(
                "SELECT current_epoch, head_seq FROM scopes WHERE id = $1",
                &[&scope_id],
            )
            .await
            .map_err(AppError::internal)?;
        let current_epoch: i32 = sr.get(0);
        let head_seq: i64 = sr.get(1);
        let clamped = limit.clamp(1, 500);
        let fetch_limit = (clamped + 1) as i64;

        let rows = c
            .query(
                "SELECT namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at
                 FROM sync_items WHERE scope_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3",
                &[&scope_id, &since_seq, &fetch_limit],
            )
            .await
            .map_err(AppError::internal)?;

        let mut changes: Vec<ChangeRecord> = rows
            .into_iter()
            .map(|r| {
                let env: Option<Vec<u8>> = r.get(5);
                let epoch: i32 = r.get(4);
                ChangeRecord {
                    namespace: r.get(0),
                    item_id: r.get(1),
                    rev: r.get(2),
                    seq: r.get(3),
                    key_epoch: epoch as u32,
                    envelope_b64: env.map(|b| B64.encode(b)),
                    blob_chunks: r.get(6),
                    payload_bytes: r.get(7),
                    deleted_at: r.get(8),
                    updated_by_user: r.get(9),
                    updated_by_dev: r.get(10),
                    updated_at: r.get(11),
                }
            })
            .collect();
        let has_more = changes.len() > clamped;
        if has_more {
            changes.pop();
        }
        Ok((current_epoch as u32, head_seq, has_more, changes))
    }

    pub async fn push_batch(&self, p: PushParams) -> AppResult<PushResponse> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;

        if let Some(ref idem) = p.idempotency_key
            && let Some(r) = tx
                .query_opt(
                    "SELECT response_body FROM idempotency_keys WHERE scope_id = $1 AND idem_key = $2",
                    &[&p.scope_id, idem],
                )
                .await
                .map_err(AppError::internal)?
        {
            let v: serde_json::Value = r.get(0);
            let resp: PushResponse = serde_json::from_value(v).map_err(AppError::internal)?;
            return Ok(resp);
        }

        let sr = tx
            .query_one(
                "SELECT head_seq, current_epoch, used_bytes, org_id, owner_user_id FROM scopes WHERE id = $1 FOR UPDATE",
                &[&p.scope_id],
            )
            .await
            .map_err(AppError::internal)?;
        let mut head_seq: i64 = sr.get(0);
        let current_epoch: i32 = sr.get(1);
        let mut used_bytes: i64 = sr.get(2);
        let org_id: Option<Uuid> = sr.get(3);
        let owner_uid: Uuid = sr.get(4);

        if p.key_epoch as i32 != current_epoch {
            return Err(AppError::stale_key_epoch(current_epoch as u32));
        }

        let quota_limit: i64 = if let Some(oid) = org_id {
            tx.query_one("SELECT storage_quota_bytes FROM orgs WHERE id = $1", &[&oid])
                .await
                .map_err(AppError::internal)?
                .get(0)
        } else {
            tx.query_one("SELECT storage_quota_bytes FROM users WHERE id = $1", &[&owner_uid])
                .await
                .map_err(AppError::internal)?
                .get(0)
        };

        // Bulk delete circuit breaker
        let incoming_deletes = p.items.iter().filter(|i| i.deleted).count();
        if incoming_deletes > 0 {
            let pr = tx
                .query_opt(
                    "SELECT bulk_delete_ratio_pct, bulk_delete_min_items FROM retention_policies WHERE scope_id = $1",
                    &[&p.scope_id],
                )
                .await
                .map_err(AppError::internal)?;
            let (ratio_pct, min_items): (i32, i32) = pr
                .map(|r| (r.get(0), r.get(1)))
                .unwrap_or((30, 20));
            let active_count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM sync_items WHERE scope_id = $1 AND deleted_at IS NULL",
                    &[&p.scope_id],
                )
                .await
                .map_err(AppError::internal)?
                .get(0);
            let recent_cutoff = Utc::now() - Duration::minutes(5);
            let recent_deletes: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM item_revisions WHERE scope_id = $1 AND updated_by_dev = $2 AND deleted = TRUE AND created_at >= $3",
                    &[&p.scope_id, &p.device_id, &recent_cutoff],
                )
                .await
                .map_err(AppError::internal)?
                .get(0);
            let total_del = incoming_deletes + recent_deletes as usize;
            let active_u = active_count.max(1) as usize;
            if total_del >= min_items.max(1) as usize
                && (total_del * 100) >= (active_u * ratio_pct.max(1) as usize)
            {
                let mut confirmed = false;
                if let Some(ref ch) = p.confirm_challenge {
                    let n = tx
                        .execute(
                            "UPDATE bulk_delete_challenges SET used_at = NOW()
                             WHERE token = $1 AND scope_id = $2 AND user_id = $3 AND used_at IS NULL AND expires_at > NOW()",
                            &[ch, &p.scope_id, &p.user_id],
                        )
                        .await
                        .map_err(AppError::internal)?;
                    confirmed = n > 0;
                }
                if !confirmed {
                    let token = random_token_b64url(24);
                    let exp = Utc::now() + Duration::minutes(5);
                    let del_i32 = total_del as i32;
                    tx.execute(
                        "INSERT INTO bulk_delete_challenges (token, scope_id, user_id, delete_count, expires_at)
                         VALUES ($1, $2, $3, $4, $5)",
                        &[&token, &p.scope_id, &p.user_id, &del_i32, &exp],
                    )
                    .await
                    .map_err(AppError::internal)?;
                    tx.commit().await.map_err(AppError::internal)?;
                    return Err(AppError::bulk_delete_confirm_required(
                        token,
                        total_del,
                        active_count as usize,
                    ));
                }
            }
        }

        let mut accepted = Vec::new();
        let mut conflicts = Vec::new();
        let now = Utc::now();

        for item in &p.items {
            let env_bytes = match item.envelope_b64.as_deref() {
                Some(b64) => Some(decode_b64_field(b64, "envelope_b64")?),
                None => None,
            };
            let existing = tx
                .query_opt(
                    "SELECT rev, seq, key_epoch, envelope, blob_chunks, deleted_at, updated_by_dev
                     FROM sync_items WHERE scope_id = $1 AND namespace = $2 AND item_id = $3",
                    &[&p.scope_id, &item.namespace, &item.item_id],
                )
                .await
                .map_err(AppError::internal)?;
            let current_rev: i64 = existing.as_ref().map(|r| r.get(0)).unwrap_or(0);
            if current_rev != item.base_rev {
                if let Some(r) = existing {
                    let s_env: Option<Vec<u8>> = r.get(3);
                    let s_epoch: i32 = r.get(2);
                    conflicts.push(PushConflictItem {
                        namespace: item.namespace.clone(),
                        item_id: item.item_id.clone(),
                        expected_base_rev: item.base_rev,
                        server_rev: r.get(0),
                        server_seq: r.get(1),
                        server_key_epoch: s_epoch as u32,
                        server_envelope_b64: s_env.map(|b| B64.encode(b)),
                        server_blob_chunks: r.get(4),
                        server_deleted_at: r.get(5),
                        server_updated_by_dev: r.get(6),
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

            for chunk in &item.blob_chunks {
                let updated = tx
                    .execute(
                        "UPDATE blobs SET ref_count = ref_count + 1, unreferenced_since = NULL
                         WHERE scope_id = $1 AND chunk_id = $2 AND committed = TRUE",
                        &[&p.scope_id, chunk],
                    )
                    .await
                    .map_err(AppError::internal)?;
                if updated == 0 {
                    return Err(AppError::bad_request(format!(
                        "referenced blob chunk '{chunk}' not committed"
                    )));
                }
            }

            head_seq += 1;
            let new_rev = current_rev + 1;
            let epoch_i32 = p.key_epoch as i32;
            let deleted_at: Option<DateTime<Utc>> = if item.deleted { Some(now) } else { None };

            tx.execute(
                "INSERT INTO sync_items (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
                   rev = EXCLUDED.rev, seq = EXCLUDED.seq, key_epoch = EXCLUDED.key_epoch,
                   envelope = EXCLUDED.envelope, blob_chunks = EXCLUDED.blob_chunks,
                   payload_bytes = EXCLUDED.payload_bytes, deleted_at = EXCLUDED.deleted_at,
                   updated_by_user = EXCLUDED.updated_by_user, updated_by_dev = EXCLUDED.updated_by_dev,
                   updated_at = EXCLUDED.updated_at",
                &[
                    &p.scope_id,
                    &item.namespace,
                    &item.item_id,
                    &new_rev,
                    &head_seq,
                    &epoch_i32,
                    &env_bytes,
                    &item.blob_chunks,
                    &item.payload_bytes,
                    &deleted_at,
                    &p.user_id,
                    &p.device_id,
                    &now,
                ],
            )
            .await
            .map_err(AppError::internal)?;

            tx.execute(
                "INSERT INTO item_revisions (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, FALSE, $11, $12, $13)",
                &[
                    &p.scope_id,
                    &item.namespace,
                    &item.item_id,
                    &new_rev,
                    &head_seq,
                    &epoch_i32,
                    &env_bytes,
                    &item.blob_chunks,
                    &item.payload_bytes,
                    &item.deleted,
                    &p.user_id,
                    &p.device_id,
                    &now,
                ],
            )
            .await
            .map_err(AppError::internal)?;

            accepted.push(PushAcceptedItem {
                namespace: item.namespace.clone(),
                item_id: item.item_id.clone(),
                new_rev,
                seq: head_seq,
            });
        }

        tx.execute(
            "UPDATE scopes SET head_seq = $1, used_bytes = $2 WHERE id = $3",
            &[&head_seq, &used_bytes, &p.scope_id],
        )
        .await
        .map_err(AppError::internal)?;

        let resp = PushResponse {
            head_seq,
            accepted,
            conflicts,
        };
        if let Some(ref idem) = p.idempotency_key {
            let val = serde_json::to_value(&resp).map_err(AppError::internal)?;
            tx.execute(
                "INSERT INTO idempotency_keys (scope_id, idem_key, response_status, response_body)
                 VALUES ($1, $2, 200, $3) ON CONFLICT (scope_id, idem_key) DO NOTHING",
                &[&p.scope_id, idem, &val],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        Ok(resp)
    }

    pub async fn check_blobs(&self, scope_id: Uuid, chunk_ids: &[String]) -> AppResult<Vec<String>> {
        let c = self.client.lock().await;
        let mut missing = Vec::new();
        for cid in chunk_ids {
            let exists: bool = c
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM blobs WHERE scope_id = $1 AND chunk_id = $2 AND committed = TRUE)",
                    &[&scope_id, cid],
                )
                .await
                .map_err(AppError::internal)?
                .get(0);
            if !exists {
                missing.push(cid.clone());
            }
        }
        Ok(missing)
    }

    pub async fn register_pending_blob(
        &self,
        scope_id: Uuid,
        chunk_id: &str,
        size_bytes: i64,
        cipher_sha256: &[u8],
    ) -> AppResult<PendingBlobRecord> {
        let c = self.client.lock().await;
        if let Some(r) = c
            .query_opt(
                "SELECT storage_key, committed FROM blobs WHERE scope_id = $1 AND chunk_id = $2",
                &[&scope_id, &chunk_id],
            )
            .await
            .map_err(AppError::internal)?
        {
            let storage_key: String = r.get(0);
            let committed: bool = r.get(1);
            if committed {
                return Ok(PendingBlobRecord {
                    storage_key,
                    already_exists: true,
                });
            }
            c.execute(
                "UPDATE blobs SET size_bytes = $1, cipher_sha256 = $2 WHERE scope_id = $3 AND chunk_id = $4",
                &[&size_bytes, &cipher_sha256, &scope_id, &chunk_id],
            )
            .await
            .map_err(AppError::internal)?;
            return Ok(PendingBlobRecord {
                storage_key,
                already_exists: false,
            });
        }
        let storage_key = format!("scopes/{scope_id}/blobs/{chunk_id}");
        c.execute(
            "INSERT INTO blobs (scope_id, chunk_id, storage_key, cipher_sha256, size_bytes, ref_count, committed)
             VALUES ($1, $2, $3, $4, $5, 0, FALSE)",
            &[&scope_id, &chunk_id, &storage_key, &cipher_sha256, &size_bytes],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(PendingBlobRecord {
            storage_key,
            already_exists: false,
        })
    }

    pub async fn commit_blob(&self, scope_id: Uuid, chunk_id: &str) -> AppResult<BlobRecord> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let r = tx
            .query_opt(
                "SELECT storage_key, cipher_sha256, size_bytes, committed FROM blobs WHERE scope_id = $1 AND chunk_id = $2 FOR UPDATE",
                &[&scope_id, &chunk_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("pending blob not found"))?;
        let storage_key: String = r.get(0);
        let cipher_sha256: Vec<u8> = r.get(1);
        let size_bytes: i64 = r.get(2);
        let committed: bool = r.get(3);
        if !committed {
            tx.execute(
                "UPDATE blobs SET committed = TRUE WHERE scope_id = $1 AND chunk_id = $2",
                &[&scope_id, &chunk_id],
            )
            .await
            .map_err(AppError::internal)?;
            tx.execute(
                "UPDATE scopes SET used_bytes = used_bytes + $1 WHERE id = $2",
                &[&size_bytes, &scope_id],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        Ok(BlobRecord {
            chunk_id: chunk_id.to_owned(),
            storage_key,
            cipher_sha256,
            size_bytes,
        })
    }

    pub async fn get_blobs(&self, scope_id: Uuid, chunk_ids: &[String]) -> AppResult<Vec<BlobRecord>> {
        let c = self.client.lock().await;
        let mut out = Vec::new();
        for cid in chunk_ids {
            if let Some(r) = c
                .query_opt(
                    "SELECT storage_key, cipher_sha256, size_bytes FROM blobs WHERE scope_id = $1 AND chunk_id = $2 AND committed = TRUE",
                    &[&scope_id, cid],
                )
                .await
                .map_err(AppError::internal)?
            {
                out.push(BlobRecord {
                    chunk_id: cid.clone(),
                    storage_key: r.get(0),
                    cipher_sha256: r.get(1),
                    size_bytes: r.get(2),
                });
            }
        }
        Ok(out)
    }

    pub async fn get_retention_policy(&self, scope_id: Uuid) -> AppResult<RetentionPolicyDto> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "SELECT soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items
                 FROM retention_policies WHERE scope_id = $1",
                &[&scope_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("retention policy not found"))?;
        Ok(RetentionPolicyDto {
            scope_id,
            soft_delete_days: r.get(0),
            full_revision_days: r.get(1),
            daily_revision_days: r.get(2),
            weekly_revision_days: r.get(3),
            audit_retain_days: r.get(4),
            bulk_delete_ratio_pct: r.get(5),
            bulk_delete_min_items: r.get(6),
        })
    }

    pub async fn update_retention_policy(
        &self,
        policy: RetentionPolicyDto,
    ) -> AppResult<RetentionPolicyDto> {
        if !(7..=3650).contains(&policy.soft_delete_days)
            || !(30..=3650).contains(&policy.audit_retain_days)
            || !(5..=100).contains(&policy.bulk_delete_ratio_pct)
            || policy.bulk_delete_min_items < 1
        {
            return Err(AppError::bad_request("retention policy parameter out of bounds"));
        }
        let c = self.client.lock().await;
        c.execute(
            "INSERT INTO retention_policies (scope_id, soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT(scope_id) DO UPDATE SET
               soft_delete_days = EXCLUDED.soft_delete_days,
               full_revision_days = EXCLUDED.full_revision_days,
               daily_revision_days = EXCLUDED.daily_revision_days,
               weekly_revision_days = EXCLUDED.weekly_revision_days,
               audit_retain_days = EXCLUDED.audit_retain_days,
               bulk_delete_ratio_pct = EXCLUDED.bulk_delete_ratio_pct,
               bulk_delete_min_items = EXCLUDED.bulk_delete_min_items",
            &[
                &policy.scope_id,
                &policy.soft_delete_days,
                &policy.full_revision_days,
                &policy.daily_revision_days,
                &policy.weekly_revision_days,
                &policy.audit_retain_days,
                &policy.bulk_delete_ratio_pct,
                &policy.bulk_delete_min_items,
            ],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(policy)
    }

    pub async fn list_trash(&self, scope_id: Uuid, limit: usize) -> AppResult<Vec<TrashItemDto>> {
        let c = self.client.lock().await;
        let lim = limit.clamp(1, 500) as i64;
        let rows = c
            .query(
                "SELECT namespace, item_id, rev, key_epoch, payload_bytes, deleted_at, updated_by_user, updated_by_dev
                 FROM sync_items WHERE scope_id = $1 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT $2",
                &[&scope_id, &lim],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let epoch: i32 = r.get(3);
                TrashItemDto {
                    namespace: r.get(0),
                    item_id: r.get(1),
                    rev: r.get(2),
                    key_epoch: epoch as u32,
                    payload_bytes: r.get(4),
                    deleted_at: r.get(5),
                    updated_by_user: r.get(6),
                    updated_by_dev: r.get(7),
                }
            })
            .collect())
    }

    pub async fn list_revisions(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
    ) -> AppResult<Vec<RevisionSummaryDto>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT rev, seq, key_epoch, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at
                 FROM item_revisions WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 ORDER BY rev DESC",
                &[&scope_id, &namespace, &item_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let epoch: i32 = r.get(2);
                RevisionSummaryDto {
                    namespace: namespace.to_owned(),
                    item_id: item_id.to_owned(),
                    rev: r.get(0),
                    seq: r.get(1),
                    key_epoch: epoch as u32,
                    payload_bytes: r.get(3),
                    deleted: r.get(4),
                    pinned: r.get(5),
                    updated_by_user: r.get(6),
                    updated_by_dev: r.get(7),
                    created_at: r.get(8),
                }
            })
            .collect())
    }

    pub async fn get_revision_detail(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
    ) -> AppResult<RevisionDetailDto> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "SELECT seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at
                 FROM item_revisions WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 AND rev = $4",
                &[&scope_id, &namespace, &item_id, &rev],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("revision not found"))?;
        let epoch: i32 = r.get(1);
        let env: Option<Vec<u8>> = r.get(2);
        Ok(RevisionDetailDto {
            summary: RevisionSummaryDto {
                namespace: namespace.to_owned(),
                item_id: item_id.to_owned(),
                rev,
                seq: r.get(0),
                key_epoch: epoch as u32,
                payload_bytes: r.get(4),
                deleted: r.get(5),
                pinned: r.get(6),
                updated_by_user: r.get(7),
                updated_by_dev: r.get(8),
                created_at: r.get(9),
            },
            envelope_b64: env.map(|b| B64.encode(b)),
            blob_chunks: r.get(3),
        })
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
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let src = if let Some(t_rev) = target_rev {
            tx.query_opt(
                "SELECT key_epoch, envelope, blob_chunks, payload_bytes FROM item_revisions
                 WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 AND rev = $4",
                &[&scope_id, &namespace, &item_id, &t_rev],
            )
            .await
            .map_err(AppError::internal)?
        } else {
            tx.query_opt(
                "SELECT key_epoch, envelope, blob_chunks, payload_bytes FROM item_revisions
                 WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 AND deleted = FALSE ORDER BY rev DESC LIMIT 1",
                &[&scope_id, &namespace, &item_id],
            )
            .await
            .map_err(AppError::internal)?
        }
        .ok_or_else(|| AppError::not_found("restorable revision not found"))?;

        let key_epoch: i32 = src.get(0);
        let env: Option<Vec<u8>> = src.get(1);
        let blob_chunks: Vec<String> = src.get(2);
        let payload_bytes: i64 = src.get(3);

        let cur_rev: i64 = tx
            .query_one(
                "SELECT COALESCE(MAX(rev), 0) FROM item_revisions WHERE scope_id = $1 AND namespace = $2 AND item_id = $3",
                &[&scope_id, &namespace, &item_id],
            )
            .await
            .map_err(AppError::internal)?
            .get(0);
        let head_seq: i64 = tx
            .query_one("SELECT head_seq FROM scopes WHERE id = $1 FOR UPDATE", &[&scope_id])
            .await
            .map_err(AppError::internal)?
            .get(0);
        let new_seq = head_seq + 1;
        let new_rev = cur_rev + 1;
        let now = Utc::now();

        for cid in &blob_chunks {
            let _ = tx
                .execute(
                    "UPDATE blobs SET ref_count = ref_count + 1, unreferenced_since = NULL WHERE scope_id = $1 AND chunk_id = $2",
                    &[&scope_id, cid],
                )
                .await;
        }
        tx.execute(
            "INSERT INTO sync_items (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted_at, updated_by_user, updated_by_dev, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, $11, $12)
             ON CONFLICT(scope_id, namespace, item_id) DO UPDATE SET
               rev = EXCLUDED.rev, seq = EXCLUDED.seq, key_epoch = EXCLUDED.key_epoch,
               envelope = EXCLUDED.envelope, blob_chunks = EXCLUDED.blob_chunks,
               payload_bytes = EXCLUDED.payload_bytes, deleted_at = NULL,
               updated_by_user = EXCLUDED.updated_by_user, updated_by_dev = EXCLUDED.updated_by_dev,
               updated_at = EXCLUDED.updated_at",
            &[
                &scope_id,
                &namespace,
                &item_id,
                &new_rev,
                &new_seq,
                &key_epoch,
                &env,
                &blob_chunks,
                &payload_bytes,
                &actor_user,
                &actor_dev,
                &now,
            ],
        )
        .await
        .map_err(AppError::internal)?;
        tx.execute(
            "INSERT INTO item_revisions (scope_id, namespace, item_id, rev, seq, key_epoch, envelope, blob_chunks, payload_bytes, deleted, pinned, updated_by_user, updated_by_dev, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, FALSE, $10, $11, $12)",
            &[
                &scope_id,
                &namespace,
                &item_id,
                &new_rev,
                &new_seq,
                &key_epoch,
                &env,
                &blob_chunks,
                &payload_bytes,
                &actor_user,
                &actor_dev,
                &now,
            ],
        )
        .await
        .map_err(AppError::internal)?;
        tx.execute("UPDATE scopes SET head_seq = $1 WHERE id = $2", &[&new_seq, &scope_id])
            .await
            .map_err(AppError::internal)?;
        tx.commit().await.map_err(AppError::internal)?;

        Ok(ChangeRecord {
            namespace: namespace.to_owned(),
            item_id: item_id.to_owned(),
            rev: new_rev,
            seq: new_seq,
            key_epoch: key_epoch as u32,
            envelope_b64: env.map(|b| B64.encode(b)),
            blob_chunks,
            payload_bytes,
            deleted_at: None,
            updated_by_user: actor_user,
            updated_by_dev: actor_dev,
            updated_at: now,
        })
    }

    pub async fn pin_revision(
        &self,
        scope_id: Uuid,
        namespace: &str,
        item_id: &str,
        rev: i64,
        pinned: bool,
    ) -> AppResult<()> {
        let c = self.client.lock().await;
        let n = c
            .execute(
                "UPDATE item_revisions SET pinned = $1 WHERE scope_id = $2 AND namespace = $3 AND item_id = $4 AND rev = $5",
                &[&pinned, &scope_id, &namespace, &item_id, &rev],
            )
            .await
            .map_err(AppError::internal)?;
        if n == 0 {
            return Err(AppError::not_found("revision not found"));
        }
        Ok(())
    }

    pub async fn run_retention_sweep(&self, now: DateTime<Utc>) -> AppResult<RetentionSweepReport> {
        let mut c = self.client.lock().await;
        // Multi-replica safety: acquire transaction-scoped PostgreSQL advisory lock so only one worker sweeps.
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let acquired: bool = tx
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1)",
                &[&PG_RETENTION_ADVISORY_LOCK_KEY],
            )
            .await
            .map_err(AppError::internal)?
            .get(0);
        if !acquired {
            return Ok(RetentionSweepReport {
                pruned_revisions: 0,
                purged_trash_items: 0,
                blob_keys_to_delete: vec![],
                expired_share_blob_keys: vec![],
            });
        }

        let policy_rows = tx
            .query(
                "SELECT scope_id, soft_delete_days, full_revision_days, daily_revision_days, weekly_revision_days, audit_retain_days, bulk_delete_ratio_pct, bulk_delete_min_items
                 FROM retention_policies",
                &[],
            )
            .await
            .map_err(AppError::internal)?;

        let mut pruned_revisions = 0u64;
        let mut purged_trash_items = 0u64;
        let mut blob_keys_to_delete = Vec::new();

        for pr in policy_rows {
            let pol = RetentionPolicyDto {
                scope_id: pr.get(0),
                soft_delete_days: pr.get(1),
                full_revision_days: pr.get(2),
                daily_revision_days: pr.get(3),
                weekly_revision_days: pr.get(4),
                audit_retain_days: pr.get(5),
                bulk_delete_ratio_pct: pr.get(6),
                bulk_delete_min_items: pr.get(7),
            };
            let rev_rows = tx
                .query(
                    "SELECT namespace, item_id, rev, pinned, created_at FROM item_revisions WHERE scope_id = $1",
                    &[&pol.scope_id],
                )
                .await
                .map_err(AppError::internal)?;
            let candidates: Vec<RevisionGcCandidate> = rev_rows
                .into_iter()
                .map(|r| RevisionGcCandidate {
                    namespace: r.get(0),
                    item_id: r.get(1),
                    rev: r.get(2),
                    pinned: r.get(3),
                    created_at: r.get(4),
                })
                .collect();
            for (ns, id, rev) in select_revisions_to_prune(&candidates, &pol, now) {
                pruned_revisions += tx
                    .execute(
                        "DELETE FROM item_revisions WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 AND rev = $4 AND pinned = FALSE",
                        &[&pol.scope_id, &ns, &id, &rev],
                    )
                    .await
                    .map_err(AppError::internal)?;
            }

            let trash_cutoff = now - Duration::days(pol.soft_delete_days as i64);
            let expired = tx
                .query(
                    "SELECT namespace, item_id FROM sync_items WHERE scope_id = $1 AND deleted_at IS NOT NULL AND deleted_at < $2",
                    &[&pol.scope_id, &trash_cutoff],
                )
                .await
                .map_err(AppError::internal)?;
            for er in expired {
                let ns: String = er.get(0);
                let id: String = er.get(1);
                tx.execute(
                    "DELETE FROM item_revisions WHERE scope_id = $1 AND namespace = $2 AND item_id = $3 AND pinned = FALSE",
                    &[&pol.scope_id, &ns, &id],
                )
                .await
                .map_err(AppError::internal)?;
                purged_trash_items += tx
                    .execute(
                        "DELETE FROM sync_items WHERE scope_id = $1 AND namespace = $2 AND item_id = $3",
                        &[&pol.scope_id, &ns, &id],
                    )
                    .await
                    .map_err(AppError::internal)?;
            }

            let mut active: HashSet<String> = HashSet::new();
            for q in [
                "SELECT blob_chunks FROM sync_items WHERE scope_id = $1",
                "SELECT blob_chunks FROM item_revisions WHERE scope_id = $1",
            ] {
                for row in tx.query(q, &[&pol.scope_id]).await.map_err(AppError::internal)? {
                    let chunks: Vec<String> = row.get(0);
                    active.extend(chunks);
                }
            }
            let blob_rows = tx
                .query(
                    "SELECT chunk_id, storage_key, size_bytes, unreferenced_since FROM blobs WHERE scope_id = $1",
                    &[&pol.scope_id],
                )
                .await
                .map_err(AppError::internal)?;
            let grace_cutoff = now - Duration::days(pol.soft_delete_days as i64);
            for br in blob_rows {
                let cid: String = br.get(0);
                let skey: String = br.get(1);
                let sz: i64 = br.get(2);
                let unref: Option<DateTime<Utc>> = br.get(3);
                if active.contains(&cid) {
                    if unref.is_some() {
                        tx.execute(
                            "UPDATE blobs SET unreferenced_since = NULL, ref_count = GREATEST(ref_count, 1) WHERE scope_id = $1 AND chunk_id = $2",
                            &[&pol.scope_id, &cid],
                        )
                        .await
                        .map_err(AppError::internal)?;
                    }
                } else {
                    match unref {
                        None => {
                            tx.execute(
                                "UPDATE blobs SET ref_count = 0, unreferenced_since = $1 WHERE scope_id = $2 AND chunk_id = $3",
                                &[&now, &pol.scope_id, &cid],
                            )
                            .await
                            .map_err(AppError::internal)?;
                        }
                        Some(since) if since <= grace_cutoff => {
                            tx.execute(
                                "DELETE FROM blobs WHERE scope_id = $1 AND chunk_id = $2",
                                &[&pol.scope_id, &cid],
                            )
                            .await
                            .map_err(AppError::internal)?;
                            tx.execute(
                                "UPDATE scopes SET used_bytes = GREATEST(0, used_bytes - $1) WHERE id = $2",
                                &[&sz, &pol.scope_id],
                            )
                            .await
                            .map_err(AppError::internal)?;
                            blob_keys_to_delete.push(skey);
                        }
                        _ => {}
                    }
                }
            }
        }

        let share_cutoff = now - Duration::days(1);
        let exp_shares = tx
            .query(
                "DELETE FROM shares
                 WHERE (revoked_at IS NOT NULL AND revoked_at < $1)
                    OR (expires_at IS NOT NULL AND expires_at < $1)
                    OR (max_views IS NOT NULL AND view_count >= max_views AND updated_at < $1)
                 RETURNING blob_keys",
                &[&share_cutoff],
            )
            .await
            .map_err(AppError::internal)?;
        let mut expired_share_blob_keys = Vec::new();
        for r in exp_shares {
            let keys: Vec<String> = r.get(0);
            expired_share_blob_keys.extend(keys);
        }

        tx.commit().await.map_err(AppError::internal)?;
        Ok(RetentionSweepReport {
            pruned_revisions,
            purged_trash_items,
            blob_keys_to_delete,
            expired_share_blob_keys,
        })
    }

    pub async fn register_audit_segment(
        &self,
        input: StoredAuditSegmentInput,
    ) -> AppResult<AuditSegmentMeta> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let stype = input.segment_type.as_str();
        let last = tx
            .query_opt(
                "SELECT segment_hash FROM audit_segments
                 WHERE scope_id = $1 AND segment_type = $2 AND uploaded_dev = $3 AND committed = TRUE
                 ORDER BY created_at DESC LIMIT 1",
                &[&input.scope_id, &stype, &input.uploaded_dev],
            )
            .await
            .map_err(AppError::internal)?;
        let expected_prev: Vec<u8> = last.map(|r| r.get(0)).unwrap_or_else(|| vec![0u8; 32]);
        if !constant_time_eq(&expected_prev, &input.prev_hash) {
            return Err(AppError::conflict("audit segment prev_hash chain continuity mismatch"));
        }
        let epoch_i32 = input.key_epoch as i32;
        let row = tx
            .query_one(
                "INSERT INTO audit_segments (id, scope_id, segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, device_sig, storage_key, size_bytes, retain_until, uploaded_by, uploaded_dev, committed)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, FALSE)
                 RETURNING created_at",
                &[
                    &input.id,
                    &input.scope_id,
                    &stype,
                    &epoch_i32,
                    &input.time_from,
                    &input.time_to,
                    &input.entry_count,
                    &input.prev_hash,
                    &input.segment_hash,
                    &input.device_sig,
                    &input.storage_key,
                    &input.size_bytes,
                    &input.retain_until,
                    &input.uploaded_by,
                    &input.uploaded_dev,
                ],
            )
            .await
            .map_err(AppError::internal)?;
        tx.commit().await.map_err(AppError::internal)?;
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
            created_at: row.get(0),
            download_url: None,
        })
    }

    pub async fn commit_audit_segment(
        &self,
        scope_id: Uuid,
        segment_id: Uuid,
    ) -> AppResult<AuditSegmentMeta> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let r = tx
            .query_opt(
                "SELECT segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, size_bytes, retain_until, uploaded_by, uploaded_dev, committed, created_at
                 FROM audit_segments WHERE id = $1 AND scope_id = $2 FOR UPDATE",
                &[&segment_id, &scope_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("audit segment not found"))?;
        let size_bytes: i64 = r.get(7);
        let committed: bool = r.get(11);
        if !committed {
            tx.execute("UPDATE audit_segments SET committed = TRUE WHERE id = $1", &[&segment_id])
                .await
                .map_err(AppError::internal)?;
            tx.execute("UPDATE scopes SET used_bytes = used_bytes + $1 WHERE id = $2", &[&size_bytes, &scope_id])
                .await
                .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        let stype: String = r.get(0);
        let epoch: i32 = r.get(1);
        Ok(AuditSegmentMeta {
            id: segment_id,
            scope_id,
            segment_type: AuditSegmentType::parse(&stype).unwrap_or(AuditSegmentType::DbSql),
            key_epoch: epoch as u32,
            time_from: r.get(2),
            time_to: r.get(3),
            entry_count: r.get(4),
            prev_hash_hex: hex::encode(r.get::<_, Vec<u8>>(5)),
            segment_hash_hex: hex::encode(r.get::<_, Vec<u8>>(6)),
            size_bytes,
            retain_until: r.get(8),
            uploaded_by: r.get(9),
            uploaded_dev: r.get(10),
            created_at: r.get(12),
            download_url: None,
        })
    }

    pub async fn list_audit_segments(
        &self,
        scope_id: Uuid,
        segment_type: Option<AuditSegmentType>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> AppResult<Vec<(AuditSegmentMeta, String)>> {
        let c = self.client.lock().await;
        let stype_opt = segment_type.map(|t| t.as_str().to_owned());
        let rows = c
            .query(
                "SELECT id, segment_type, key_epoch, time_from, time_to, entry_count, prev_hash, segment_hash, storage_key, size_bytes, retain_until, uploaded_by, uploaded_dev, created_at
                 FROM audit_segments
                 WHERE scope_id = $1 AND committed = TRUE
                   AND ($2::TEXT IS NULL OR segment_type = $2)
                   AND ($3::TIMESTAMPTZ IS NULL OR time_to >= $3)
                   AND ($4::TIMESTAMPTZ IS NULL OR time_from <= $4)
                 ORDER BY time_from DESC LIMIT 200",
                &[&scope_id, &stype_opt, &from, &to],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let st: String = r.get(1);
                let ep: i32 = r.get(2);
                let skey: String = r.get(8);
                (
                    AuditSegmentMeta {
                        id: r.get(0),
                        scope_id,
                        segment_type: AuditSegmentType::parse(&st).unwrap_or(AuditSegmentType::DbSql),
                        key_epoch: ep as u32,
                        time_from: r.get(3),
                        time_to: r.get(4),
                        entry_count: r.get(5),
                        prev_hash_hex: hex::encode(r.get::<_, Vec<u8>>(6)),
                        segment_hash_hex: hex::encode(r.get::<_, Vec<u8>>(7)),
                        size_bytes: r.get(9),
                        retain_until: r.get(10),
                        uploaded_by: r.get(11),
                        uploaded_dev: r.get(12),
                        created_at: r.get(13),
                        download_url: None,
                    },
                    skey,
                )
            })
            .collect())
    }

    pub async fn create_share(&self, p: CreateShareParams) -> AppResult<()> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let mode_s = p.mode.as_str();
        let params_val = p
            .access_code_params
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(AppError::internal)?;
        let auto_commit = p.blob_keys.is_empty();
        tx.execute(
            "INSERT INTO shares (id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, expires_at, allow_download, committed)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
            &[
                &p.share_id,
                &p.scope_id,
                &p.creator_user_id,
                &mode_s,
                &p.encrypted_manifest,
                &p.blob_keys,
                &p.total_bytes,
                &p.access_code_salt,
                &p.access_code_verifier,
                &params_val,
                &p.max_views,
                &p.expires_at,
                &p.allow_download,
                &auto_commit,
            ],
        )
        .await
        .map_err(|e| AppError::conflict(format!("create share failed: {e}")))?;

        for g in p.internal_grants {
            let eph = decode_b64_field(&g.ephemeral_pub_b64, "ephemeral_pub_b64")?;
            let wrapped = decode_b64_field(&g.wrapped_key_b64, "wrapped_key_b64")?;
            let sig = decode_b64_field(&g.grant_sig_b64, "grant_sig_b64")?;
            tx.execute(
                "INSERT INTO share_grants (share_id, target_user_id, ephemeral_pub, wrapped_key, grant_sig)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&p.share_id, &g.target_user_id, &eph, &wrapped, &sig],
            )
            .await
            .map_err(AppError::internal)?;
        }
        tx.commit().await.map_err(AppError::internal)?;
        Ok(())
    }

    fn map_share_row(r: &tokio_postgres::Row) -> AppResult<StoredShareRow> {
        let mode_s: String = r.get(3);
        let params_v: Option<serde_json::Value> = r.get(9);
        let access_code_params: Option<ShareAccessKdfParams> = params_v
            .map(serde_json::from_value)
            .transpose()
            .map_err(AppError::internal)?;
        Ok(StoredShareRow {
            id: r.get(0),
            scope_id: r.get(1),
            creator_user_id: r.get(2),
            mode: ShareMode::parse(&mode_s).unwrap_or(ShareMode::PublicSnapshot),
            encrypted_manifest: r.get(4),
            blob_keys: r.get(5),
            total_bytes: r.get(6),
            access_code_salt: r.get(7),
            access_code_verifier: r.get(8),
            access_code_params,
            max_views: r.get(10),
            view_count: r.get(11),
            expires_at: r.get(12),
            revoked_at: r.get(13),
            allow_download: r.get(14),
            committed: r.get(15),
            created_at: r.get(16),
            updated_at: r.get(17),
        })
    }

    pub async fn commit_share(
        &self,
        share_id: &str,
        creator_user_id: Uuid,
    ) -> AppResult<StoredShareRow> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "UPDATE shares SET committed = TRUE, updated_at = NOW() WHERE id = $1 AND creator_user_id = $2
                 RETURNING id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at",
                &[&share_id, &creator_user_id],
            )
            .await
            .map_err(AppError::internal)?
            .ok_or_else(|| AppError::not_found("share not found"))?;
        Self::map_share_row(&r)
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
        let existing = self
            .get_public_share_row(share_id)
            .await?
            .ok_or_else(|| AppError::not_found("share not found"))?;
        if existing.creator_user_id != creator_user_id {
            return Err(AppError::forbidden("only share creator may update"));
        }
        if existing.revoked_at.is_some() {
            return Err(AppError::share_gone());
        }
        if existing.mode == ShareMode::PublicSnapshot {
            return Err(AppError::bad_request("public_snapshot shares are immutable"));
        }
        let next_mv = max_views.unwrap_or(existing.max_views);
        let next_exp = expires_at.unwrap_or(existing.expires_at);
        let c = self.client.lock().await;
        let r = c
            .query_one(
                "UPDATE shares SET encrypted_manifest = $1, blob_keys = $2, total_bytes = $3, max_views = $4, expires_at = $5, updated_at = NOW()
                 WHERE id = $6
                 RETURNING id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at",
                &[
                    &encrypted_manifest,
                    &blob_keys,
                    &total_bytes,
                    &next_mv,
                    &next_exp,
                    &share_id,
                ],
            )
            .await
            .map_err(AppError::internal)?;
        Self::map_share_row(&r)
    }

    pub async fn revoke_share(&self, share_id: &str, actor_user_id: Uuid) -> AppResult<Vec<String>> {
        let existing = self
            .get_public_share_row(share_id)
            .await?
            .ok_or_else(|| AppError::not_found("share not found"))?;
        if existing.creator_user_id != actor_user_id {
            let role = self.get_scope_role(existing.scope_id, actor_user_id).await?;
            if !role.is_some_and(|r| r.can_admin()) {
                return Err(AppError::forbidden("not permitted to revoke share"));
            }
        }
        let c = self.client.lock().await;
        let empty: &[u8] = &[];
        c.execute(
            "UPDATE shares SET revoked_at = NOW(), encrypted_manifest = $1, updated_at = NOW() WHERE id = $2",
            &[&empty, &share_id],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(existing.blob_keys)
    }

    pub async fn auto_suspend_share(&self, share_id: &str) -> AppResult<()> {
        let c = self.client.lock().await;
        c.execute(
            "UPDATE shares SET revoked_at = NOW(), updated_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
            &[&share_id],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn list_shares(&self, user_id: Uuid) -> AppResult<Vec<ShareSummaryDto>> {
        let c = self.client.lock().await;
        let rows = c
            .query(
                "SELECT id, scope_id, creator_user_id, mode, access_code_verifier IS NOT NULL, max_views, view_count, expires_at, revoked_at, allow_download, total_bytes, created_at, updated_at
                 FROM shares WHERE creator_user_id = $1 ORDER BY created_at DESC LIMIT 200",
                &[&user_id],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let ms: String = r.get(3);
                ShareSummaryDto {
                    id: r.get(0),
                    scope_id: r.get(1),
                    creator_user_id: r.get(2),
                    mode: ShareMode::parse(&ms).unwrap_or(ShareMode::PublicSnapshot),
                    has_access_code: r.get(4),
                    max_views: r.get(5),
                    view_count: r.get(6),
                    expires_at: r.get(7),
                    revoked_at: r.get(8),
                    allow_download: r.get(9),
                    total_bytes: r.get(10),
                    created_at: r.get(11),
                    updated_at: r.get(12),
                }
            })
            .collect())
    }

    pub async fn get_public_share_row(&self, share_id: &str) -> AppResult<Option<StoredShareRow>> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "SELECT id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at
                 FROM shares WHERE id = $1",
                &[&share_id],
            )
            .await
            .map_err(AppError::internal)?;
        r.as_ref().map(Self::map_share_row).transpose()
    }

    pub async fn atomic_consume_public_share(
        &self,
        share_id: &str,
    ) -> AppResult<Option<StoredShareRow>> {
        let c = self.client.lock().await;
        let r = c
            .query_opt(
                "UPDATE shares
                 SET view_count = view_count + 1, updated_at = NOW()
                 WHERE id = $1
                   AND committed = TRUE
                   AND mode IN ('public_snapshot', 'public_live')
                   AND revoked_at IS NULL
                   AND (expires_at IS NULL OR expires_at > NOW())
                   AND (max_views IS NULL OR view_count < max_views)
                 RETURNING id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at",
                &[&share_id],
            )
            .await
            .map_err(AppError::internal)?;
        r.as_ref().map(Self::map_share_row).transpose()
    }

    pub async fn fetch_internal_share(
        &self,
        share_id: &str,
        recipient_user_id: Uuid,
    ) -> AppResult<Option<StoredInternalShareFetch>> {
        let mut c = self.client.lock().await;
        let tx = c.transaction().await.map_err(AppError::internal)?;
        let g = tx
            .query_opt(
                "SELECT g.ephemeral_pub, g.wrapped_key, g.grant_sig, kb.sign_pub_key
                 FROM share_grants g
                 JOIN shares s ON s.id = g.share_id
                 JOIN user_key_bundles kb ON kb.user_id = s.creator_user_id
                 WHERE g.share_id = $1 AND g.target_user_id = $2
                   AND s.mode = 'internal' AND s.committed = TRUE AND s.revoked_at IS NULL
                   AND (s.expires_at IS NULL OR s.expires_at > NOW())
                   AND (s.max_views IS NULL OR s.view_count < s.max_views)",
                &[&share_id, &recipient_user_id],
            )
            .await
            .map_err(AppError::internal)?;
        let Some(gr) = g else {
            return Ok(None);
        };
        let sr = tx
            .query_one(
                "UPDATE shares SET view_count = view_count + 1, updated_at = NOW() WHERE id = $1
                 RETURNING id, scope_id, creator_user_id, mode, encrypted_manifest, blob_keys, total_bytes, access_code_salt, access_code_verifier, access_code_params_json, max_views, view_count, expires_at, revoked_at, allow_download, committed, created_at, updated_at",
                &[&share_id],
            )
            .await
            .map_err(AppError::internal)?;
        let share = Self::map_share_row(&sr)?;
        tx.commit().await.map_err(AppError::internal)?;
        Ok(Some(StoredInternalShareFetch {
            share,
            ephemeral_pub: gr.get(0),
            wrapped_key: gr.get(1),
            grant_sig: gr.get(2),
            creator_sign_pub_key: gr.get(3),
        }))
    }

    pub async fn append_security_audit(&self, input: SecurityAuditInput) -> AppResult<()> {
        let c = self.client.lock().await;
        c.execute(
            "INSERT INTO security_audit_logs (org_id, scope_id, actor_user, actor_dev, action, target_id, client_ip, meta_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &input.org_id,
                &input.scope_id,
                &input.actor_user,
                &input.actor_dev,
                &input.action,
                &input.target_id,
                &input.client_ip,
                &input.meta_json,
            ],
        )
        .await
        .map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn list_security_audit(
        &self,
        scope_id: Uuid,
        limit: usize,
    ) -> AppResult<Vec<SecurityAuditLogDto>> {
        let c = self.client.lock().await;
        let lim = limit.clamp(1, 500) as i64;
        let rows = c
            .query(
                "SELECT id, org_id, scope_id, actor_user, actor_dev, action, target_id, client_ip, meta_json, created_at
                 FROM security_audit_logs WHERE scope_id = $1 ORDER BY id DESC LIMIT $2",
                &[&scope_id, &lim],
            )
            .await
            .map_err(AppError::internal)?;
        Ok(rows
            .into_iter()
            .map(|r| SecurityAuditLogDto {
                id: r.get(0),
                org_id: r.get(1),
                scope_id: r.get(2),
                actor_user: r.get(3),
                actor_dev: r.get(4),
                action: r.get(5),
                target_id: r.get(6),
                client_ip: r.get(7),
                meta_json: r.get(8),
                created_at: r.get(9),
            })
            .collect())
    }
}
