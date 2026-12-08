//! Complete Axum REST + WebSocket + SSE router and embedded zero-knowledge static Web Viewer
//! implementing RFC-07 §5 & §8.

use crate::blob_store::{BlobStore, SignedOp};
use crate::config::ServerConfig;
use crate::error::{AppError, AppResult};
use crate::events::{BusMessage, EventBus, RateLimiter, ServerMetrics};
use crate::jwt::{
    deterministic_fake_salt, hash_server_verifier, issue_jwt, random_bytes_16,
    random_token_b64url, sha256_vec, verify_jwt, verify_server_verifier,
};
use crate::store::{
    CreateDeviceParams, CreateShareParams, PushParams, RegisterUserParams, SecurityAuditInput,
    Store, StoredAuditSegmentInput,
};
use atelier_sync_proto::{
    Argon2Params, AuditSegmentMeta, AuditSegmentType, BlobCheckRequest, BlobCheckResponse,
    BlobCommitRequest, BlobPresignDownloadRequest, BlobPresignDownloadResponse,
    BlobPresignUploadRequest, BlobPresignUploadResponse, ChangesResponse, CreateOrgRequest,
    CreateScopeRequest, CreateShareRequest, CreateShareResponse, DeviceInfo,
    InternalShareFetchResponse, KeyBundleDto, LoginRequest, LoginResponse, OrgInfo,
    PublicShareFetchRequest, PublicShareFetchResponse, PushRequest, PushResponse, RefreshRequest,
    RegisterRequest, RegisterResponse, RetentionPolicyDto, RevisionDetailDto, RevisionSummaryDto,
    RotateKeyRequest, ScopeInfo, ScopeKeyGrantDto, ScopeMemberRequest, SecurityAuditLogDto,
    ShareMode, ShareSummaryDto, TrashItemDto, UpdateShareRequest, UserIdentityMaterial,
    WsServerEvent,
    api::{
        AuditPresignRequest, AuditPresignResponse, BlobDownloadEntry, KdfParamsRequest,
        KdfParamsResponse, PinRevisionRequest, PublicShareMetaResponse, RestoreItemRequest,
        ShareAssetDownloadUrl, ShareAssetUploadUrl, UpdateKeyBundleRequest,
        UpdateOrgPolicyRequest, UserPublicIdentityDto,
    },
};
use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration, Utc};
use futures_util::StreamExt;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

#[derive(RustEmbed)]
#[folder = "viewer/"]
struct ViewerAssets;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: Store,
    pub blobs: BlobStore,
    pub events: EventBus,
    pub rate_limiter: Arc<RateLimiter>,
    pub metrics: Arc<ServerMetrics>,
}

#[derive(Debug, Clone)]
struct AuthContext {
    user_id: Uuid,
    device_id: Uuid,
    client_ip: String,
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next()
    {
        let trimmed = first.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && !real_ip.trim().is_empty()
    {
        return real_ip.trim().to_owned();
    }
    "127.0.0.1".into()
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> AppResult<AuthContext> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .or(query_token)
        .ok_or_else(|| AppError::unauthorized("missing bearer token"))?;
    let claims = verify_jwt(&state.config.jwt_secret, bearer)
        .ok_or_else(|| AppError::unauthorized("invalid or expired access token"))?;
    if !state.store.verify_active_device(claims.sub, claims.dev).await? {
        return Err(AppError::device_revoked());
    }
    Ok(AuthContext {
        user_id: claims.sub,
        device_id: claims.dev,
        client_ip: extract_client_ip(headers),
    })
}

fn decode_b64(s: &str, field: &str) -> AppResult<Vec<u8>> {
    B64.decode(s)
        .map_err(|_| AppError::bad_request(format!("invalid base64 for {field}")))
}

fn decode_hex_32(s: &str, field: &str) -> AppResult<[u8; 32]> {
    let raw = hex::decode(s)
        .map_err(|_| AppError::bad_request(format!("invalid hex for {field}")))?;
    raw.try_into()
        .map_err(|_| AppError::bad_request(format!("{field} must be 32 bytes")))
}

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        // Health & observability
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        // Auth, Keys & Devices
        .route("/v1/auth/kdf-params", post(auth_kdf_params))
        .route("/v1/auth/register", post(auth_register))
        .route("/v1/auth/login", post(auth_login))
        .route("/v1/auth/refresh", post(auth_refresh))
        .route("/v1/keys/bundle", get(get_key_bundle).put(put_key_bundle))
        .route("/v1/users/lookup", get(lookup_user_public))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", delete(revoke_device))
        // Orgs & Multi-User Scopes
        .route("/v1/orgs", post(create_org).get(list_orgs))
        .route("/v1/orgs/{org_id}", patch(update_org_policy))
        .route("/v1/scopes", post(create_scope).get(list_scopes))
        .route("/v1/scopes/{scope_id}/keys", get(get_scope_keys))
        .route("/v1/scopes/{scope_id}/members", post(add_scope_member))
        .route("/v1/scopes/{scope_id}/rotate-key", post(rotate_scope_key))
        // Incremental Sync Ledger + Realtime
        .route("/v1/scopes/{scope_id}/changes", get(get_scope_changes))
        .route("/v1/scopes/{scope_id}/push", post(push_scope_changes))
        .route("/v1/ws", get(ws_events))
        .route("/v1/events", get(sse_events))
        // CAS Blobs + Local pre-signed IO
        .route("/v1/scopes/{scope_id}/blobs/check", post(blobs_check))
        .route(
            "/v1/scopes/{scope_id}/blobs/presign-upload",
            post(blobs_presign_upload),
        )
        .route("/v1/scopes/{scope_id}/blobs/commit", post(blobs_commit))
        .route(
            "/v1/scopes/{scope_id}/blobs/presign-download",
            post(blobs_presign_download),
        )
        .route(
            "/v1/blob-io/{token}",
            put(local_blob_put).get(local_blob_get),
        )
        // Retention, Trash & Revision History
        .route(
            "/v1/scopes/{scope_id}/retention-policy",
            get(get_retention_policy).put(put_retention_policy),
        )
        .route("/v1/scopes/{scope_id}/trash", get(list_trash))
        .route(
            "/v1/scopes/{scope_id}/items/{ns}/{item_id}/revisions",
            get(list_revisions),
        )
        .route(
            "/v1/scopes/{scope_id}/items/{ns}/{item_id}/revisions/{rev}",
            get(get_revision_detail),
        )
        .route(
            "/v1/scopes/{scope_id}/items/{ns}/{item_id}/revisions/{rev}/pin",
            patch(pin_revision),
        )
        .route(
            "/v1/scopes/{scope_id}/items/{ns}/{item_id}/restore",
            post(restore_item),
        )
        // L3 Audit Segments & Security Audit
        .route("/v1/scopes/{scope_id}/audit/presign", post(audit_presign))
        .route(
            "/v1/scopes/{scope_id}/audit/{segment_id}/commit",
            post(audit_commit),
        )
        .route(
            "/v1/scopes/{scope_id}/audit/segments",
            get(audit_list_segments),
        )
        .route(
            "/v1/scopes/{scope_id}/security-audit",
            get(list_security_audit),
        )
        // Zero-Knowledge Shares
        .route("/v1/shares", post(create_share).get(list_shares))
        .route("/v1/shares/{share_id}/commit", post(commit_share))
        .route(
            "/v1/shares/{share_id}",
            put(update_share).delete(revoke_share),
        )
        .route(
            "/v1/shares/{share_id}/internal-fetch",
            get(fetch_internal_share),
        )
        .route(
            "/v1/public/shares/{share_id}/meta",
            get(public_share_meta),
        )
        .route(
            "/v1/public/shares/{share_id}/fetch",
            post(public_share_fetch),
        )
        // Embedded Static Zero-Knowledge Web Viewer
        .route("/s/{share_id}", get(serve_viewer_index))
        .route("/s/assets/{*path}", get(serve_viewer_asset));

    api.layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// =========================================================================
// Health & Metrics
// =========================================================================

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> AppResult<&'static str> {
    state.store.health_check().await?;
    Ok("ready")
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
}

// =========================================================================
// Auth, Keys & Devices
// =========================================================================

async fn auth_kdf_params(
    State(state): State<AppState>,
    Json(req): Json<KdfParamsRequest>,
) -> AppResult<Json<KdfParamsResponse>> {
    if let Some(user) = state.store.find_user_by_email(&req.email).await? {
        Ok(Json(KdfParamsResponse {
            client_kdf_salt_b64: B64.encode(&user.client_kdf_salt),
            client_kdf_params: user.client_kdf_params,
        }))
    } else {
        // Deterministic fake salt prevents account enumeration.
        let fake = deterministic_fake_salt(&req.email, &state.config.jwt_secret);
        let params = if state.config.fast_kdf_for_tests {
            Argon2Params::fast_for_tests()
        } else {
            Argon2Params::default()
        };
        Ok(Json(KdfParamsResponse {
            client_kdf_salt_b64: B64.encode(fake),
            client_kdf_params: params,
        }))
    }
}

async fn auth_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> AppResult<(StatusCode, Json<RegisterResponse>)> {
    let email = req.email.trim().to_ascii_lowercase();
    if !email.contains('@') || email.len() < 5 {
        return Err(AppError::bad_request("invalid email address"));
    }
    req.client_kdf_params
        .validate()
        .map_err(|e| AppError::bad_request(e.to_string()))?;

    let auth_key = decode_b64(&req.auth_key_b64, "auth_key_b64")?;
    if auth_key.len() != 32 {
        return Err(AppError::bad_request("auth_key must be 32 bytes"));
    }
    let client_kdf_salt = decode_b64(&req.client_kdf_salt_b64, "client_kdf_salt_b64")?;
    let root_bundle = decode_b64(&req.encrypted_root_bundle_b64, "encrypted_root_bundle_b64")?;
    let rec_bundle = decode_b64(&req.recovery_bundle_b64, "recovery_bundle_b64")?;
    let sign_pub = decode_b64(&req.sign_pub_key_b64, "sign_pub_key_b64")?;
    let box_pub = decode_b64(&req.box_pub_key_b64, "box_pub_key_b64")?;
    let name_ct = decode_b64(&req.personal_scope_name_ct_b64, "personal_scope_name_ct_b64")?;
    let dev_pub = decode_b64(&req.device_pub_key_b64, "device_pub_key_b64")?;
    if sign_pub.len() != 32 || box_pub.len() != 32 || dev_pub.len() != 32 {
        return Err(AppError::bad_request("public keys must be 32 bytes"));
    }

    let server_salt = random_bytes_16().to_vec();
    let auth_verifier =
        hash_server_verifier(&auth_key, &server_salt, state.config.fast_kdf_for_tests);
    let device_id = Uuid::new_v4();
    let refresh_token = random_token_b64url(32);
    let refresh_hash = sha256_vec(refresh_token.as_bytes());

    state
        .store
        .register_user(RegisterUserParams {
            user_id: req.user_id,
            email: email.clone(),
            display_name: req.display_name,
            auth_verifier,
            server_auth_salt: server_salt,
            client_kdf_salt,
            client_kdf_params: req.client_kdf_params,
            encrypted_root_bundle: root_bundle,
            recovery_bundle: rec_bundle,
            sign_pub_key: sign_pub,
            box_pub_key: box_pub,
            personal_scope_id: req.personal_scope_id,
            personal_scope_name_ct: name_ct,
            personal_scope_grant: req.personal_scope_grant,
            device_id,
            device_name: req.device_name,
            device_os: normalize_os(&req.device_os),
            app_version: req.app_version,
            device_pub_key: dev_pub,
            refresh_token_hash: refresh_hash,
        })
        .await?;

    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(req.personal_scope_id),
            actor_user: Some(req.user_id),
            actor_dev: Some(device_id),
            action: "register".into(),
            target_id: Some(email),
            client_ip: Some(extract_client_ip(&headers)),
            meta_json: serde_json::json!({}),
        })
        .await;

    let access_token = issue_jwt(
        &state.config.jwt_secret,
        req.user_id,
        device_id,
        state.config.access_token_ttl_secs,
    );
    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            user_id: req.user_id,
            device_id,
            personal_scope_id: req.personal_scope_id,
            access_token,
            refresh_token,
            expires_in_secs: state.config.access_token_ttl_secs,
        }),
    ))
}

async fn auth_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<LoginResponse>> {
    let ip = extract_client_ip(&headers);
    let email = req.email.trim().to_ascii_lowercase();
    let rl_key = format!("login:{email}:{ip}");
    if let Err(retry) = state.rate_limiter.check_locked(&rl_key) {
        return Err(AppError::rate_limited(retry));
    }

    let auth_key = decode_b64(&req.auth_key_b64, "auth_key_b64")?;
    let dev_pub = decode_b64(&req.device_pub_key_b64, "device_pub_key_b64")?;
    if dev_pub.len() != 32 {
        return Err(AppError::bad_request("device_pub_key must be 32 bytes"));
    }

    let Some(user) = state.store.find_user_by_email(&email).await? else {
        state.rate_limiter.record_auth_failure(&rl_key);
        return Err(AppError::unauthorized("invalid email or password"));
    };
    if user.status != "active" {
        return Err(AppError::forbidden("account is suspended"));
    }
    if !verify_server_verifier(
        &auth_key,
        &user.server_auth_salt,
        &user.auth_verifier,
        state.config.fast_kdf_for_tests,
    ) {
        state.rate_limiter.record_auth_failure(&rl_key);
        return Err(AppError::unauthorized("invalid email or password"));
    }

    state.rate_limiter.clear_key(&rl_key);
    let device_id = Uuid::new_v4();
    let refresh_token = random_token_b64url(32);
    let refresh_hash = sha256_vec(refresh_token.as_bytes());

    state
        .store
        .create_device(CreateDeviceParams {
            device_id,
            user_id: user.id,
            device_name: req.device_name,
            device_os: normalize_os(&req.device_os),
            app_version: req.app_version,
            device_pub_key: dev_pub,
            refresh_token_hash: refresh_hash,
        })
        .await?;

    let key_bundle = state.store.get_key_bundle(user.id).await?;
    let access_token = issue_jwt(
        &state.config.jwt_secret,
        user.id,
        device_id,
        state.config.access_token_ttl_secs,
    );

    if let Ok(scopes) = state.store.list_scopes_for_user(user.id).await
        && let Some(first) = scopes.first()
    {
        let _ = state
            .store
            .append_security_audit(SecurityAuditInput {
                org_id: None,
                scope_id: Some(first.id),
                actor_user: Some(user.id),
                actor_dev: Some(device_id),
                action: "login".into(),
                target_id: Some(device_id.to_string()),
                client_ip: Some(ip),
                meta_json: serde_json::json!({}),
            })
            .await;
    }

    Ok(Json(LoginResponse {
        user_id: user.id,
        email: user.email,
        display_name: user.display_name,
        device_id,
        access_token,
        refresh_token,
        expires_in_secs: state.config.access_token_ttl_secs,
        key_bundle,
    }))
}

async fn auth_refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let old_hash = sha256_vec(req.refresh_token.as_bytes());
    let new_refresh = random_token_b64url(32);
    let new_hash = sha256_vec(new_refresh.as_bytes());
    let Some((user_id, device_id)) = state.store.rotate_refresh_token(&old_hash, &new_hash).await? else {
        return Err(AppError::unauthorized("invalid or revoked refresh token"));
    };
    let access_token = issue_jwt(
        &state.config.jwt_secret,
        user_id,
        device_id,
        state.config.access_token_ttl_secs,
    );
    Ok(Json(serde_json::json!({
        "access_token": access_token,
        "refresh_token": new_refresh,
        "expires_in_secs": state.config.access_token_ttl_secs,
    })))
}

async fn get_key_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<KeyBundleDto>> {
    let auth = authenticate(&state, &headers, None).await?;
    Ok(Json(state.store.get_key_bundle(auth.user_id).await?))
}

async fn put_key_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateKeyBundleRequest>,
) -> AppResult<Json<KeyBundleDto>> {
    let auth = authenticate(&state, &headers, None).await?;
    let root = decode_b64(&req.encrypted_root_bundle_b64, "encrypted_root_bundle_b64")?;
    let rec = req
        .recovery_bundle_b64
        .as_deref()
        .map(|s| decode_b64(s, "recovery_bundle_b64"))
        .transpose()?;
    let new_auth = match req.new_auth_key_b64.as_deref() {
        Some(b64) => {
            let ak = decode_b64(b64, "new_auth_key_b64")?;
            let salt = random_bytes_16().to_vec();
            let verifier = hash_server_verifier(&ak, &salt, state.config.fast_kdf_for_tests);
            Some((verifier, salt))
        }
        None => None,
    };
    let new_kdf = match (req.new_client_kdf_salt_b64.as_deref(), req.new_client_kdf_params) {
        (Some(s), Some(p)) => {
            p.validate()
                .map_err(|e| AppError::bad_request(e.to_string()))?;
            Some((decode_b64(s, "new_client_kdf_salt_b64")?, p))
        }
        _ => None,
    };
    let updated = state
        .store
        .update_key_bundle(auth.user_id, root, rec, new_auth, new_kdf)
        .await?;
    Ok(Json(updated))
}

#[derive(Deserialize)]
struct LookupUserQuery {
    email: String,
}

async fn lookup_user_public(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LookupUserQuery>,
) -> AppResult<Json<UserPublicIdentityDto>> {
    let _auth = authenticate(&state, &headers, None).await?;
    let user = state
        .store
        .find_user_public_by_email(&q.email)
        .await?
        .ok_or_else(|| AppError::not_found("user not found"))?;
    Ok(Json(user))
}

async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DeviceInfo>>> {
    let auth = authenticate(&state, &headers, None).await?;
    Ok(Json(
        state.store.list_devices(auth.user_id, auth.device_id).await?,
    ))
}

async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<Uuid>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    if !state.store.revoke_device(auth.user_id, device_id).await? {
        return Err(AppError::not_found("active device not found"));
    }
    state.events.publish(BusMessage {
        scope_id: None,
        target_user_id: Some(auth.user_id),
        event: WsServerEvent::DeviceRevoked { device_id },
    });
    if let Ok(scopes) = state.store.list_scopes_for_user(auth.user_id).await
        && let Some(first) = scopes.first()
    {
        let _ = state
            .store
            .append_security_audit(SecurityAuditInput {
                org_id: None,
                scope_id: Some(first.id),
                actor_user: Some(auth.user_id),
                actor_dev: Some(auth.device_id),
                action: "revoke_device".into(),
                target_id: Some(device_id.to_string()),
                client_ip: Some(auth.client_ip),
                meta_json: serde_json::json!({}),
            })
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// Organizations & Multi-User Scopes
// =========================================================================

async fn create_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOrgRequest>,
) -> AppResult<(StatusCode, Json<OrgInfo>)> {
    let auth = authenticate(&state, &headers, None).await?;
    let name = req.name.trim().to_owned();
    if name.is_empty() {
        return Err(AppError::bad_request("organization name required"));
    }
    let quota = req.storage_quota_bytes.unwrap_or(10 * 1024 * 1024 * 1024);
    let org = state
        .store
        .create_org(
            auth.user_id,
            name,
            req.allow_public_share,
            req.allow_ai_exclude_share,
            quota,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(org)))
}

async fn list_orgs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<OrgInfo>>> {
    let auth = authenticate(&state, &headers, None).await?;
    Ok(Json(state.store.list_orgs(auth.user_id).await?))
}

async fn update_org_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<Uuid>,
    Json(req): Json<UpdateOrgPolicyRequest>,
) -> AppResult<Json<OrgInfo>> {
    let auth = authenticate(&state, &headers, None).await?;
    let updated = state
        .store
        .update_org_policy(org_id, auth.user_id, req)
        .await?;
    Ok(Json(updated))
}

async fn create_scope(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateScopeRequest>,
) -> AppResult<(StatusCode, Json<ScopeInfo>)> {
    let auth = authenticate(&state, &headers, None).await?;
    let name_ct = decode_b64(&req.name_ciphertext_b64, "name_ciphertext_b64")?;
    let scope = state
        .store
        .create_scope(
            req.scope_id,
            req.org_id,
            auth.user_id,
            req.kind,
            name_ct,
            req.initial_grants,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(scope)))
}

async fn list_scopes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<ScopeInfo>>> {
    let auth = authenticate(&state, &headers, None).await?;
    Ok(Json(state.store.list_scopes_for_user(auth.user_id).await?))
}

async fn get_scope_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
) -> AppResult<Json<Vec<ScopeKeyGrantDto>>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    Ok(Json(
        state.store.get_scope_key_grants(scope_id, auth.user_id).await?,
    ))
}

async fn add_scope_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<ScopeMemberRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_admin() {
        return Err(AppError::forbidden("scope owner/admin required"));
    }
    state
        .store
        .add_scope_member(scope_id, auth.user_id, req.user_id, req.role, req.key_grants)
        .await?;
    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(scope_id),
            actor_user: Some(auth.user_id),
            actor_dev: Some(auth.device_id),
            action: "scope_member_add".into(),
            target_id: Some(req.user_id.to_string()),
            client_ip: Some(auth.client_ip),
            meta_json: serde_json::json!({ "role": req.role.as_str() }),
        })
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_scope_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<RotateKeyRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_admin() {
        return Err(AppError::forbidden("scope owner/admin required"));
    }
    let revoked_count = req.revoke_user_ids.len();
    let new_epoch = state
        .store
        .rotate_scope_key(
            scope_id,
            auth.user_id,
            req.new_epoch,
            req.revoke_user_ids,
            req.new_grants,
        )
        .await?;
    state.events.publish(BusMessage {
        scope_id: Some(scope_id),
        target_user_id: None,
        event: WsServerEvent::KeyRotated {
            scope_id,
            new_epoch,
        },
    });
    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(scope_id),
            actor_user: Some(auth.user_id),
            actor_dev: Some(auth.device_id),
            action: "scope_key_rotated".into(),
            target_id: Some(format!("epoch:{new_epoch}")),
            client_ip: Some(auth.client_ip),
            meta_json: serde_json::json!({ "revoked_members": revoked_count }),
        })
        .await;
    Ok(Json(serde_json::json!({ "current_epoch": new_epoch })))
}

// =========================================================================
// Sync Ledger (Changes & Push) + Real-time WS & SSE
// =========================================================================

#[derive(Deserialize)]
struct ChangesQuery {
    #[serde(default)]
    since_seq: i64,
    #[serde(default = "default_changes_limit")]
    limit: usize,
}

fn default_changes_limit() -> usize {
    200
}

async fn get_scope_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Query(q): Query<ChangesQuery>,
) -> AppResult<Json<ChangesResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    let (current_epoch, head_seq, has_more, changes) = state
        .store
        .get_changes(scope_id, q.since_seq, q.limit)
        .await?;
    Ok(Json(ChangesResponse {
        scope_id,
        current_epoch,
        head_seq,
        has_more,
        changes,
    }))
}

async fn push_scope_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<PushRequest>,
) -> AppResult<Json<PushResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role is read-only"));
    }

    let idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    state.metrics.push_requests.fetch_add(1, Ordering::Relaxed);
    let res = state
        .store
        .push_batch(PushParams {
            scope_id,
            user_id: auth.user_id,
            device_id: auth.device_id,
            key_epoch: req.key_epoch,
            confirm_challenge: req.confirm_challenge,
            idempotency_key: idem,
            items: req.items,
        })
        .await;

    match res {
        Ok(resp) => {
            state
                .metrics
                .push_accepted_items
                .fetch_add(resp.accepted.len() as u64, Ordering::Relaxed);
            state
                .metrics
                .push_conflicts
                .fetch_add(resp.conflicts.len() as u64, Ordering::Relaxed);
            if !resp.accepted.is_empty() {
                state.events.publish(BusMessage {
                    scope_id: Some(scope_id),
                    target_user_id: None,
                    event: WsServerEvent::ScopeUpdated {
                        scope_id,
                        head_seq: resp.head_seq,
                        origin_device_id: auth.device_id,
                    },
                });
            }
            Ok(Json(resp))
        }
        Err(err) => {
            if err.status == StatusCode::PRECONDITION_REQUIRED {
                state
                    .metrics
                    .bulk_delete_blocks
                    .fetch_add(1, Ordering::Relaxed);
                let _ = state
                    .store
                    .append_security_audit(SecurityAuditInput {
                        org_id: None,
                        scope_id: Some(scope_id),
                        actor_user: Some(auth.user_id),
                        actor_dev: Some(auth.device_id),
                        action: "bulk_delete_blocked".into(),
                        target_id: None,
                        client_ip: Some(auth.client_ip),
                        meta_json: err.details.clone().unwrap_or_else(|| serde_json::json!({})),
                    })
                    .await;
            }
            Err(err)
        }
    }
}

#[derive(Deserialize)]
struct StreamAuthQuery {
    token: Option<String>,
}

async fn ws_events(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StreamAuthQuery>,
) -> AppResult<Response> {
    let auth = authenticate(&state, &headers, q.token.as_deref()).await?;
    let scopes: HashSet<Uuid> = state
        .store
        .list_scopes_for_user(auth.user_id)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect();
    Ok(ws.on_upgrade(move |socket| handle_ws_socket(socket, state, auth, scopes)))
}

async fn handle_ws_socket(
    mut socket: WebSocket,
    state: AppState,
    auth: AuthContext,
    allowed_scopes: HashSet<Uuid>,
) {
    let mut rx = state.events.subscribe();
    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(25));
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                let ev = WsServerEvent::Heartbeat { server_time: Utc::now() };
                if let Ok(text) = serde_json::to_string(&ev)
                    && socket.send(WsMessage::Text(text.into())).await.is_err()
                {
                    break;
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(WsMessage::Ping(p))) => {
                        if socket.send(WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            msg = rx.recv() => {
                let Ok(bus_msg) = msg else { continue };
                if !event_visible_to(&bus_msg, &auth, &allowed_scopes) {
                    continue;
                }
                if let Ok(text) = serde_json::to_string(&bus_msg.event)
                    && socket.send(WsMessage::Text(text.into())).await.is_err()
                {
                    break;
                }
                if matches!(bus_msg.event, WsServerEvent::DeviceRevoked { device_id } if device_id == auth.device_id) {
                    break;
                }
            }
        }
    }
}

async fn sse_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StreamAuthQuery>,
) -> AppResult<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>> {
    let auth = authenticate(&state, &headers, q.token.as_deref()).await?;
    let allowed_scopes: HashSet<Uuid> = state
        .store
        .list_scopes_for_user(auth.user_id)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect();
    let rx = state.events.subscribe();

    let stream = async_stream_sse(rx.resubscribe(), auth, allowed_scopes);
    drop(rx);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

fn async_stream_sse(
    rx: tokio::sync::broadcast::Receiver<BusMessage>,
    auth: AuthContext,
    allowed_scopes: HashSet<Uuid>,
) -> impl futures_util::Stream<Item = Result<SseEvent, Infallible>> {
    futures_util::stream::unfold(rx, move |mut rx| {
        let auth = auth.clone();
        let allowed_scopes = allowed_scopes.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(msg) => {
                        if !event_visible_to(&msg, &auth, &allowed_scopes) {
                            continue;
                        }
                        if let Ok(json) = serde_json::to_string(&msg.event) {
                            return Some((Ok(SseEvent::default().data(json)), rx));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    })
}

fn event_visible_to(
    msg: &BusMessage,
    auth: &AuthContext,
    allowed_scopes: &HashSet<Uuid>,
) -> bool {
    if let Some(target_u) = msg.target_user_id {
        return target_u == auth.user_id;
    }
    if let Some(sid) = msg.scope_id {
        return allowed_scopes.contains(&sid);
    }
    true
}

// =========================================================================
// CAS Blob Storage + Local Signed Pre-signed IO Endpoints
// =========================================================================

async fn blobs_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<BlobCheckRequest>,
) -> AppResult<Json<BlobCheckResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    let missing = state.store.check_blobs(scope_id, &req.chunk_ids).await?;
    Ok(Json(BlobCheckResponse { missing }))
}

async fn blobs_presign_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<BlobPresignUploadRequest>,
) -> AppResult<Json<BlobPresignUploadResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role is read-only"));
    }
    if req.size_bytes <= 0 || req.size_bytes > 16 * 1024 * 1024 {
        return Err(AppError::bad_request("blob chunk size must be within (0, 16 MiB]"));
    }
    let sha = decode_hex_32(&req.cipher_sha256_hex, "cipher_sha256_hex")?;
    let pending = state
        .store
        .register_pending_blob(scope_id, &req.chunk_id, req.size_bytes, &sha)
        .await?;
    if pending.already_exists {
        return Ok(Json(BlobPresignUploadResponse {
            chunk_id: req.chunk_id,
            upload_url: String::new(),
            expires_in_secs: 0,
            already_exists: true,
        }));
    }
    let upload_url = state.blobs.presign_put(
        &pending.storage_key,
        req.size_bytes as u64,
        state.config.presign_ttl_secs,
        None,
    )?;
    Ok(Json(BlobPresignUploadResponse {
        chunk_id: req.chunk_id,
        upload_url,
        expires_in_secs: state.config.presign_ttl_secs,
        already_exists: false,
    }))
}

async fn blobs_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<BlobCommitRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role is read-only"));
    }
    let sha = decode_hex_32(&req.cipher_sha256_hex, "cipher_sha256_hex")?;
    let storage_key = format!("scopes/{scope_id}/blobs/{}", req.chunk_id);
    state
        .blobs
        .verify_exists_and_digest(&storage_key, req.size_bytes, &sha)
        .await?;
    state.store.commit_blob(scope_id, &req.chunk_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn blobs_presign_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<BlobPresignDownloadRequest>,
) -> AppResult<Json<BlobPresignDownloadResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    let records = state.store.get_blobs(scope_id, &req.chunk_ids).await?;
    let mut downloads = Vec::with_capacity(records.len());
    for rec in records {
        let url = state
            .blobs
            .presign_get(&rec.storage_key, state.config.presign_ttl_secs)?;
        downloads.push(BlobDownloadEntry {
            chunk_id: rec.chunk_id,
            download_url: url,
            cipher_sha256_hex: hex::encode(rec.cipher_sha256),
            size_bytes: rec.size_bytes,
        });
    }
    Ok(Json(BlobPresignDownloadResponse {
        downloads,
        expires_in_secs: state.config.presign_ttl_secs,
    }))
}

async fn local_blob_put(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    body: Bytes,
) -> AppResult<StatusCode> {
    let Some(local) = state.blobs.as_local() else {
        return Err(AppError::not_found("local blob endpoint disabled in S3 mode"));
    };
    let tok = local.verify_token(&token, SignedOp::Put)?;
    if tok.max_bytes > 0 && body.len() as u64 > tok.max_bytes {
        return Err(AppError::quota_exceeded(body.len() as i64, tok.max_bytes as i64));
    }
    local.write_bytes(&tok.key, &body).await?;
    Ok(StatusCode::OK)
}

async fn local_blob_get(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> AppResult<impl IntoResponse> {
    let Some(local) = state.blobs.as_local() else {
        return Err(AppError::not_found("local blob endpoint disabled in S3 mode"));
    };
    let tok = local.verify_token(&token, SignedOp::Get)?;
    let bytes = local.read_bytes(&tok.key).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store, private"),
        ],
        bytes,
    ))
}

// =========================================================================
// Retention Policy, Trash & Revision History
// =========================================================================

async fn get_retention_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
) -> AppResult<Json<RetentionPolicyDto>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    Ok(Json(state.store.get_retention_policy(scope_id).await?))
}

async fn put_retention_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(mut req): Json<RetentionPolicyDto>,
) -> AppResult<Json<RetentionPolicyDto>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_admin() {
        return Err(AppError::forbidden("scope owner/admin required"));
    }
    req.scope_id = scope_id;
    Ok(Json(state.store.update_retention_policy(req).await?))
}

#[derive(Deserialize)]
struct LimitQuery {
    #[serde(default = "default_changes_limit")]
    limit: usize,
}

async fn list_trash(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Query(q): Query<LimitQuery>,
) -> AppResult<Json<Vec<TrashItemDto>>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    Ok(Json(state.store.list_trash(scope_id, q.limit).await?))
}

async fn list_revisions(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((scope_id, ns, item_id)): AxumPath<(Uuid, String, String)>,
) -> AppResult<Json<Vec<RevisionSummaryDto>>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    Ok(Json(
        state.store.list_revisions(scope_id, &ns, &item_id).await?,
    ))
}

async fn get_revision_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((scope_id, ns, item_id, rev)): AxumPath<(Uuid, String, String, i64)>,
) -> AppResult<Json<RevisionDetailDto>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    Ok(Json(
        state
            .store
            .get_revision_detail(scope_id, &ns, &item_id, rev)
            .await?,
    ))
}

async fn restore_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((scope_id, ns, item_id)): AxumPath<(Uuid, String, String)>,
    Json(req): Json<RestoreItemRequest>,
) -> AppResult<Json<atelier_sync_proto::ChangeRecord>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role is read-only"));
    }
    let rec = state
        .store
        .restore_item(scope_id, &ns, &item_id, req.target_rev, auth.user_id, auth.device_id)
        .await?;
    state.events.publish(BusMessage {
        scope_id: Some(scope_id),
        target_user_id: None,
        event: WsServerEvent::ScopeUpdated {
            scope_id,
            head_seq: rec.seq,
            origin_device_id: auth.device_id,
        },
    });
    Ok(Json(rec))
}

async fn pin_revision(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((scope_id, ns, item_id, rev)): AxumPath<(Uuid, String, String, i64)>,
    Json(req): Json<PinRevisionRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role is read-only"));
    }
    state
        .store
        .pin_revision(scope_id, &ns, &item_id, rev, req.pinned)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// =========================================================================
// L3 Append-Only Audit Segments & Security Audit
// =========================================================================

async fn audit_presign(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Json(req): Json<AuditPresignRequest>,
) -> AppResult<Json<AuditPresignResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role cannot upload audit segments"));
    }
    let prev_hash = decode_hex_32(&req.prev_hash_hex, "prev_hash_hex")?;
    let seg_hash = decode_hex_32(&req.segment_hash_hex, "segment_hash_hex")?;
    let dev_sig_vec = decode_b64(&req.device_sig_b64, "device_sig_b64")?;
    let dev_sig: [u8; 64] = dev_sig_vec
        .clone()
        .try_into()
        .map_err(|_| AppError::bad_request("device_sig must be 64 bytes"))?;
    let dev_pub_vec = state
        .store
        .get_device_pub_key(auth.user_id, auth.device_id)
        .await?;
    let dev_pub: [u8; 32] = dev_pub_vec
        .try_into()
        .map_err(|_| AppError::internal("stored device pubkey invalid length"))?;

    // Verify device Ed25519 signature over `segment_id || prev_hash || segment_hash`.
    let mut signed_msg = Vec::with_capacity(16 + 32 + 32);
    signed_msg.extend_from_slice(req.segment_id.as_bytes());
    signed_msg.extend_from_slice(&prev_hash);
    signed_msg.extend_from_slice(&seg_hash);
    UserIdentityMaterial::verify_signature(&dev_pub, &signed_msg, &dev_sig)
        .map_err(|_| AppError::bad_request("audit segment device signature invalid"))?;

    let policy = state.store.get_retention_policy(scope_id).await?;
    let retain_until = Utc::now() + Duration::days(policy.audit_retain_days as i64);
    let storage_key = format!(
        "audit/{scope_id}/{}/{}.seg",
        req.segment_type.as_str(),
        req.segment_id
    );

    state
        .store
        .register_audit_segment(StoredAuditSegmentInput {
            id: req.segment_id,
            scope_id,
            segment_type: req.segment_type,
            key_epoch: req.key_epoch,
            time_from: req.time_from,
            time_to: req.time_to,
            entry_count: req.entry_count,
            prev_hash: prev_hash.to_vec(),
            segment_hash: seg_hash.to_vec(),
            device_sig: dev_sig_vec,
            storage_key: storage_key.clone(),
            size_bytes: req.size_bytes,
            retain_until,
            uploaded_by: auth.user_id,
            uploaded_dev: auth.device_id,
        })
        .await?;

    let upload_url = state.blobs.presign_put(
        &storage_key,
        req.size_bytes.max(1) as u64,
        state.config.presign_ttl_secs,
        Some(retain_until),
    )?;
    Ok(Json(AuditPresignResponse {
        segment_id: req.segment_id,
        upload_url,
        retain_until,
        expires_in_secs: state.config.presign_ttl_secs,
    }))
}

async fn audit_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((scope_id, segment_id)): AxumPath<(Uuid, Uuid)>,
) -> AppResult<Json<AuditSegmentMeta>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role cannot commit audit segments"));
    }
    let meta = state.store.commit_audit_segment(scope_id, segment_id).await?;
    Ok(Json(meta))
}

#[derive(Deserialize)]
struct AuditListQuery {
    #[serde(rename = "type")]
    segment_type: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

async fn audit_list_segments(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Query(q): Query<AuditListQuery>,
) -> AppResult<Json<Vec<AuditSegmentMeta>>> {
    let auth = authenticate(&state, &headers, None).await?;
    if state.store.get_scope_role(scope_id, auth.user_id).await?.is_none() {
        return Err(AppError::forbidden("not a member of this scope"));
    }
    let stype = q
        .segment_type
        .as_deref()
        .map(|s| AuditSegmentType::parse(s).ok_or_else(|| AppError::bad_request("invalid audit type")))
        .transpose()?;
    let items = state
        .store
        .list_audit_segments(scope_id, stype, q.from, q.to)
        .await?;
    let mut out = Vec::with_capacity(items.len());
    for (mut meta, skey) in items {
        meta.download_url = Some(
            state
                .blobs
                .presign_get(&skey, state.config.presign_ttl_secs)?,
        );
        out.push(meta);
    }
    Ok(Json(out))
}

async fn list_security_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(scope_id): AxumPath<Uuid>,
    Query(q): Query<LimitQuery>,
) -> AppResult<Json<Vec<SecurityAuditLogDto>>> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_admin() {
        return Err(AppError::forbidden("scope owner/admin required for security audit"));
    }
    Ok(Json(state.store.list_security_audit(scope_id, q.limit).await?))
}

// =========================================================================
// Zero-Knowledge Shares (Public Fragment + Internal X25519)
// =========================================================================

async fn create_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateShareRequest>,
) -> AppResult<(StatusCode, Json<CreateShareResponse>)> {
    let auth = authenticate(&state, &headers, None).await?;
    let role = state
        .store
        .get_scope_role(req.scope_id, auth.user_id)
        .await?
        .ok_or_else(|| AppError::forbidden("not a member of this scope"))?;
    if !role.can_write() {
        return Err(AppError::forbidden("viewer role cannot create shares"));
    }

    // Enforce organization sharing policy & `ai_exclude` privacy guard.
    let (allow_public_share, allow_ai_exclude_share) =
        state.store.get_scope_share_policy(req.scope_id).await?;
    if req.mode != ShareMode::Internal && !allow_public_share {
        return Err(AppError::share_policy_denied(
            "organization policy prohibits public share links",
        ));
    }
    if req.source_ai_exclude && !allow_ai_exclude_share {
        return Err(AppError::share_policy_denied(
            "organization policy prohibits sharing ai_exclude documents",
        ));
    }

    if req.share_id.len() < 12
        || req.share_id.len() > 64
        || !req
            .share_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::bad_request("invalid share_id format"));
    }

    let manifest = decode_b64(&req.encrypted_manifest_b64, "encrypted_manifest_b64")?;
    let mut total_bytes = manifest.len() as i64;
    let mut blob_keys = Vec::with_capacity(req.assets.len());
    let mut asset_uploads = Vec::with_capacity(req.assets.len());

    for asset in &req.assets {
        if asset.blob_key.contains("..") || asset.blob_key.contains('/') {
            return Err(AppError::bad_request("invalid share asset blob_key"));
        }
        let storage_key = format!("shares/{}/{}", req.share_id, asset.blob_key);
        let url = state.blobs.presign_put(
            &storage_key,
            asset.size_bytes.max(1) as u64,
            state.config.presign_ttl_secs,
            None,
        )?;
        total_bytes += asset.size_bytes.max(0);
        blob_keys.push(storage_key);
        asset_uploads.push(ShareAssetUploadUrl {
            blob_key: asset.blob_key.clone(),
            upload_url: url,
        });
    }

    let (access_code_salt, access_code_verifier) = match (
        req.access_code_salt_b64.as_deref(),
        req.access_code_proof_b64.as_deref(),
    ) {
        (Some(salt_b64), Some(proof_b64)) => {
            let salt = decode_b64(salt_b64, "access_code_salt_b64")?;
            let proof = decode_b64(proof_b64, "access_code_proof_b64")?;
            let verifier =
                hash_server_verifier(&proof, &salt, state.config.fast_kdf_for_tests);
            (Some(salt), Some(verifier))
        }
        (None, None) => (None, None),
        _ => {
            return Err(AppError::bad_request(
                "access_code_salt_b64 and access_code_proof_b64 must be provided together",
            ));
        }
    };

    let expires_at = req
        .expires_in_secs
        .map(|s| Utc::now() + Duration::seconds(s.min(10 * 365 * 86400) as i64));

    state
        .store
        .create_share(CreateShareParams {
            share_id: req.share_id.clone(),
            scope_id: req.scope_id,
            creator_user_id: auth.user_id,
            mode: req.mode,
            encrypted_manifest: manifest,
            blob_keys,
            total_bytes,
            access_code_salt,
            access_code_verifier,
            access_code_params: req.access_code_params,
            max_views: req.max_views,
            expires_at,
            allow_download: req.allow_download,
            internal_grants: req.internal_grants,
        })
        .await?;

    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(req.scope_id),
            actor_user: Some(auth.user_id),
            actor_dev: Some(auth.device_id),
            action: "share_create".into(),
            target_id: Some(req.share_id.clone()),
            client_ip: Some(auth.client_ip),
            meta_json: serde_json::json!({
                "mode": req.mode.as_str(),
                "max_views": req.max_views,
                "source_ai_exclude": req.source_ai_exclude,
            }),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateShareResponse {
            share_id: req.share_id,
            mode: req.mode,
            expires_at,
            asset_uploads,
        }),
    ))
}

async fn commit_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    state.store.commit_share(&share_id, auth.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_shares(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<ShareSummaryDto>>> {
    let auth = authenticate(&state, &headers, None).await?;
    Ok(Json(state.store.list_shares(auth.user_id).await?))
}

async fn update_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    Json(req): Json<UpdateShareRequest>,
) -> AppResult<Json<CreateShareResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    let manifest = decode_b64(&req.encrypted_manifest_b64, "encrypted_manifest_b64")?;
    let mut total_bytes = manifest.len() as i64;
    let mut blob_keys = Vec::with_capacity(req.assets.len());
    let mut asset_uploads = Vec::with_capacity(req.assets.len());
    for asset in &req.assets {
        if asset.blob_key.contains("..") || asset.blob_key.contains('/') {
            return Err(AppError::bad_request("invalid share asset blob_key"));
        }
        let storage_key = format!("shares/{share_id}/{}", asset.blob_key);
        let url = state.blobs.presign_put(
            &storage_key,
            asset.size_bytes.max(1) as u64,
            state.config.presign_ttl_secs,
            None,
        )?;
        total_bytes += asset.size_bytes.max(0);
        blob_keys.push(storage_key);
        asset_uploads.push(ShareAssetUploadUrl {
            blob_key: asset.blob_key.clone(),
            upload_url: url,
        });
    }
    let next_exp = req.expires_in_secs.map(|opt| {
        opt.map(|secs| Utc::now() + Duration::seconds(secs.min(10 * 365 * 86400) as i64))
    });
    let updated = state
        .store
        .update_share(
            &share_id,
            auth.user_id,
            manifest,
            blob_keys,
            total_bytes,
            req.max_views,
            next_exp,
        )
        .await?;
    Ok(Json(CreateShareResponse {
        share_id: updated.id,
        mode: updated.mode,
        expires_at: updated.expires_at,
        asset_uploads,
    }))
}

async fn revoke_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers, None).await?;
    let blob_keys = state.store.revoke_share(&share_id, auth.user_id).await?;
    for key in blob_keys {
        let _ = state.blobs.delete_object(&key).await;
    }
    state.events.publish(BusMessage {
        scope_id: None,
        target_user_id: Some(auth.user_id),
        event: WsServerEvent::ShareRevoked {
            share_id: share_id.clone(),
        },
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn public_share_meta(
    State(state): State<AppState>,
    AxumPath(share_id): AxumPath<String>,
) -> AppResult<impl IntoResponse> {
    let Some(row) = state.store.get_public_share_row(&share_id).await? else {
        return Err(AppError::share_gone());
    };
    let expired = row.expires_at.is_some_and(|e| e <= Utc::now());
    let exhausted = row.max_views.is_some_and(|m| row.view_count >= m);
    if !row.committed
        || row.mode == ShareMode::Internal
        || row.revoked_at.is_some()
        || expired
        || exhausted
    {
        return Err(AppError::share_gone());
    }
    let remaining_views = row.max_views.map(|m| (m - row.view_count).max(0));
    let body = PublicShareMetaResponse {
        share_id: row.id,
        mode: row.mode,
        requires_access_code: row.access_code_verifier.is_some(),
        access_code_salt_b64: row.access_code_salt.as_ref().map(|s| B64.encode(s)),
        access_code_params: row.access_code_params,
        allow_download: row.allow_download,
        expires_at: row.expires_at,
        remaining_views,
    };
    Ok((
        [
            (header::CACHE_CONTROL, "no-store, private"),
            (HeaderName::from_static("x-robots-tag"), "noindex, nofollow, noarchive"),
        ],
        Json(body),
    ))
}

async fn public_share_fetch(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    Json(req): Json<PublicShareFetchRequest>,
) -> AppResult<impl IntoResponse> {
    let ip = extract_client_ip(&headers);
    let rl_key = format!("share:{share_id}:{ip}");
    if let Err(retry) = state.rate_limiter.check_locked(&rl_key) {
        state.metrics.share_rate_limits.fetch_add(1, Ordering::Relaxed);
        return Err(AppError::rate_limited(retry));
    }

    let Some(meta_row) = state.store.get_public_share_row(&share_id).await? else {
        return Err(AppError::share_gone());
    };
    if !meta_row.committed
        || meta_row.mode == ShareMode::Internal
        || meta_row.revoked_at.is_some()
        || meta_row.expires_at.is_some_and(|e| e <= Utc::now())
        || meta_row.max_views.is_some_and(|m| meta_row.view_count >= m)
    {
        return Err(AppError::share_gone());
    }

    // Verify access code BEFORE consuming a view count.
    if let (Some(salt), Some(expected_verifier)) = (
        meta_row.access_code_salt.as_deref(),
        meta_row.access_code_verifier.as_deref(),
    ) {
        let proof_ok = req
            .access_code_proof_b64
            .as_deref()
            .and_then(|s| B64.decode(s).ok())
            .is_some_and(|proof| {
                verify_server_verifier(
                    &proof,
                    salt,
                    expected_verifier,
                    state.config.fast_kdf_for_tests,
                )
            });
        if !proof_ok {
            let (locked, should_suspend) = state.rate_limiter.record_share_failure(&share_id, &ip);
            if should_suspend {
                let _ = state.store.auto_suspend_share(&share_id).await;
            }
            if locked {
                state.metrics.share_rate_limits.fetch_add(1, Ordering::Relaxed);
                return Err(AppError::rate_limited(15 * 60));
            }
            return Err(AppError::unauthorized("invalid share access code"));
        }
    }

    // Single atomic SQL statement prevents burn-after-read concurrent over-read races.
    let Some(consumed) = state.store.atomic_consume_public_share(&share_id).await? else {
        return Err(AppError::share_gone());
    };
    state.metrics.share_fetches.fetch_add(1, Ordering::Relaxed);

    let mut asset_downloads = Vec::with_capacity(consumed.blob_keys.len());
    for skey in &consumed.blob_keys {
        let blob_key = skey.rsplit('/').next().unwrap_or(skey).to_owned();
        let url = state
            .blobs
            .presign_get(skey, state.config.presign_ttl_secs)?;
        asset_downloads.push(ShareAssetDownloadUrl {
            blob_key,
            download_url: url,
        });
    }

    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(consumed.scope_id),
            actor_user: None,
            actor_dev: None,
            action: "share_public_view".into(),
            target_id: Some(consumed.id.clone()),
            client_ip: Some(ip),
            meta_json: serde_json::json!({ "view_count": consumed.view_count }),
        })
        .await;

    Ok((
        [
            (header::CACHE_CONTROL, "no-store, private"),
            (HeaderName::from_static("x-robots-tag"), "noindex, nofollow, noarchive"),
        ],
        Json(PublicShareFetchResponse {
            share_id: consumed.id,
            encrypted_manifest_b64: B64.encode(consumed.encrypted_manifest),
            asset_downloads,
            allow_download: consumed.allow_download,
            view_count: consumed.view_count,
            max_views: consumed.max_views,
            expires_at: consumed.expires_at,
        }),
    ))
}

async fn fetch_internal_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> AppResult<Json<InternalShareFetchResponse>> {
    let auth = authenticate(&state, &headers, None).await?;
    let Some(fetched) = state
        .store
        .fetch_internal_share(&share_id, auth.user_id)
        .await?
    else {
        return Err(AppError::share_gone());
    };

    let mut asset_downloads = Vec::with_capacity(fetched.share.blob_keys.len());
    for skey in &fetched.share.blob_keys {
        let blob_key = skey.rsplit('/').next().unwrap_or(skey).to_owned();
        let url = state
            .blobs
            .presign_get(skey, state.config.presign_ttl_secs)?;
        asset_downloads.push(ShareAssetDownloadUrl {
            blob_key,
            download_url: url,
        });
    }

    let _ = state
        .store
        .append_security_audit(SecurityAuditInput {
            org_id: None,
            scope_id: Some(fetched.share.scope_id),
            actor_user: Some(auth.user_id),
            actor_dev: Some(auth.device_id),
            action: "share_internal_view".into(),
            target_id: Some(fetched.share.id.clone()),
            client_ip: Some(auth.client_ip),
            meta_json: serde_json::json!({ "view_count": fetched.share.view_count }),
        })
        .await;

    Ok(Json(InternalShareFetchResponse {
        share_id: fetched.share.id,
        creator_user_id: fetched.share.creator_user_id,
        creator_sign_pub_key_b64: B64.encode(fetched.creator_sign_pub_key),
        ephemeral_pub_b64: B64.encode(fetched.ephemeral_pub),
        wrapped_key_b64: B64.encode(fetched.wrapped_key),
        grant_sig_b64: B64.encode(fetched.grant_sig),
        encrypted_manifest_b64: B64.encode(fetched.share.encrypted_manifest),
        asset_downloads,
        allow_download: fetched.share.allow_download,
        expires_at: fetched.share.expires_at,
    }))
}

// =========================================================================
// Embedded Zero-Knowledge Static Web Viewer (/s/{share_id})
// =========================================================================

fn apply_viewer_security_headers(headers: &mut HeaderMap, content_type: &'static str, s3_origin: Option<&str>) {
    let connect_src = match s3_origin {
        Some(origin) => format!("'self' {origin}"),
        None => "'self'".into(),
    };
    let csp = format!(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob:; connect-src {connect_src}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'")),
    );
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

fn s3_connect_origin(cfg: &ServerConfig) -> Option<String> {
    match &cfg.object_store {
        crate::config::ObjectStoreConfig::Local { .. } => None,
        crate::config::ObjectStoreConfig::S3 { endpoint, .. } => {
            reqwest::Url::parse(endpoint).ok().map(|u| {
                let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                format!("{}://{}{port}", u.scheme(), u.host_str().unwrap_or(""))
            })
        }
    }
}

async fn serve_viewer_index(
    State(state): State<AppState>,
    AxumPath(_share_id): AxumPath<String>,
) -> Response {
    let Some(file) = ViewerAssets::get("index.html") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    let origin = s3_connect_origin(&state.config);
    apply_viewer_security_headers(
        resp.headers_mut(),
        "text/html; charset=utf-8",
        origin.as_deref(),
    );
    resp
}

async fn serve_viewer_asset(
    State(state): State<AppState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(file) = ViewerAssets::get(clean) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ct = if clean.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if clean.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    let origin = s3_connect_origin(&state.config);
    apply_viewer_security_headers(resp.headers_mut(), ct, origin.as_deref());
    resp
}

fn normalize_os(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("mac") || lower.contains("darwin") {
        "macos".into()
    } else if lower.contains("win") {
        "windows".into()
    } else {
        "linux".into()
    }
}
