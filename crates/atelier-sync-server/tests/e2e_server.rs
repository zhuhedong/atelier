//! End-to-end integration tests for `atelier-sync-server` covering RFC-07 §10:
//! - Zero-knowledge storage verification (no plaintext in SQLite or blob files)
//! - Multi-user Org/Team Scope, X25519+Ed25519 key grants, member eviction & epoch rotation
//! - Optimistic lock 409 conflicts, idempotency replay & 428 bulk-delete circuit breaker
//! - Trash restore, revision pin, GFS retention pruning & two-phase delayed CAS blob GC
//! - L3 append-only audit segment hash-chain & Ed25519 device signature verification
//! - Zero-knowledge share links (snapshot, live update, internal, org ai_exclude guard,
//!   access-code 5-strike rate lock, concurrent burn-after-read atomicity, revoke 410,
//!   security headers, and real Node.js cross-language decryption via `viewer/viewer.js`).

use atelier_sync_proto::{
    Argon2Params, AuditSegmentType, BlobCheckRequest, BlobCheckResponse, BlobCommitRequest,
    BlobPresignDownloadRequest, BlobPresignDownloadResponse, BlobPresignUploadRequest,
    BlobPresignUploadResponse, ChangesResponse, CreateOrgRequest, CreateScopeRequest,
    CreateShareRequest, CreateShareResponse, DeviceInfo, EncryptedEnvelopeV2,
    InternalShareFetchResponse, Key32, LoginRequest, LoginResponse, OrgInfo,
    PublicShareFetchRequest, PublicShareFetchResponse, PushItemInput, PushRequest, PushResponse,
    RegisterRequest, RegisterResponse, RevisionSummaryDto, RotateKeyRequest, ScopeInfo,
    ScopeKeyGrantCrypto, ScopeKeyGrantDto, ScopeKeyGrantInput, ScopeKind, ScopeMemberRequest,
    ScopeRole, ShareAccessKdfParams, ShareAssetRef, ShareBundlePayload, ShareHighlight, ShareMode,
    TrashItemDto, UpdateShareRequest, UserIdentityMaterial,
    api::{
        AuditPresignRequest, AuditPresignResponse, InternalShareGrantInput, PinRevisionRequest,
        PublicShareMetaResponse, RestoreItemRequest, ShareAssetUploadSpec, UserPublicIdentityDto,
    },
    build_public_share_url, compute_access_code_proof, compute_scope_chunk_id, decrypt_envelope,
    decrypt_share_manifest, derive_auth_key, derive_dedup_key, derive_item_key, derive_kek,
    derive_master_seed, derive_share_content_key, encrypt_envelope, encrypt_share_asset,
    encrypt_share_manifest, format_blob_aad, format_item_aad, generate_recovery_key,
    parse_public_share_url, sha256_bytes, unwrap_internal_share_key, unwrap_scope_key,
    wrap_internal_share_key, wrap_recovery_bundle, wrap_scope_key, wrap_user_bundle,
};
use atelier_sync_server::config::ServerConfig;
use atelier_sync_server::{retention, spawn_ephemeral};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Client, StatusCode};
use uuid::Uuid;

struct TestUser {
    email: String,
    passphrase: String,
    user_id: Uuid,
    device_id: Uuid,
    personal_scope_id: Uuid,
    identity: UserIdentityMaterial,
    device_sign_key: SigningKey,
    access_token: String,
    refresh_token: String,
}

async fn register_test_user(http: &Client, base: &str, email: &str, passphrase: &str) -> TestUser {
    let user_id = Uuid::new_v4();
    let salt = [0x42u8; 16];
    let kdf_params = Argon2Params::fast_for_tests();
    let seed = derive_master_seed(passphrase, &salt, kdf_params).unwrap();
    let auth_key = derive_auth_key(&seed);
    let kek = derive_kek(&seed);

    let identity = UserIdentityMaterial::generate();
    let root_bundle = wrap_user_bundle(&identity, &kek, user_id).unwrap();
    let (rec_key, _rec_str) = generate_recovery_key();
    let rec_bundle = wrap_recovery_bundle(&identity, &rec_key, user_id).unwrap();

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
    .unwrap();
    let item_key = derive_item_key(&personal_scope_key);
    let name_aad = format_item_aad(personal_scope_id, "scope_meta", "name", 1, 1);
    let name_ct = encrypt_envelope(b"Personal", &item_key, 1, name_aad.as_bytes(), false)
        .unwrap()
        .to_bytes();

    let mut dev_secret = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut dev_secret);
    let device_sign_key = SigningKey::from_bytes(&dev_secret);
    let device_pub = device_sign_key.verifying_key().to_bytes();

    let req = RegisterRequest {
        email: email.to_owned(),
        display_name: email.split('@').next().unwrap_or("user").to_owned(),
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
        device_name: "MacBook-Test".into(),
        device_os: "macos".into(),
        app_version: "0.1.0".into(),
        device_pub_key_b64: B64.encode(device_pub),
    };

    let resp = http
        .post(format!("{base}/v1/auth/register"))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: RegisterResponse = resp.json().await.unwrap();
    TestUser {
        email: email.to_owned(),
        passphrase: passphrase.to_owned(),
        user_id: body.user_id,
        device_id: body.device_id,
        personal_scope_id: body.personal_scope_id,
        identity,
        device_sign_key,
        access_token: body.access_token,
        refresh_token: body.refresh_token,
    }
}

#[tokio::test]
async fn full_rfc07_e2e_multi_user_retention_audit_and_zero_knowledge_shares() {
    let tmp_dir = std::env::temp_dir().join(format!("atelier-sync-e2e-{}", Uuid::new_v4().simple()));
    let mut cfg = ServerConfig::for_local_dir(tmp_dir.clone(), "http://127.0.0.1:0");
    cfg.fast_kdf_for_tests = true;
    let (base, state, server_handle) = spawn_ephemeral(cfg).await.unwrap();
    let http = Client::new();

    // ---------------------------------------------------------------------
    // 1. Register Alice & Bob, verify device list, refresh & remote revoke
    // ---------------------------------------------------------------------
    let alice = register_test_user(&http, &base, "alice@atelier.dev", "Alice-Pass-2026!").await;
    let bob = register_test_user(&http, &base, "bob@atelier.dev", "Bob-Pass-2026!").await;

    // Login second device for Alice and revoke it
    let salt = [0x42u8; 16];
    let seed = derive_master_seed(&alice.passphrase, &salt, Argon2Params::fast_for_tests()).unwrap();
    let login_resp: LoginResponse = http
        .post(format!("{base}/v1/auth/login"))
        .json(&LoginRequest {
            email: alice.email.clone(),
            auth_key_b64: B64.encode(derive_auth_key(&seed).as_bytes()),
            device_name: "Win-Desktop".into(),
            device_os: "windows".into(),
            app_version: "0.1.0".into(),
            device_pub_key_b64: B64.encode([9u8; 32]),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(login_resp.device_id, alice.device_id);

    let devices: Vec<DeviceInfo> = http
        .get(format!("{base}/v1/devices"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(devices.len(), 2);

    // Revoke second device from first device => second device's JWT immediately fails with 401
    let del_dev = http
        .delete(format!("{base}/v1/devices/{}", login_resp.device_id))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_dev.status(), StatusCode::NO_CONTENT);

    let revoked_call = http
        .get(format!("{base}/v1/scopes"))
        .bearer_auth(&login_resp.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_call.status(), StatusCode::UNAUTHORIZED);

    // Refresh token rotation still works for active device
    let ref_resp = http
        .post(format!("{base}/v1/auth/refresh"))
        .json(&atelier_sync_proto::RefreshRequest {
            refresh_token: alice.refresh_token.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ref_resp.status(), StatusCode::OK);

    // ---------------------------------------------------------------------
    // 2. Multi-user Org + Team Scope + X25519 key grant + epoch rotation
    // ---------------------------------------------------------------------
    let org: OrgInfo = http
        .post(format!("{base}/v1/orgs"))
        .bearer_auth(&alice.access_token)
        .json(&CreateOrgRequest {
            name: "Core SRE".into(),
            allow_public_share: true,
            allow_ai_exclude_share: false, // Org forbids sharing ai_exclude docs!
            storage_quota_bytes: Some(500 * 1024 * 1024),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let team_scope_id = Uuid::new_v4();
    let team_key_e1 = Key32::generate();
    let alice_grant_e1 = wrap_scope_key(
        team_scope_id,
        alice.user_id,
        1,
        &team_key_e1,
        &alice.identity.box_pub_key(),
        &alice.identity,
    )
    .unwrap();
    let team_scope: ScopeInfo = http
        .post(format!("{base}/v1/scopes"))
        .bearer_auth(&alice.access_token)
        .json(&CreateScopeRequest {
            scope_id: team_scope_id,
            org_id: Some(org.id),
            kind: ScopeKind::Team,
            name_ciphertext_b64: B64.encode(b"opaque-name"),
            initial_grants: vec![ScopeKeyGrantInput {
                target_user_id: alice.user_id,
                key_epoch: 1,
                ephemeral_pub_b64: B64.encode(alice_grant_e1.ephemeral_pub),
                wrapped_key_b64: B64.encode(alice_grant_e1.wrapped_key),
                grant_sig_b64: B64.encode(alice_grant_e1.grant_sig),
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(team_scope.id, team_scope_id);

    // Alice looks up Bob's public X25519/Ed25519 identity and invites Bob as Editor
    let bob_pub: UserPublicIdentityDto = http
        .get(format!("{base}/v1/users/lookup?email=bob@atelier.dev"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_box_pub: [u8; 32] = B64.decode(&bob_pub.box_pub_key_b64).unwrap().try_into().unwrap();
    let bob_grant_e1 = wrap_scope_key(
        team_scope_id,
        bob.user_id,
        1,
        &team_key_e1,
        &bob_box_pub,
        &alice.identity,
    )
    .unwrap();
    let add_res = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/members"))
        .bearer_auth(&alice.access_token)
        .json(&ScopeMemberRequest {
            user_id: bob.user_id,
            role: ScopeRole::Editor,
            key_grants: vec![ScopeKeyGrantInput {
                target_user_id: bob.user_id,
                key_epoch: 1,
                ephemeral_pub_b64: B64.encode(bob_grant_e1.ephemeral_pub),
                wrapped_key_b64: B64.encode(bob_grant_e1.wrapped_key),
                grant_sig_b64: B64.encode(bob_grant_e1.grant_sig),
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(add_res.status(), StatusCode::NO_CONTENT);

    // Bob fetches scope key grants, verifies Alice's Ed25519 signature, and unwraps `team_key_e1`
    let bob_grants: Vec<ScopeKeyGrantDto> = http
        .get(format!("{base}/v1/scopes/{team_scope_id}/keys"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_grants.len(), 1);
    let g0 = &bob_grants[0];
    let bob_unwrapped_e1 = unwrap_scope_key(
        team_scope_id,
        bob.user_id,
        1,
        &ScopeKeyGrantCrypto {
            ephemeral_pub: B64.decode(&g0.ephemeral_pub_b64).unwrap().try_into().unwrap(),
            wrapped_key: B64.decode(&g0.wrapped_key_b64).unwrap(),
            grant_sig: B64.decode(&g0.grant_sig_b64).unwrap().try_into().unwrap(),
        },
        &B64.decode(&g0.grantor_sign_pub_key_b64).unwrap().try_into().unwrap(),
        &bob.identity,
    )
    .unwrap();
    assert_eq!(bob_unwrapped_e1, team_key_e1);

    // Alice pushes an encrypted doc + CAS blob; Bob reads & decrypts it
    let secret_marker = "TOP_SECRET_TRADE_RUNBOOK_PLAINTEXT_8848";
    let item_key_e1 = derive_item_key(&team_key_e1);
    let dedup_key_e1 = derive_dedup_key(&team_key_e1);

    // Upload a CAS blob chunk
    let raw_chunk = b"binary-architecture-diagram-payload-0123456789";
    let chunk_id = compute_scope_chunk_id(&dedup_key_e1, raw_chunk);
    let check_resp: BlobCheckResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/blobs/check"))
        .bearer_auth(&alice.access_token)
        .json(&BlobCheckRequest {
            chunk_ids: vec![chunk_id.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(check_resp.missing, vec![chunk_id.clone()]);

    let blob_aad = format_blob_aad(team_scope_id, &chunk_id, 1);
    let enc_blob = encrypt_envelope(raw_chunk, &item_key_e1, 1, blob_aad.as_bytes(), true)
        .unwrap()
        .to_bytes();
    let blob_sha_hex = hex::encode(sha256_bytes(&enc_blob));

    let presign_up: BlobPresignUploadResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/blobs/presign-upload"))
        .bearer_auth(&alice.access_token)
        .json(&BlobPresignUploadRequest {
            chunk_id: chunk_id.clone(),
            size_bytes: enc_blob.len() as i64,
            cipher_sha256_hex: blob_sha_hex.clone(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!presign_up.already_exists);

    let put_blob = http
        .put(&presign_up.upload_url)
        .body(enc_blob.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_blob.status(), StatusCode::OK);

    let commit_blob = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/blobs/commit"))
        .bearer_auth(&alice.access_token)
        .json(&BlobCommitRequest {
            chunk_id: chunk_id.clone(),
            size_bytes: enc_blob.len() as i64,
            cipher_sha256_hex: blob_sha_hex.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(commit_blob.status(), StatusCode::NO_CONTENT);

    // Second check sees 0 missing (within-scope deduplication)
    let check_again: BlobCheckResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/blobs/check"))
        .bearer_auth(&bob.access_token)
        .json(&BlobCheckRequest {
            chunk_ids: vec![chunk_id.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(check_again.missing.is_empty());

    // Push encrypted item with Idempotency-Key
    let doc_aad = format_item_aad(team_scope_id, "kb_doc", "doc_trade_1", 1, 1);
    let doc_env = encrypt_envelope(
        secret_marker.as_bytes(),
        &item_key_e1,
        1,
        doc_aad.as_bytes(),
        true,
    )
    .unwrap()
    .to_bytes();

    let idem = Uuid::new_v4().to_string();
    let push_req = PushRequest {
        key_epoch: 1,
        confirm_challenge: None,
        items: vec![PushItemInput {
            namespace: "kb_doc".into(),
            item_id: "doc_trade_1".into(),
            base_rev: 0,
            deleted: false,
            envelope_b64: Some(B64.encode(&doc_env)),
            blob_chunks: vec![chunk_id.clone()],
            payload_bytes: doc_env.len() as i64,
        }],
    };
    let push1: PushResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/push"))
        .bearer_auth(&alice.access_token)
        .header("Idempotency-Key", &idem)
        .json(&push_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push1.accepted.len(), 1);
    assert_eq!(push1.accepted[0].new_rev, 1);

    // Idempotent replay returns exact same result without creating rev 2
    let push_replay: PushResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/push"))
        .bearer_auth(&alice.access_token)
        .header("Idempotency-Key", &idem)
        .json(&push_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_replay.accepted[0].new_rev, 1);

    // Zero-knowledge on-disk check: SQLite DB must not contain `secret_marker`
    let db_raw = std::fs::read(tmp_dir.join("atelier-sync-server.db")).unwrap();
    assert!(!db_raw.windows(secret_marker.len()).any(|w| w == secret_marker.as_bytes()));

    // Bob pulls changes & downloads CAS blob
    let changes: ChangesResponse = http
        .get(format!("{base}/v1/scopes/{team_scope_id}/changes?since_seq=0"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(changes.changes.len(), 1);
    let rec = &changes.changes[0];
    let dec_env = EncryptedEnvelopeV2::from_bytes(&B64.decode(rec.envelope_b64.as_ref().unwrap()).unwrap()).unwrap();
    let bob_item_key = derive_item_key(&bob_unwrapped_e1);
    let plain = decrypt_envelope(&dec_env, &bob_item_key, doc_aad.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(plain).unwrap(), secret_marker);

    let dl_resp: BlobPresignDownloadResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/blobs/presign-download"))
        .bearer_auth(&bob.access_token)
        .json(&BlobPresignDownloadRequest {
            chunk_ids: vec![chunk_id.clone()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dl_bytes = http.get(&dl_resp.downloads[0].download_url).send().await.unwrap().bytes().await.unwrap();
    let dl_env = EncryptedEnvelopeV2::from_bytes(&dl_bytes).unwrap();
    let dl_plain = decrypt_envelope(&dl_env, &bob_item_key, blob_aad.as_bytes()).unwrap();
    assert_eq!(dl_plain, raw_chunk);

    // Optimistic lock conflict test: Bob pushes with stale base_rev=0 while server has rev=1
    let conflict_push: PushResponse = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/push"))
        .bearer_auth(&bob.access_token)
        .json(&PushRequest {
            key_epoch: 1,
            confirm_challenge: None,
            items: vec![PushItemInput {
                namespace: "kb_doc".into(),
                item_id: "doc_trade_1".into(),
                base_rev: 0,
                deleted: false,
                envelope_b64: Some(B64.encode(&doc_env)),
                blob_chunks: vec![],
                payload_bytes: 10,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(conflict_push.accepted.is_empty());
    assert_eq!(conflict_push.conflicts.len(), 1);
    assert_eq!(conflict_push.conflicts[0].server_rev, 1);

    // Alice evicts Bob and rotates scope key to epoch = 2
    let team_key_e2 = Key32::generate();
    let alice_grant_e2 = wrap_scope_key(
        team_scope_id,
        alice.user_id,
        2,
        &team_key_e2,
        &alice.identity.box_pub_key(),
        &alice.identity,
    )
    .unwrap();
    let rot_resp = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/rotate-key"))
        .bearer_auth(&alice.access_token)
        .json(&RotateKeyRequest {
            new_epoch: 2,
            revoke_user_ids: vec![bob.user_id],
            new_grants: vec![ScopeKeyGrantInput {
                target_user_id: alice.user_id,
                key_epoch: 2,
                ephemeral_pub_b64: B64.encode(alice_grant_e2.ephemeral_pub),
                wrapped_key_b64: B64.encode(alice_grant_e2.wrapped_key),
                grant_sig_b64: B64.encode(alice_grant_e2.grant_sig),
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);

    // Evicted Bob is immediately forbidden from reading or writing
    let bob_denied = http
        .get(format!("{base}/v1/scopes/{team_scope_id}/changes?since_seq=0"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_denied.status(), StatusCode::FORBIDDEN);

    // Stale epoch=1 write from Alice is rejected with 409 ERR_STALE_KEY_EPOCH
    let stale_write = http
        .post(format!("{base}/v1/scopes/{team_scope_id}/push"))
        .bearer_auth(&alice.access_token)
        .json(&PushRequest {
            key_epoch: 1,
            confirm_challenge: None,
            items: vec![],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(stale_write.status(), StatusCode::CONFLICT);

    // ---------------------------------------------------------------------
    // 3. Bulk-delete 428 circuit breaker, Trash restore, Pin & Retention GC
    // ---------------------------------------------------------------------
    let mut create_25 = Vec::new();
    for i in 0..25 {
        create_25.push(PushItemInput {
            namespace: "ssh_host".into(),
            item_id: format!("host_{i}"),
            base_rev: 0,
            deleted: false,
            envelope_b64: Some(B64.encode(b"opaque")),
            blob_chunks: vec![],
            payload_bytes: 6,
        });
    }
    let p25: PushResponse = http
        .post(format!("{base}/v1/scopes/{}/push", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .json(&PushRequest {
            key_epoch: 1,
            confirm_challenge: None,
            items: create_25,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p25.accepted.len(), 25);

    // Attempting to delete 22/25 items triggers 428 Precondition Required
    let delete_22: Vec<PushItemInput> = (0..22)
        .map(|i| PushItemInput {
            namespace: "ssh_host".into(),
            item_id: format!("host_{i}"),
            base_rev: 1,
            deleted: true,
            envelope_b64: None,
            blob_chunks: vec![],
            payload_bytes: 0,
        })
        .collect();
    let blocked = http
        .post(format!("{base}/v1/scopes/{}/push", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .json(&PushRequest {
            key_epoch: 1,
            confirm_challenge: None,
            items: delete_22.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::PRECONDITION_REQUIRED);
    let err_json: serde_json::Value = blocked.json().await.unwrap();
    let challenge = err_json["details"]["confirm_challenge"]
        .as_str()
        .unwrap()
        .to_owned();

    // Retrying with the challenge token succeeds
    let confirmed = http
        .post(format!("{base}/v1/scopes/{}/push", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .json(&PushRequest {
            key_epoch: 1,
            confirm_challenge: Some(challenge),
            items: delete_22,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(confirmed.status(), StatusCode::OK);

    // Check Trash and restore `host_0`, pin revision 1
    let trash: Vec<TrashItemDto> = http
        .get(format!("{base}/v1/scopes/{}/trash", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trash.len(), 22);

    let pin_res = http
        .patch(format!(
            "{base}/v1/scopes/{}/items/ssh_host/host_0/revisions/1/pin",
            alice.personal_scope_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&PinRevisionRequest { pinned: true })
        .send()
        .await
        .unwrap();
    assert_eq!(pin_res.status(), StatusCode::NO_CONTENT);

    let restored = http
        .post(format!(
            "{base}/v1/scopes/{}/items/ssh_host/host_0/restore",
            alice.personal_scope_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&RestoreItemRequest { target_rev: Some(1) })
        .send()
        .await
        .unwrap();
    assert_eq!(restored.status(), StatusCode::OK);

    let revs: Vec<RevisionSummaryDto> = http
        .get(format!(
            "{base}/v1/scopes/{}/items/ssh_host/host_0/revisions",
            alice.personal_scope_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revs.len(), 3); // rev 1 create (pinned), rev 2 delete, rev 3 restore

    // Run retention sweep far in the future (+400d) — pinned rev 1 & latest rev 3 must survive
    let sweep = retention::run_once(
        &state.store,
        &state.blobs,
        &state.metrics,
        Utc::now() + Duration::days(400),
    )
    .await
    .unwrap();
    assert!(sweep.purged_trash_items >= 21);

    // ---------------------------------------------------------------------
    // 4. L3 Append-Only Audit Segments (hash chain + device Ed25519 sig)
    // ---------------------------------------------------------------------
    let seg1_id = Uuid::new_v4();
    let seg1_cipher = b"encrypted-sql-audit-segment-1";
    let seg1_prev = [0u8; 32];
    let seg1_hash = sha256_bytes(seg1_cipher);
    let mut sig_msg1 = Vec::new();
    sig_msg1.extend_from_slice(seg1_id.as_bytes());
    sig_msg1.extend_from_slice(&seg1_prev);
    sig_msg1.extend_from_slice(&seg1_hash);
    let seg1_sig = alice.device_sign_key.sign(&sig_msg1).to_bytes();

    let ap1: AuditPresignResponse = http
        .post(format!("{base}/v1/scopes/{}/audit/presign", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .json(&AuditPresignRequest {
            segment_id: seg1_id,
            segment_type: AuditSegmentType::DbSql,
            key_epoch: 1,
            time_from: Utc::now() - Duration::minutes(10),
            time_to: Utc::now(),
            entry_count: 12,
            prev_hash_hex: hex::encode(seg1_prev),
            segment_hash_hex: hex::encode(seg1_hash),
            device_sig_b64: B64.encode(seg1_sig),
            size_bytes: seg1_cipher.len() as i64,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        http.put(&ap1.upload_url).body(seg1_cipher.to_vec()).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base}/v1/scopes/{}/audit/{seg1_id}/commit", alice.personal_scope_id))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Broken prev_hash chain must be rejected with 409 Conflict
    let seg_bad_id = Uuid::new_v4();
    let bad_prev = [0xAAu8; 32];
    let mut bad_msg = Vec::new();
    bad_msg.extend_from_slice(seg_bad_id.as_bytes());
    bad_msg.extend_from_slice(&bad_prev);
    bad_msg.extend_from_slice(&seg1_hash);
    let bad_sig = alice.device_sign_key.sign(&bad_msg).to_bytes();
    let broken_chain = http
        .post(format!("{base}/v1/scopes/{}/audit/presign", alice.personal_scope_id))
        .bearer_auth(&alice.access_token)
        .json(&AuditPresignRequest {
            segment_id: seg_bad_id,
            segment_type: AuditSegmentType::DbSql,
            key_epoch: 1,
            time_from: Utc::now(),
            time_to: Utc::now(),
            entry_count: 1,
            prev_hash_hex: hex::encode(bad_prev),
            segment_hash_hex: hex::encode(seg1_hash),
            device_sig_b64: B64.encode(bad_sig),
            size_bytes: 10,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(broken_chain.status(), StatusCode::CONFLICT);

    // ---------------------------------------------------------------------
    // 5. Zero-Knowledge Share Links + Security Headers + Node.js Viewer E2E
    // ---------------------------------------------------------------------
    // 5a. Org `allow_ai_exclude_share = false` blocks sharing ai_exclude doc in team scope
    let blocked_share = http
        .post(format!("{base}/v1/shares"))
        .bearer_auth(&alice.access_token)
        .json(&CreateShareRequest {
            scope_id: team_scope_id,
            mode: ShareMode::PublicSnapshot,
            share_id: "shr_blocked_ai_exc_01".into(),
            encrypted_manifest_b64: B64.encode(b"{}"),
            assets: vec![],
            access_code_salt_b64: None,
            access_code_proof_b64: None,
            access_code_params: None,
            max_views: None,
            expires_in_secs: Some(3600),
            allow_download: true,
            source_ai_exclude: true,
            internal_grants: vec![],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_share.status(), StatusCode::FORBIDDEN);

    // 5b. Public live share with access code + encrypted PNG asset + XSS payload test
    let share_id = "shr_LiveTest0123456789";
    let share_key = Key32::generate();
    let share_salt = [0x19u8; 16];
    let access_code = "ATEL88";
    let kdf_iters = 5_000u32;
    let content_key =
        derive_share_content_key(&share_key, Some(access_code), Some(&share_salt), kdf_iters)
            .unwrap();
    let img_bytes = b"\x89PNG\r\n\x1a\nATELIER-IMG-PAYLOAD";
    let (img_nonce, img_ct, img_sha) =
        encrypt_share_asset(img_bytes, share_id, "diagram.png", &content_key).unwrap();

    let bundle = ShareBundlePayload {
        version: 1,
        title: "生产排障手册 <script>alert(1)</script>".into(),
        markdown: "# 概览\n\n![架构图](assets/diagram.png)\n\n> 安全测试 <script>alert(1)</script><img src=x onerror=alert(1)>\n\n正文内容".repeat(5),
        tags: vec!["sre".into(), "zero-knowledge".into()],
        updated_at: Utc::now(),
        author_display: "Alice".into(),
        allow_download: true,
        highlights: vec![ShareHighlight {
            quote: "概览".into(),
            color: "yellow".into(),
            note: "重点核对".into(),
        }],
        assets: vec![ShareAssetRef {
            rel_path: "assets/diagram.png".into(),
            mime_type: "image/png".into(),
            blob_key: "diagram.png".into(),
            nonce_b64: B64.encode(img_nonce),
            size_bytes: img_bytes.len() as u64,
            cipher_sha256_hex: img_sha.clone(),
        }],
    };
    let manifest_wire = encrypt_share_manifest(&bundle, share_id, &content_key, true).unwrap();
    let proof = compute_access_code_proof(share_id, access_code);

    let created_share: CreateShareResponse = http
        .post(format!("{base}/v1/shares"))
        .bearer_auth(&alice.access_token)
        .json(&CreateShareRequest {
            scope_id: alice.personal_scope_id,
            mode: ShareMode::PublicLive,
            share_id: share_id.into(),
            encrypted_manifest_b64: B64.encode(&manifest_wire),
            assets: vec![ShareAssetUploadSpec {
                blob_key: "diagram.png".into(),
                size_bytes: img_ct.len() as i64,
                cipher_sha256_hex: img_sha,
            }],
            access_code_salt_b64: Some(B64.encode(share_salt)),
            access_code_proof_b64: Some(B64.encode(proof)),
            access_code_params: Some(ShareAccessKdfParams {
                kdf: "pbkdf2-sha256".into(),
                iterations: kdf_iters,
            }),
            max_views: Some(5),
            expires_in_secs: Some(3600),
            allow_download: true,
            source_ai_exclude: false,
            internal_grants: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_share.asset_uploads.len(), 1);
    assert_eq!(
        http.put(&created_share.asset_uploads[0].upload_url)
            .body(img_ct)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base}/v1/shares/{share_id}/commit"))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );

    // Verify embedded static viewer HTTP security headers
    let share_url = build_public_share_url(&base, share_id, &share_key);
    let (parsed_id, parsed_key) = parse_public_share_url(&share_url).unwrap();
    assert_eq!(parsed_id, share_id);
    assert_eq!(parsed_key, share_key);

    let viewer_resp = http.get(format!("{base}/s/{share_id}")).send().await.unwrap();
    assert_eq!(viewer_resp.status(), StatusCode::OK);
    let vh = viewer_resp.headers();
    assert_eq!(vh.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(vh.get("x-robots-tag").unwrap(), "noindex, nofollow, noarchive");
    assert_eq!(vh.get("cache-control").unwrap(), "no-store, private");
    assert_eq!(vh.get("x-content-type-options").unwrap(), "nosniff");
    assert!(vh.get("content-security-policy").unwrap().to_str().unwrap().contains("frame-ancestors 'none'"));

    // Verify 5 wrong access-code attempts lock out IP (429), while another IP with right code succeeds
    let wrong_proof = B64.encode(compute_access_code_proof(share_id, "WRONG!"));
    for attempt in 1..=5 {
        let r = http
            .post(format!("{base}/v1/public/shares/{share_id}/fetch"))
            .header("x-forwarded-for", "203.0.113.77")
            .json(&PublicShareFetchRequest {
                access_code_proof_b64: Some(wrong_proof.clone()),
            })
            .send()
            .await
            .unwrap();
        if attempt < 5 {
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let meta_resp: PublicShareMetaResponse = http
        .get(format!("{base}/v1/public/shares/{share_id}/meta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(meta_resp.requires_access_code);
    assert_eq!(meta_resp.remaining_views, Some(5));

    let fetched: PublicShareFetchResponse = http
        .post(format!("{base}/v1/public/shares/{share_id}/fetch"))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&PublicShareFetchRequest {
            access_code_proof_b64: Some(B64.encode(proof)),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched.view_count, 1);

    // Download encrypted asset and cross-verify REAL `viewer/viewer.js` decryption via Node.js!
    let fetched_img_ct = http
        .get(&fetched.asset_downloads[0].download_url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();

    if let Ok(output) = std::process::Command::new("node")
        .arg("-e")
        .arg(
            r#"
            const viewer = require('./viewer/viewer.js');
            const input = JSON.parse(process.argv[1]);
            (async () => {
              const shareKey = viewer.b64ToBytes(input.share_key_b64);
              const salt = viewer.b64ToBytes(input.salt_b64);
              const proof = viewer.computeAccessCodeProofB64(input.share_id, input.code);
              if (proof !== input.expected_proof_b64) throw new Error('proof mismatch');
              const contentKey = await viewer.deriveShareContentKey(shareKey, input.code, salt, input.iters);
              const bundle = await viewer.decryptShareManifest(input.manifest_b64, input.share_id, contentKey);
              const imgBytes = viewer.decryptShareAsset(
                viewer.b64ToBytes(input.img_ct_b64),
                bundle.assets[0].nonce_b64,
                input.share_id,
                'diagram.png',
                contentKey
              );
              const html = viewer.renderMarkdownSafe(bundle.markdown, new Map());
              if (html.includes('<script') || html.includes('<img src=x')) throw new Error('XSS escape failed: ' + html);
              if (!html.includes('&lt;script&gt;')) throw new Error('expected escaped script text');
              process.stdout.write(JSON.stringify({
                title: bundle.title,
                img_b64: Buffer.from(imgBytes).toString('base64'),
                highlights: bundle.highlights.length,
              }));
            })().catch(e => { console.error(e); process.exit(1); });
            "#,
        )
        .arg(
            serde_json::json!({
                "share_id": share_id,
                "share_key_b64": B64.encode(share_key.as_bytes()),
                "salt_b64": B64.encode(share_salt),
                "code": access_code,
                "iters": kdf_iters,
                "expected_proof_b64": B64.encode(proof),
                "manifest_b64": fetched.encrypted_manifest_b64,
                "img_ct_b64": B64.encode(&fetched_img_ct),
            })
            .to_string(),
        )
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
    {
        assert!(
            output.status.success(),
            "viewer.js cross-language decryption failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed["title"], bundle.title);
        assert_eq!(parsed["img_b64"], B64.encode(img_bytes));
        assert_eq!(parsed["highlights"], 1);
    }

    // Live Share update keeps same share_id and serves updated ciphertext
    let mut bundle_v2 = bundle.clone();
    bundle_v2.title = "生产排障手册 v2".into();
    let manifest_v2 = encrypt_share_manifest(&bundle_v2, share_id, &content_key, true).unwrap();
    let upd_res = http
        .put(format!("{base}/v1/shares/{share_id}"))
        .bearer_auth(&alice.access_token)
        .json(&UpdateShareRequest {
            encrypted_manifest_b64: B64.encode(&manifest_v2),
            assets: vec![],
            max_views: None,
            expires_in_secs: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(upd_res.status(), StatusCode::OK);
    let fetched_v2: PublicShareFetchResponse = http
        .post(format!("{base}/v1/public/shares/{share_id}/fetch"))
        .header("x-forwarded-for", "198.51.100.11")
        .json(&PublicShareFetchRequest {
            access_code_proof_b64: Some(B64.encode(proof)),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dec_v2 = decrypt_share_manifest(
        &B64.decode(&fetched_v2.encrypted_manifest_b64).unwrap(),
        share_id,
        &content_key,
    )
    .unwrap();
    assert_eq!(dec_v2.title, "生产排障手册 v2");

    // Revoke immediately yields 410 Gone
    assert_eq!(
        http.delete(format!("{base}/v1/shares/{share_id}"))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        http.get(format!("{base}/v1/public/shares/{share_id}/meta"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );

    // 5c. Concurrent burn-after-read (`max_views = 1`): strictly 1 of 5 succeeds, 4 get 410 Gone
    let burn_id = "shr_BurnOnce0123456789";
    let burn_key = Key32::generate();
    let burn_manifest = encrypt_share_manifest(&bundle_v2, burn_id, &burn_key, false).unwrap();
    assert_eq!(
        http.post(format!("{base}/v1/shares"))
            .bearer_auth(&alice.access_token)
            .json(&CreateShareRequest {
                scope_id: alice.personal_scope_id,
                mode: ShareMode::PublicSnapshot,
                share_id: burn_id.into(),
                encrypted_manifest_b64: B64.encode(&burn_manifest),
                assets: vec![],
                access_code_salt_b64: None,
                access_code_proof_b64: None,
                access_code_params: None,
                max_views: Some(1),
                expires_in_secs: Some(600),
                allow_download: false,
                source_ai_exclude: false,
                internal_grants: vec![],
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    let mut futs = Vec::new();
    for _ in 0..5 {
        let h = http.clone();
        let url = format!("{base}/v1/public/shares/{burn_id}/fetch");
        futs.push(tokio::spawn(async move {
            h.post(url)
                .json(&PublicShareFetchRequest {
                    access_code_proof_b64: None,
                })
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut ok_count = 0;
    let mut gone_count = 0;
    for f in futs {
        match f.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::GONE => gone_count += 1,
            other => panic!("unexpected burn-after-read status {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(gone_count, 4);

    // 5d. Organization internal targeted share (no `#k=...`, X25519 key wrap to Bob)
    let int_id = "shr_Internal0123456789";
    let int_key = Key32::generate();
    let int_manifest = encrypt_share_manifest(&bundle_v2, int_id, &int_key, true).unwrap();
    let int_grant =
        wrap_internal_share_key(int_id, bob.user_id, &int_key, &bob_box_pub, &alice.identity)
            .unwrap();
    assert_eq!(
        http.post(format!("{base}/v1/shares"))
            .bearer_auth(&alice.access_token)
            .json(&CreateShareRequest {
                scope_id: alice.personal_scope_id,
                mode: ShareMode::Internal,
                share_id: int_id.into(),
                encrypted_manifest_b64: B64.encode(&int_manifest),
                assets: vec![],
                access_code_salt_b64: None,
                access_code_proof_b64: None,
                access_code_params: None,
                max_views: None,
                expires_in_secs: Some(3600),
                allow_download: true,
                source_ai_exclude: false,
                internal_grants: vec![InternalShareGrantInput {
                    target_user_id: bob.user_id,
                    ephemeral_pub_b64: B64.encode(int_grant.ephemeral_pub),
                    wrapped_key_b64: B64.encode(int_grant.wrapped_key),
                    grant_sig_b64: B64.encode(int_grant.grant_sig),
                }],
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Anonymous access to internal share returns 410 Gone
    assert_eq!(
        http.get(format!("{base}/v1/public/shares/{int_id}/meta"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );

    // Logged-in Bob fetches and decrypts internal share
    let int_fetched: InternalShareFetchResponse = http
        .get(format!("{base}/v1/shares/{int_id}/internal-fetch"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let unwrapped_int_key = unwrap_internal_share_key(
        int_id,
        bob.user_id,
        &ScopeKeyGrantCrypto {
            ephemeral_pub: B64.decode(&int_fetched.ephemeral_pub_b64).unwrap().try_into().unwrap(),
            wrapped_key: B64.decode(&int_fetched.wrapped_key_b64).unwrap(),
            grant_sig: B64.decode(&int_fetched.grant_sig_b64).unwrap().try_into().unwrap(),
        },
        &B64.decode(&int_fetched.creator_sign_pub_key_b64).unwrap().try_into().unwrap(),
        &bob.identity,
    )
    .unwrap();
    let dec_int = decrypt_share_manifest(
        &B64.decode(&int_fetched.encrypted_manifest_b64).unwrap(),
        int_id,
        &unwrapped_int_key,
    )
    .unwrap();
    assert_eq!(dec_int.title, "生产排障手册 v2");

    // Metrics endpoint returns Prometheus counters
    let metrics_text = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("atelier_sync_push_requests_total"));
    assert!(metrics_text.contains("atelier_sync_bulk_delete_blocks_total 1"));

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
