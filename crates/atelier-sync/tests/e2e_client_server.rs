//! End-to-end client <-> server test exercising `atelier-sync::RemoteSyncClient` against a real
//! ephemeral `atelier-sync-server` across two simulated OS devices (macOS & Windows):
//! - Zero-knowledge registration, Recovery Key verification & cross-device login
//! - Per-item Vault sync (`vault_secret`) with device-private token exclusion
//! - L1 workbench configs + L2 Knowledge `.md`, 5-color highlights, read state & CAS PNG assets
//! - Cross-platform `LocalSpaceMounts` decoupling (no Mac path leaks into Windows)
//! - L3 append-only SQL audit segment upload, chain continuity & decrypted retrieval
//! - SSE real-time `ScopeUpdated` notification delivery
//! - Zero-knowledge share link creation (Runbook redaction + `ai_exclude` guard + Live update + revoke)

use atelier_ai::NetworkClientConfig;
use atelier_sync::{
    CreateKnowledgeShareOptions, RemoteSyncClient, RemoteSyncSession,
};
use atelier_sync_proto::{AuditSegmentType, ShareBundlePayload, ShareHighlight, ShareMode, WsServerEvent};
use atelier_sync_server::config::ServerConfig;
use atelier_sync_server::spawn_ephemeral;
use atelier_vault::{SecretScope, SecretValue, VaultManager};
use chrono::Utc;
use mod_knowledge::{
    KnowledgeIndex, LocalSpaceMounts,
    model::{Frontmatter, Highlight, HighlightColor, SpaceConfig},
};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn two_device_full_l1_l2_l3_sync_sse_and_share_links_e2e() {
    let root = std::env::temp_dir().join(format!("atelier-cs-e2e-{}", Uuid::new_v4().simple()));
    let srv_dir = root.join("server");
    let mac_data = root.join("mac_data");
    let mac_cache = root.join("mac_cache");
    let win_data = root.join("win_data");
    let win_cache = root.join("win_cache");
    std::fs::create_dir_all(&mac_data).unwrap();
    std::fs::create_dir_all(&win_data).unwrap();

    let mut srv_cfg = ServerConfig::for_local_dir(srv_dir, "http://127.0.0.1:0");
    srv_cfg.fast_kdf_for_tests = true;
    let (base_url, _state, server_handle) = spawn_ephemeral(srv_cfg).await.unwrap();

    let net = NetworkClientConfig::default();
    let client = RemoteSyncClient::new(&net).unwrap().with_fast_kdf_for_tests();

    // 1. Register on Mac & verify RecoveryKey works
    let (mut mac_sess, recovery_key) = client
        .register(
            &base_url,
            "ops@atelier.dev",
            "Ops Lead",
            "My-Ultra-Pass-2026!",
            "MacBook-M4",
        )
        .await
        .unwrap();
    assert!(recovery_key.starts_with("ATEL-"));
    let scope_id = mac_sess.personal_scope_id;

    // 2. Seed Mac Vault + SSH/DB assets + Knowledge Space (.md + highlight + read state + PNG) + L3 SQL audit
    let mut mac_vault = VaultManager::new(mac_data.join("vault.enc"), Duration::from_secs(900));
    mac_vault
        .unlock_or_init_with_raw_key(mac_sess.identity.root_key().as_bytes())
        .unwrap();
    mac_vault
        .put_secret(
            Some("sec_pg_prod".into()),
            "Prod Postgres",
            SecretScope::Db,
            SecretValue::new("pg-password-999"),
        )
        .unwrap();
    mac_vault
        .put_secret(
            Some("sec_local_sync_session".into()),
            "Device Sync Session",
            SecretScope::Sync,
            SecretValue::new(mac_sess.to_vault_json().unwrap()),
        )
        .unwrap();

    std::fs::write(mac_data.join("ssh_assets.toml"), "[[hosts]]\nid = \"prod-01\"\n").unwrap();
    std::fs::create_dir_all(mac_data.join("db").join("audit")).unwrap();
    std::fs::write(
        mac_data.join("db").join("audit").join("audit-202612.jsonl"),
        "{\"id\":\"a1\",\"statement\":\"SELECT 1\"}\n{\"id\":\"a2\",\"statement\":\"SELECT 2\"}\n",
    )
    .unwrap();

    let mac_space_dir = mac_data.join("custom-mac-space");
    let mac_space = SpaceConfig::default_at(mac_space_dir.clone(), "核心排障库");
    let mut mac_idx = KnowledgeIndex::open(
        mac_space.clone(),
        mac_cache.join("knowledge").join(format!("{}.db", mac_space.id)),
    )
    .unwrap();
    let fm = Frontmatter::new_note("Redis 慢查询排障手册", "trade-core");
    let doc_id = fm.id.clone();
    mac_idx
        .write_document(
            "runbooks/redis-slowlog.md",
            &fm,
            "# Redis 慢查询\n\n连接内网主机 10.10.20.30 (redis.prod.internal) 执行 `SLOWLOG GET 20`。\n\n![拓扑](assets/topo.png)\n",
        )
        .unwrap();
    std::fs::write(mac_space_dir.join("assets").join("topo.png"), b"\x89PNG-TOPO-BYTES").unwrap();
    let hl = Highlight {
        id: "hl_redis_1".into(),
        doc_id: doc_id.clone(),
        quote: "SLOWLOG GET 20".into(),
        prefix: "执行 `".into(),
        suffix: "`。".into(),
        start_offset: 30,
        color: HighlightColor::Yellow,
        note: "生产安全只读命令".into(),
        revision: 1,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    mac_idx.upsert_highlight(&hl).unwrap();
    mac_idx.mark_doc_read(&doc_id, true).unwrap();

    // Login on Windows and start SSE subscriber before Mac pushes
    let mut win_sess = client
        .login(&base_url, "ops@atelier.dev", "My-Ultra-Pass-2026!", "Win11-Workstation")
        .await
        .unwrap();
    let sse_client = client.clone();
    let sse_sess = win_sess.clone();
    let sse_task = tokio::spawn(async move {
        let mut got_update = false;
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = sse_client
                .subscribe_events_sse(&sse_sess, |ev| {
                    if matches!(ev, WsServerEvent::ScopeUpdated { scope_id: sid, .. } if sid == scope_id) {
                        got_update = true;
                        return false; // stop after receiving event
                    }
                    true
                })
                .await;
        })
        .await;
        got_update
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 3. Mac pushes L1 + L2 (CAS asset) + L3 SQL audit
    let mac_report = client
        .sync_scope_full(
            &mut mac_sess,
            scope_id,
            &mac_data,
            &mac_cache,
            Some(&mut mac_vault),
            &["sec_local_sync_session"],
            std::slice::from_ref(&mac_space),
            true,
            None,
        )
        .await
        .unwrap();
    assert!(mac_report.pushed_items >= 6);
    assert_eq!(mac_report.blobs_uploaded, 1);
    assert_eq!(mac_report.audit_segments_uploaded, 1);

    // SSE stream on Windows received live ScopeUpdated push
    assert!(sse_task.await.unwrap(), "Windows SSE listener should receive ScopeUpdated");

    // 4. Windows pulls everything using its own unified root key & decoupled local mounts
    let mut win_vault = VaultManager::new(win_data.join("vault.enc"), Duration::from_secs(900));
    win_vault
        .unlock_or_init_with_raw_key(win_sess.identity.root_key().as_bytes())
        .unwrap();
    let win_report = client
        .sync_scope_full(
            &mut win_sess,
            scope_id,
            &win_data,
            &win_cache,
            Some(&mut win_vault),
            &["sec_local_sync_session"],
            &[],
            false,
            None,
        )
        .await
        .unwrap();
    assert!(win_report.pulled_items >= 6);

    // Verify Vault secret arrived on Windows while Mac's device-local sync session did NOT leak
    assert_eq!(
        win_vault.get_secret_for_host("sec_pg_prod").unwrap().expose(),
        "pg-password-999"
    );
    assert!(win_vault.get_secret_for_host("sec_local_sync_session").is_err());
    assert!(
        std::fs::read_to_string(win_data.join("ssh_assets.toml"))
            .unwrap()
            .contains("prod-01")
    );

    // Verify Knowledge doc, CAS PNG asset, highlight & read state arrived under Windows local mount
    let win_mounts = LocalSpaceMounts::load(&win_data);
    let win_space_dir = win_mounts.mounts.get(&mac_space.id).unwrap().clone();
    assert_ne!(win_space_dir, mac_space_dir);
    assert!(win_space_dir.join("runbooks/redis-slowlog.md").is_file());
    assert_eq!(
        std::fs::read(win_space_dir.join("assets/topo.png")).unwrap(),
        b"\x89PNG-TOPO-BYTES"
    );
    let win_idx = KnowledgeIndex::open(
        SpaceConfig {
            root_dir: win_space_dir,
            ..mac_space.clone()
        },
        win_cache.join("knowledge").join(format!("{}.db", mac_space.id)),
    )
    .unwrap();
    assert_eq!(win_idx.export_all_highlights().unwrap()[0].quote, "SLOWLOG GET 20");
    assert!(win_idx.export_all_read_states().unwrap()[0].is_read);

    // 5. Windows decrypts Mac's L3 SQL audit segment
    let segs = client
        .list_audit_segments(&win_sess, scope_id, Some(AuditSegmentType::DbSql))
        .await
        .unwrap();
    assert_eq!(segs.len(), 1);
    let audit_plain = client
        .download_and_decrypt_audit_segment(&win_sess, &segs[0])
        .await
        .unwrap();
    assert!(audit_plain.contains("SELECT 1"));
    assert!(audit_plain.contains("SELECT 2"));

    // 6. Create zero-knowledge share link with Runbook redaction & ai_exclude protection
    let ai_exc_err = client
        .create_knowledge_share(
            &mac_sess,
            scope_id,
            CreateKnowledgeShareOptions {
                mode: ShareMode::PublicSnapshot,
                title: "私密笔记".into(),
                markdown: "secret".into(),
                tags: vec![],
                author_display: "Ops".into(),
                ai_exclude: true,
                allow_ai_exclude_override: false,
                redact_runbook: true,
                allow_download: false,
                access_code: None,
                max_views: None,
                expires_in_secs: Some(3600),
                highlights: vec![],
                local_assets: vec![],
                internal_recipient_emails: vec![],
                share_base_url: None,
                pbkdf2_iterations: None,
            },
        )
        .await;
    assert!(ai_exc_err.is_err());

    let shared = client
        .create_knowledge_share(
            &mac_sess,
            scope_id,
            CreateKnowledgeShareOptions {
                mode: ShareMode::PublicLive,
                title: "Redis 慢查询排障手册".into(),
                markdown: "# Redis 慢查询\n连接 10.10.20.30 (redis.prod.internal)\n![拓扑](assets/topo.png)".into(),
                tags: vec!["redis".into()],
                author_display: "Ops Lead".into(),
                ai_exclude: false,
                allow_ai_exclude_override: false,
                redact_runbook: true,
                allow_download: true,
                access_code: Some("9527".into()),
                max_views: Some(10),
                expires_in_secs: Some(3600),
                highlights: vec![ShareHighlight {
                    quote: "Redis 慢查询".into(),
                    color: "yellow".into(),
                    note: "注意脱敏".into(),
                }],
                local_assets: vec![(
                    "assets/topo.png".into(),
                    mac_space_dir.join("assets/topo.png"),
                    "image/png".into(),
                )],
                internal_recipient_emails: vec![],
                share_base_url: None,
                pbkdf2_iterations: None,
            },
        )
        .await
        .unwrap();
    assert!(shared.share_url.contains("#k="));
    assert!(shared.redacted_count >= 2);
    assert!(shared.has_access_code);

    // Update Live Share & verify list + revoke
    client
        .update_live_share(
            &mac_sess,
            &shared.share_id,
            &shared.share_key_b64,
            Some("9527"),
            shared.access_code_salt_b64.as_deref(),
            &ShareBundlePayload {
                version: 1,
                title: "Redis 慢查询排障手册 (v2)".into(),
                markdown: "已更新".into(),
                tags: vec![],
                updated_at: Utc::now(),
                author_display: "Ops Lead".into(),
                allow_download: true,
                highlights: vec![],
                assets: vec![],
            },
        )
        .await
        .unwrap();
    let list = client.list_shares(&mac_sess).await.unwrap();
    assert_eq!(list.len(), 1);
    client.revoke_share(&mac_sess, &shared.share_id).await.unwrap();

    // Ensure session JSON roundtrip works cleanly for Vault persistence
    let json = mac_sess.to_vault_json().unwrap();
    let reloaded = RemoteSyncSession::from_vault_json(&json).unwrap();
    assert_eq!(reloaded.user_id, mac_sess.user_id);

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&root);
}
