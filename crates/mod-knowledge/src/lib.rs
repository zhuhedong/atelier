//! RFC-02: `mod-knowledge` — Dynamic Sidecar Knowledge Hub Engine.

pub mod index;
pub mod ingest;
pub mod markdown;
pub mod mcp;
pub mod model;
pub mod rag;

pub use index::{KnowledgeIndex, WorkspaceChangeWatcher};
pub use markdown::{MarkdownChunk, TocHeading, chunk_markdown, extract_toc};
pub use mcp::{KnowledgeMcpConfig, KnowledgeMcpServer, KnowledgeMcpStats, handle_mcp_jsonrpc};
pub use model::{
    DiskSyncReport, GraphEdge, GraphNode, IndexedDocSummary, KnowledgeGraph, LocalSpaceMounts,
    LogicalSpaceMeta, SyncedDocReadState, SyncedItemState,
};
pub use rag::{EmbeddingIndexReport, ask_document_rag, index_space_embeddings};

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, EnvironmentLevel, HOST_API_MAJOR, HOST_API_MINOR,
    HostToModule, ModuleManifest, ModuleToHost, PermissionScope, capabilities,
};
use model::{KnowledgeKind, SpaceConfig};
use std::path::PathBuf;

pub fn knowledge_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-knowledge".into(),
        name: "知识聚合 (Knowledge Hub)".into(),
        version: "0.1.0".into(),
        description: "多 Space Markdown 双链 / 微信·GitHub·RSS 采集 / 5 色划线 / 远程 AI RAG".into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::EDITOR_HIGHLIGHTS | capabilities::GRAPH_SURFACE,
        permissions: vec![
            PermissionScope::KnowledgeDir,
            PermissionScope::NetworkOutbound,
            PermissionScope::RemoteAi,
        ],
    }
}

/// Seeds a welcoming set of real Markdown notes & executable Runbooks when a new Space is empty.
pub fn seed_starter_space(index: &mut KnowledgeIndex) -> Result<()> {
    if !index.list_documents()?.is_empty() {
        return Ok(());
    }
    let mut rb = model::Frontmatter::new_note("Nginx 502 线上排查手册 (Runbook)", "trade-core");
    rb.kind = KnowledgeKind::Runbook;
    rb.tags = vec!["nginx".into(), "502".into(), "ops".into(), "prod".into()];
    rb.target_app = Some("ssh".into());
    rb.target_tags = vec!["prod-web".into()];
    let rb_body = concat!(
        "# Nginx 502 线上排查手册\n\n",
        "关联文档：[[PostgreSQL 锁等待诊断]] · 参考项目：https://github.com/zhuhedong/zhi-stack\n\n",
        "## 1. 快速排查错误日志\n\n",
        "```bash atelier:ssh name=\"查看 Nginx 502 错误日志\" confirm=false\n",
        "tail -n {{lines:100}} /var/log/nginx/error.log | grep -i \"502\"\n",
        "```\n\n",
        "## 2. 排查上游 PostgreSQL 慢事务阻塞\n\n",
        "```sql atelier:db name=\"查超过 N 秒的活跃事务\" confirm=false\n",
        "SELECT pid, now() - query_start AS duration, query\n",
        "FROM pg_stat_activity\n",
        "WHERE state != 'idle' AND now() - query_start > interval '{{seconds:5}} seconds';\n",
        "```\n",
    );
    index.write_document("runbooks/nginx-502-ops.md", &rb, rb_body)?;

    let mut note = model::Frontmatter::new_note("PostgreSQL 锁等待诊断", "trade-core");
    note.tags = vec!["postgres".into(), "db".into(), "锁排查".into()];
    let note_body = concat!(
        "# PostgreSQL 锁等待诊断\n\n",
        "遇到线上接口 RT 飙升时，先结合 [[Nginx 502 线上排查手册 (Runbook)]] 确认是否上游超时，\n",
        "再使用 `pg_blocking_pids(pid)` 定位持锁会话。\n\n",
        "## 核心原则\n",
        "- 生产查询默认开启 Atelier 只读锁\n",
        "- 敏感配置笔记可通过 `ai_exclude: true` 严禁发往远程 AI API\n",
    );
    index.write_document("notes/postgres-locks.md", &note, note_body)?;

    let mut secret_note = model::Frontmatter::new_note("公司内网拓扑与私密记录 (不入 AI)", "trade-core");
    secret_note.ai_exclude = true;
    secret_note.tags = vec!["internal".into(), "4a".into()];
    index.write_document(
        "notes/internal-topology.md",
        &secret_note,
        "# 内网拓扑\n本笔记标记了 `ai_exclude: true`，仅支持本机 FTS5 词法搜索，绝不会发往远程 Embedding 或 LLM。",
    )?;

    Ok(())
}

/// Runs the `mod-knowledge` Sidecar RPC loop over `atelier-ipc`.
pub async fn run_knowledge_sidecar(
    mut reader: LocalIpcReader,
    mut writer: LocalIpcWriter,
    expected_token: String,
) -> Result<()> {
    let first = reader.recv().await?;
    let hs: HostToModule = first.decode_payload()?;
    let data_dir = match hs {
        HostToModule::Handshake {
            session_token,
            data_dir,
            ..
        } if session_token == expected_token => PathBuf::from(data_dir),
        _ => anyhow::bail!("invalid handshake"),
    };

    writer
        .send(&IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: knowledge_manifest(),
        })?)
        .await?;

    let space_dir = data_dir.join("knowledge-default");
    let db_path = data_dir.join("cache").join("knowledge-default.db");
    let mut index = KnowledgeIndex::open(SpaceConfig::default_at(space_dir, "默认个人空间"), db_path)?;
    seed_starter_space(&mut index)?;
    index.scan_space()?;

    // Push Stage-1 catalog entries for all documents & executable snippets
    let mut catalog = Vec::new();
    for (id, rel_path, title, kind, proj, _) in index.list_documents()? {
        catalog.push(CatalogSearchEntry {
            id: id.clone(),
            module_id: "mod-knowledge".into(),
            kind: if kind == KnowledgeKind::Runbook {
                CatalogKind::Runbook
            } else {
                CatalogKind::Knowledge
            },
            title,
            subtitle: rel_path,
            tags: vec![kind.as_str().into()],
            project_id: (!proj.is_empty()).then_some(proj),
            env: EnvironmentLevel::Dev,
            action_route: format!("knowledge/doc/{id}"),
        });
    }
    writer
        .send(&IpcFrame::control(&ModuleToHost::UpsertSearchCatalog {
            items: catalog,
            removed_ids: vec![],
        })?)
        .await?;

    while let Ok(frame) = reader.recv().await {
        if frame.channel != ChannelKind::Control {
            continue;
        }
        let Ok(msg) = frame.decode_payload::<HostToModule>() else {
            continue;
        };
        match msg {
            HostToModule::Heartbeat { seq, sent_at_us } => {
                writer
                    .send(&IpcFrame::control_high_priority(&ModuleToHost::HeartbeatAck {
                        seq,
                        echo_sent_at_us: sent_at_us,
                    })?)
                    .await?;
            }
            HostToModule::SearchQuery {
                req_id,
                query,
                limit,
            } => {
                let items = index
                    .search_lexical(&query, limit)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|h| CatalogSearchEntry {
                        id: h.doc_id.clone(),
                        module_id: "mod-knowledge".into(),
                        kind: if h.kind == KnowledgeKind::Runbook {
                            CatalogKind::Runbook
                        } else {
                            CatalogKind::Knowledge
                        },
                        title: h.title,
                        subtitle: h.snippet,
                        tags: h.tags,
                        project_id: (!h.project.is_empty()).then_some(h.project),
                        env: EnvironmentLevel::Dev,
                        action_route: format!("knowledge/doc/{}", h.doc_id),
                    })
                    .collect();
                writer
                    .send(&IpcFrame::control(&ModuleToHost::SearchResults { req_id, items })?)
                    .await?;
            }
            HostToModule::Shutdown => break,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{
        canonicalize_url, extract_wechat_html, ingest_feed_xml_to_index, parse_opml,
        validate_outbound_url,
    };
    use crate::model::{FeedSubscription, Highlight, HighlightColor};
    use chrono::Utc;
    use std::collections::BTreeMap;

    #[test]
    fn knowledge_end_to_end_cjk_highlights_runbooks_rss_and_privacy() {
        let root = std::env::temp_dir().join(format!(
            "atelier-know-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let space = SpaceConfig::default_at(root.join("space"), "测试空间");
        let db = root.join("cache").join("idx.db");
        let mut idx = KnowledgeIndex::open(space, &db).unwrap();
        seed_starter_space(&mut idx).unwrap();

        // 1. CJK 2-char & weighted search
        let hits = idx.search_lexical("排查", 10).unwrap();
        assert!(!hits.is_empty());
        assert!(hits[0].title.contains("Nginx 502"));

        // 2. Executable Runbook snippets & placeholder rendering
        let snips = idx.list_snippets().unwrap();
        assert_eq!(snips.len(), 2);
        let ssh_snip = snips.iter().find(|s| s.target_app == "ssh").unwrap();
        let mut vals = BTreeMap::new();
        vals.insert("lines".into(), "250".into());
        assert!(ssh_snip.render_command(&vals).contains("tail -n 250"));

        // 3. Backlinks
        let backlinks = idx.backlinks_to("PostgreSQL 锁等待诊断").unwrap();
        assert_eq!(backlinks.len(), 1);

        // 4. Text-Quote Anchoring highlight survives text shift
        let doc_id = hits[0].doc_id.clone();
        let hl = Highlight {
            id: "hl_1".into(),
            doc_id: doc_id.clone(),
            quote: "错误日志".into(),
            prefix: "快速排查".into(),
            suffix: "\n\n```".into(),
            start_offset: 10,
            color: HighlightColor::Yellow,
            note: "重点关注 502 上游超时".into(),
            revision: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        idx.upsert_highlight(&hl).unwrap();
        let (_, body, _) = idx.get_document_body(&doc_id).unwrap().unwrap();
        let shifted = format!("前置新增段落\n\n{body}");
        assert!(hl.reanchor(&shifted).is_some());

        // 5. Privacy guard: `ai_exclude=true` doc hits local lexical search but NEVER leaves for remote LLM
        let local_secret = idx.search_lexical("内网拓扑", 5).unwrap();
        assert_eq!(local_secret.len(), 1);
        assert!(local_secret[0].ai_exclude);
        let rag_safe = idx.search_hybrid_rrf("内网拓扑", None, 5, true).unwrap();
        assert!(rag_safe.is_empty());

        // 6. RSS `primed = false` flood guard -> second check writes full `.md` to feeds/
        let rss_v1 = r#"<rss version="2.0"><channel><title>Rust Blog</title>
            <item><guid>g1</guid><title>Old Post</title><link>https://example.com/1</link><description>Old</description></item>
        </channel></rss>"#;
        let rss_v2 = r#"<rss version="2.0"><channel><title>Rust Blog</title>
            <item><guid>g1</guid><title>Old Post</title><link>https://example.com/1</link><description>Old</description></item>
            <item><guid>g2</guid><title>Rust 2026 Release</title><link>https://example.com/2</link><description><p>Hello <b>Rust</b></p></description></item>
        </channel></rss>"#;
        let mut feed = FeedSubscription {
            id: "f1".into(),
            title: "Rust Blog".into(),
            url: "https://example.com/rss".into(),
            slug: "rust-blog".into(),
            interval_minutes: 60,
            primed: false,
            auto_embed: false,
        };
        assert_eq!(ingest_feed_xml_to_index(&mut idx, &mut feed, rss_v1).unwrap(), 0);
        assert!(feed.primed);
        assert_eq!(ingest_feed_xml_to_index(&mut idx, &mut feed, rss_v2).unwrap(), 1);
        // Verify feeds/ skipped from auto-embedding by default cost valve
        let pending = idx.pending_chunks_for_embedding("text-embedding-3-small", 50).unwrap();
        assert!(pending.iter().all(|(_, text)| !text.contains("Rust 2026 Release")));

        // 7. SSRF guard & WeChat `data-src` + URL canonicalization + OPML + MCP
        assert!(validate_outbound_url("http://127.0.0.1:8080/admin", false).is_err());
        assert!(validate_outbound_url("http://10.0.0.1/internal", false).is_err());
        assert_eq!(
            canonicalize_url("https://mp.weixin.qq.com/s?__biz=1&mid=2&idx=1&sn=abc&chksm=junk#rd"),
            "https://mp.weixin.qq.com/s?__biz=1&mid=2&idx=1&sn=abc"
        );
        let wx = extract_wechat_html(
            r#"<h1 id="activity-name">微信测试</h1><a id="js_name">架构师</a><div id="js_content"><p>正文</p><img data-src="https://mmbiz.qpic.cn/a.png"/></div>"#,
            "https://mp.weixin.qq.com/s/1",
        )
        .unwrap();
        assert_eq!(wx.image_urls, vec!["https://mmbiz.qpic.cn/a.png"]);
        let opml = r#"<opml><body><outline title="Blog" xmlUrl="https://example.com/feed.xml"/></body></opml>"#;
        assert_eq!(parse_opml(opml).unwrap().len(), 1);

        let mcp_res = mcp::handle_mcp_jsonrpc(
            &mut idx,
            &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_knowledge","arguments":{"query":"内网拓扑"}}}),
        );
        // ai_exclude doc is hidden from MCP too!
        assert_eq!(mcp_res["result"]["hits"].as_array().unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    fn temp_space_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "atelier-know-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn chunk_markdown_respects_headings_code_fences_and_max_chars() {
        let md = concat!(
            "# 总体架构\n",
            "简介第一段内容。\n\n",
            "## 部署脚本\n",
            "```bash\n",
            "# 这只是脚本注释不是标题\n",
            "echo hello\n",
            "```\n\n",
            "### 性能调优\n",
            "第一条优化建议非常详细并且包含中文字符。\n",
            "第二条优化建议补充说明连接池参数配置。\n",
            "第三条优化建议关注索引与慢查询。\n",
        );

        let chunks = chunk_markdown(md, 45);
        assert!(chunks.len() >= 4);
        for (i, ch) in chunks.iter().enumerate() {
            assert_eq!(ch.chunk_idx, i);
            assert!(
                ch.text.chars().count() <= 45,
                "chunk {} exceeded 45 chars: {} ({})",
                i,
                ch.text.chars().count(),
                ch.text
            );
            assert_eq!(ch.content_hash.len(), 64);
            assert_ne!(ch.heading, "这只是脚本注释不是标题");
        }
        assert!(chunks.iter().any(|c| c.heading == "总体架构"));
        assert!(chunks.iter().any(|c| c.heading == "部署脚本"));
        assert!(chunks.iter().any(|c| c.heading == "性能调优"));

        // Deterministic content_hash
        let chunks2 = chunk_markdown(md, 45);
        assert_eq!(chunks, chunks2);
    }

    #[test]
    fn chunk_embeddings_upsert_delete_stats_and_ai_exclude_refusal() {
        let root = temp_space_dir("embed-priv");
        let space = SpaceConfig::default_at(root.join("space"), "向量测试");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();

        let pub_fm = model::Frontmatter::new_note("公开技术笔记", "core");
        let pub_id = idx
            .write_document("notes/pub.md", &pub_fm, "# 架构\nRedis 哨兵高可用方案。")
            .unwrap();

        let mut priv_fm = model::Frontmatter::new_note("私密凭据清单", "core");
        priv_fm.ai_exclude = true;
        let priv_id = idx
            .write_document("notes/priv.md", &priv_fm, "# 机密\n仅本机留存。")
            .unwrap();

        let pub_chunks = chunk_markdown("# 架构\nRedis 哨兵高可用方案。", 200);
        let written = idx
            .upsert_doc_embeddings(&pub_id, &[(pub_chunks[0].clone(), vec![1.0, 0.0, 0.0])])
            .unwrap();
        assert_eq!(written, 1);
        assert_eq!(idx.embedding_stats().unwrap(), (1, 1));

        // Refuses writing embeddings for ai_exclude document
        let priv_chunks = chunk_markdown("# 机密\n仅本机留存。", 200);
        let err = idx
            .upsert_doc_embeddings(&priv_id, &[(priv_chunks[0].clone(), vec![0.0, 1.0, 0.0])])
            .unwrap_err();
        assert!(err.to_string().contains("ai_exclude"));
        assert_eq!(idx.embedding_stats().unwrap(), (1, 1));

        // Flipping an embedded public doc to ai_exclude MUST scrub its stored vectors!
        let mut flipped_fm = pub_fm.clone();
        flipped_fm.ai_exclude = true;
        idx.write_document("notes/pub.md", &flipped_fm, "# 架构\n已转为私密文档。")
            .unwrap();
        assert_eq!(idx.embedding_stats().unwrap(), (0, 0));
        assert!(
            idx.upsert_doc_embeddings(&pub_id, &[(pub_chunks[0].clone(), vec![1.0, 0.0, 0.0])])
                .is_err()
        );

        // Delete explicit check
        let another_fm = model::Frontmatter::new_note("可删除向量笔记", "core");
        let another_id = idx
            .write_document("notes/del.md", &another_fm, "# 标题\n正文内容")
            .unwrap();
        idx.upsert_doc_embeddings(&another_id, &[(pub_chunks[0].clone(), vec![0.5, 0.5, 0.0])])
            .unwrap();
        assert_eq!(idx.embedding_stats().unwrap(), (1, 1));
        idx.delete_doc_embeddings(&another_id).unwrap();
        assert_eq!(idx.embedding_stats().unwrap(), (0, 0));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vector_search_and_hybrid_rrf_with_graceful_degradation() {
        let root = temp_space_dir("hybrid-rrf");
        let space = SpaceConfig::default_at(root.join("space"), "混合检索");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();

        let fm_a = model::Frontmatter::new_note("Nginx 502 故障排查", "ops");
        let id_a = idx
            .write_document(
                "notes/a.md",
                &fm_a,
                "# Nginx\n上游超时导致 502 Bad Gateway 错误。",
            )
            .unwrap();

        let fm_b = model::Frontmatter::new_note("Kubernetes Ingress 网关调优", "ops");
        let id_b = idx
            .write_document(
                "notes/b.md",
                &fm_b,
                "# Ingress\n调整 proxy-read-timeout 与上游连接池。",
            )
            .unwrap();

        let mut fm_secret = model::Frontmatter::new_note("私密网关配置", "ops");
        fm_secret.ai_exclude = true;
        let _id_secret = idx
            .write_document("notes/secret.md", &fm_secret, "# 网关\n内部 502 应急口令")
            .unwrap();

        // 1. Before any vectors exist, search_hybrid_hits seamlessly degrades to pure lexical search
        let degraded = idx.search_hybrid_hits("502", Some(&[1.0, 0.0]), 5).unwrap();
        assert!(!degraded.is_empty());
        assert_eq!(degraded[0].doc_id, id_a);

        // Also degrades when query_vec is None
        let lex_only = idx.search_hybrid_hits("502", None, 5).unwrap();
        assert_eq!(lex_only[0].doc_id, id_a);

        // 2. Store embeddings: id_b strongly matches semantic query [0.0, 1.0], id_a matches [0.8, 0.6]
        let ca = chunk_markdown("# Nginx\n上游超时导致 502 Bad Gateway 错误。", 300);
        let cb = chunk_markdown("# Ingress\n调整 proxy-read-timeout 与上游连接池。", 300);
        idx.upsert_doc_embeddings(&id_a, &[(ca[0].clone(), vec![0.8, 0.6])])
            .unwrap();
        idx.upsert_doc_embeddings(&id_b, &[(cb[0].clone(), vec![0.0, 1.0])])
            .unwrap();

        // Pure vector search for [0.0, 1.0] puts id_b first and NEVER returns ai_exclude docs
        let vec_hits = idx.search_vector(&[0.0, 1.0], 5).unwrap();
        assert_eq!(vec_hits.len(), 2);
        assert_eq!(vec_hits[0].doc_id, id_b);
        assert!(vec_hits.iter().all(|h| !h.ai_exclude));

        // Hybrid RRF: query "502" + vector [0.9, 0.5] boosts id_a (present in BOTH lexical & vector)
        let rrf_hits = idx
            .search_hybrid_hits("502", Some(&[0.9, 0.5]), 5)
            .unwrap();
        assert_eq!(rrf_hits[0].doc_id, id_a);
        assert!(rrf_hits.iter().any(|h| h.doc_id == id_b));

        // Legacy chunk-level search_hybrid_rrf also discovers chunk_embeddings & enforces ai_exclude
        let rag_chunks = idx
            .search_hybrid_rrf("网关", Some(&[0.0, 1.0]), 5, true)
            .unwrap();
        assert!(rag_chunks.iter().any(|(_, did, _, _, _)| did == &id_b));
        assert!(rag_chunks.iter().all(|(_, did, _, _, _)| did != &_id_secret));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn index_space_embeddings_incremental_skips_private_and_unchanged() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let root = temp_space_dir("rag-embed");
        let space = SpaceConfig::default_at(root.join("space"), "增量向量空间");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();

        let fm1 = model::Frontmatter::new_note("Rust 异步调度", "dev");
        let _id1 = idx
            .write_document("notes/rust.md", &fm1, "# Tokio\n工作窃取调度器原理。\n\n## IO\n基于 epoll/kqueue。")
            .unwrap();
        let fm2 = model::Frontmatter::new_note("PostgreSQL MVCC", "dev");
        let _id2 = idx
            .write_document("notes/pg.md", &fm2, "# MVCC\n多版本并发控制避免读写阻塞。")
            .unwrap();
        let mut fm_priv = model::Frontmatter::new_note("绝密口令库", "dev");
        fm_priv.ai_exclude = true;
        idx.write_document("notes/priv.md", &fm_priv, "# 绝密\nSUPER_SECRET_DO_NOT_UPLOAD")
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call_count = Arc::new(AtomicUsize::new(0));
        let leaked_secret = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let call_count_srv = Arc::clone(&call_count);
        let leaked_srv = Arc::clone(&leaked_secret);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                call_count_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total = None;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(tot) = expected_total
                        && buf.len() >= tot
                    {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&buf);
                if req_text.contains("SUPER_SECRET_DO_NOT_UPLOAD") {
                    leaked_srv.store(true, Ordering::SeqCst);
                }
                let body_start = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap_or(0);
                let body_json: serde_json::Value =
                    serde_json::from_slice(&buf[body_start..]).unwrap_or_default();
                let inputs = body_json["input"].as_array().cloned().unwrap_or_default();
                let data: Vec<serde_json::Value> = inputs
                    .iter()
                    .enumerate()
                    .map(|(i, _)| {
                        serde_json::json!({
                            "embedding": [1.0, (i as f32) * 0.1, 0.5]
                        })
                    })
                    .collect();
                let resp_body = serde_json::json!({
                    "data": data,
                    "model": "text-embedding-3-small"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = atelier_ai::RemoteAiClient::new(&atelier_ai::NetworkClientConfig::default())
            .unwrap();
        let mut profile = atelier_ai::AiProviderProfile::default_openai_template();
        profile.base_url = format!("http://{addr}/v1");
        let api_key = atelier_vault::SecretValue::new("sk-mock-embed");

        // Run 1: embeds both public docs in a single batch, skips private doc
        let r1 = index_space_embeddings(&mut idx, &client, &profile, &api_key)
            .await
            .unwrap();
        assert_eq!(r1.indexed_docs, 2);
        assert_eq!(r1.skipped_private, 1);
        assert_eq!(r1.skipped_unchanged, 0);
        assert!(r1.total_chunks >= 2);
        assert_eq!(call_count.load(Ordering::SeqCst), 1);
        assert!(!leaked_secret.load(Ordering::SeqCst));

        // Run 2: completely unchanged -> 0 HTTP requests!
        let r2 = index_space_embeddings(&mut idx, &client, &profile, &api_key)
            .await
            .unwrap();
        assert_eq!(r2.indexed_docs, 0);
        assert_eq!(r2.skipped_private, 1);
        assert_eq!(r2.skipped_unchanged, r1.total_chunks);
        assert_eq!(call_count.load(Ordering::SeqCst), 1);

        // Run 3: edit only one section of doc 1 -> reuses unchanged chunks, updates 1 doc
        idx.write_document(
            "notes/rust.md",
            &fm1,
            "# Tokio\n工作窃取调度器原理。\n\n## IO\n新增 io_uring 支持说明。",
        )
        .unwrap();
        let r3 = index_space_embeddings(&mut idx, &client, &profile, &api_key)
            .await
            .unwrap();
        assert_eq!(r3.indexed_docs, 1);
        assert_eq!(r3.skipped_private, 1);
        assert!(r3.skipped_unchanged >= 2);
        assert_eq!(call_count.load(Ordering::SeqCst), 2);
        assert!(!leaked_secret.load(Ordering::SeqCst));

        srv.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disk_sync_adds_updates_removes_and_ignores_hidden_dirs() {
        let root = temp_space_dir("disk-sync");
        let space_dir = root.join("space");
        let space = SpaceConfig::default_at(space_dir.clone(), "热同步测试");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();

        // Create external .md files and hidden/.versions files that must be ignored
        std::fs::create_dir_all(space_dir.join(".versions")).unwrap();
        std::fs::create_dir_all(space_dir.join(".hidden")).unwrap();
        std::fs::write(space_dir.join(".versions/old.md"), "# Old snapshot").unwrap();
        std::fs::write(space_dir.join(".hidden/secret.md"), "# Hidden").unwrap();
        std::fs::write(space_dir.join("notes/ext-a.md"), "# External A\nBody A").unwrap();
        std::fs::write(space_dir.join("notes/ext-b.md"), "# External B\nBody B").unwrap();

        let r1 = idx.sync_workspace_from_disk(false).unwrap();
        assert_eq!(
            r1,
            DiskSyncReport {
                added: 2,
                updated: 0,
                removed: 0
            }
        );
        assert_eq!(idx.list_documents().unwrap().len(), 2);

        // Second sync with no changes is a no-op
        let r2 = idx.sync_workspace_from_disk(false).unwrap();
        assert_eq!(r2, DiskSyncReport::default());

        // Modify ext-a and delete ext-b externally
        std::fs::write(space_dir.join("notes/ext-a.md"), "# External A\nUpdated body").unwrap();
        std::fs::remove_file(space_dir.join("notes/ext-b.md")).unwrap();

        let r3 = idx.sync_workspace_from_disk(false).unwrap();
        assert_eq!(
            r3,
            DiskSyncReport {
                added: 0,
                updated: 1,
                removed: 1
            }
        );
        let docs = idx.list_documents().unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].1, "notes/ext-a.md");

        // Verify WorkspaceChangeWatcher triggers dirty flag on external .md write and drops cleanly
        let watcher = WorkspaceChangeWatcher::watch(&space_dir).unwrap();
        assert!(!watcher.take_dirty());
        std::fs::write(space_dir.join("notes/watched.md"), "# Watched\nHello").unwrap();
        let mut saw_dirty = false;
        for _ in 0..40 {
            if watcher.take_dirty() {
                saw_dirty = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(saw_dirty, "expected WorkspaceChangeWatcher to flag external .md edit");
        assert!(!watcher.take_dirty());
        drop(watcher);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_toc_extracts_h1_to_h4_and_skips_code_blocks() {
        let body = concat!(
            "# 第一章 概述\n",
            "正文 #不是标题 只是标签\n",
            "## 1.1 架构设计 ##\n",
            "```bash\n",
            "# 代码块里的注释绝不能提取\n",
            "## 二级注释也不能提取\n",
            "echo ok\n",
            "```\n",
            "~~~python\n",
            "# Python 注释\n",
            "~~~\n",
            "### 1.1.1 C# 兼容说明\n",
            "#### 细节四级标题\n",
            "##### 五级标题忽略\n",
            "###### 六级标题忽略\n",
        );

        let toc = extract_toc(body);
        assert_eq!(
            toc,
            vec![
                TocHeading {
                    level: 1,
                    text: "第一章 概述".into(),
                    line: 1
                },
                TocHeading {
                    level: 2,
                    text: "1.1 架构设计".into(),
                    line: 3
                },
                TocHeading {
                    level: 3,
                    text: "1.1.1 C# 兼容说明".into(),
                    line: 12
                },
                TocHeading {
                    level: 4,
                    text: "细节四级标题".into(),
                    line: 13
                },
            ]
        );
    }

    #[test]
    fn backlink_graph_computes_bidirectional_degrees_and_edges() {
        let root = temp_space_dir("graph");
        let space = SpaceConfig::default_at(root.join("space"), "图谱测试");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();
        seed_starter_space(&mut idx).unwrap();

        let graph = idx.build_backlink_graph().unwrap();
        assert_eq!(graph.nodes.len(), 3);
        // Starter space has bidirectional wikilinks between Nginx Runbook and PostgreSQL note
        assert_eq!(graph.edges.len(), 2);

        let nginx = graph
            .nodes
            .iter()
            .find(|n| n.title.contains("Nginx 502"))
            .unwrap();
        let pg = graph
            .nodes
            .iter()
            .find(|n| n.title.contains("PostgreSQL"))
            .unwrap();
        let secret = graph.nodes.iter().find(|n| n.ai_exclude).unwrap();

        assert_eq!((nginx.in_degree, nginx.out_degree), (1, 1));
        assert_eq!((pg.in_degree, pg.out_degree), (1, 1));
        assert_eq!((secret.in_degree, secret.out_degree), (0, 0));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rss_read_state_tracks_unread_feed_count() {
        let root = temp_space_dir("rss-read");
        let space = SpaceConfig::default_at(root.join("space"), "RSS 已读");
        let db = root.join("cache/idx.db");
        let mut idx = KnowledgeIndex::open(space.clone(), &db).unwrap();

        // Add one normal note (should NOT count toward unread_feed_count)
        let note_fm = model::Frontmatter::new_note("普通笔记", "p");
        idx.write_document("notes/n1.md", &note_fm, "# 普通笔记")
            .unwrap();

        // Add two RSS feed docs
        let mut f1 = model::Frontmatter::new_note("Feed Post 1", "");
        f1.kind = KnowledgeKind::Feed;
        let f1_id = idx
            .write_document("feeds/blog/post1.md", &f1, "# Post 1")
            .unwrap();
        let mut f2 = model::Frontmatter::new_note("Feed Post 2", "");
        f2.kind = KnowledgeKind::Feed;
        let f2_id = idx
            .write_document("feeds/blog/post2.md", &f2, "# Post 2")
            .unwrap();

        assert!(!idx.is_doc_read(&f1_id));
        assert!(!idx.is_doc_read(&f2_id));
        assert_eq!(idx.unread_feed_count(), 2);

        idx.mark_doc_read(&f1_id, true).unwrap();
        assert!(idx.is_doc_read(&f1_id));
        assert_eq!(idx.unread_feed_count(), 1);

        idx.mark_doc_read(&f2_id, true).unwrap();
        assert_eq!(idx.unread_feed_count(), 0);

        idx.mark_doc_read(&f1_id, false).unwrap();
        assert!(!idx.is_doc_read(&f1_id));
        assert_eq!(idx.unread_feed_count(), 1);

        // Persists across index reopen
        drop(idx);
        let reopened = KnowledgeIndex::open(space, &db).unwrap();
        assert!(!reopened.is_doc_read(&f1_id));
        assert!(reopened.is_doc_read(&f2_id));
        assert_eq!(reopened.unread_feed_count(), 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn knowledge_mcp_http_server_auth_tools_privacy_and_graceful_shutdown() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let root = temp_space_dir("mcp-http");
        let space = SpaceConfig::default_at(root.join("space"), "MCP 空间");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();
        seed_starter_space(&mut idx).unwrap();

        let docs = idx.list_documents().unwrap();
        let pub_id = docs
            .iter()
            .find(|d| d.2.contains("Nginx 502"))
            .unwrap()
            .0
            .clone();
        let secret_id = docs.iter().find(|d| d.5).unwrap().0.clone();

        let shared_idx = Arc::new(Mutex::new(idx));

        // 1. Rejects non-127.0.0.1 bind address and empty token
        let bad_bind = KnowledgeMcpConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            token: "secret-token".into(),
        };
        assert!(
            KnowledgeMcpServer::start(bad_bind, Arc::clone(&shared_idx))
                .await
                .is_err()
        );
        let bad_token = KnowledgeMcpConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token: "   ".into(),
        };
        assert!(
            KnowledgeMcpServer::start(bad_token, Arc::clone(&shared_idx))
                .await
                .is_err()
        );

        // 2. Start real server on 127.0.0.1:0 with explicit oneshot shutdown
        let token = "atelier-mcp-test-token-9f8e7d6c";
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = KnowledgeMcpServer::start_with_shutdown(
            KnowledgeMcpConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                token: token.into(),
            },
            Arc::clone(&shared_idx),
            shutdown_rx,
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        async fn send_raw(addr: SocketAddr, raw: &str) -> (u16, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            let status = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            let body = text
                .split_once("\r\n\r\n")
                .map(|(_, b)| b.to_owned())
                .unwrap_or_default();
            (status, body)
        }

        async fn post_mcp(
            addr: SocketAddr,
            auth: Option<&str>,
            body: &serde_json::Value,
        ) -> (u16, serde_json::Value) {
            let body_s = body.to_string();
            let auth_hdr = auth
                .map(|t| format!("Authorization: Bearer {t}\r\n"))
                .unwrap_or_default();
            let raw = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body_s}",
                addr.port(),
                body_s.len()
            );
            let (st, b) = send_raw(addr, &raw).await;
            let val = serde_json::from_str(&b).unwrap_or(serde_json::Value::Null);
            (st, val)
        }

        // Auth & routing guards
        let (st, _) = post_mcp(addr, None, &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        assert_eq!(st, 401);
        let (st, _) = post_mcp(addr, Some("wrong-token"), &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        assert_eq!(st, 401);
        let (st, _) = send_raw(
            addr,
            &format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\n\r\n", addr.port()),
        )
        .await;
        assert_eq!(st, 405);
        let (st, _) = send_raw(
            addr,
            &format!("POST /other HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}", addr.port()),
        )
        .await;
        assert_eq!(st, 404);
        let (st, _) = send_raw(
            addr,
            &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}", addr.port()),
        )
        .await;
        assert_eq!(st, 403);

        // initialize
        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res["result"]["serverInfo"]["name"], "atelier-knowledge-mcp");

        // tools/list includes all 4 tools
        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await;
        assert_eq!(st, 200);
        let tool_names: Vec<&str> = res["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(tool_names.contains(&"search_knowledge"));
        assert!(tool_names.contains(&"get_document"));
        assert!(tool_names.contains(&"create_note"));
        assert!(tool_names.contains(&"get_toc"));

        // get_toc on public doc succeeds; on ai_exclude doc is blocked (-32003)
        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_toc","arguments":{"doc_id": pub_id}}}),
        )
        .await;
        assert_eq!(st, 200);
        assert!(res["result"]["headings"].as_array().unwrap().len() >= 3);

        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_toc","arguments":{"doc_id": secret_id}}}),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res["error"]["code"], -32003);

        // get_document on ai_exclude doc is blocked (-32003)
        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_document","arguments":{"doc_id": secret_id}}}),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res["error"]["code"], -32003);

        // create_note persists a real note
        let (st, res) = post_mcp(
            addr,
            Some(token),
            &serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"create_note","arguments":{"title":"MCP 新建笔记","body":"# 标题\n来自 MCP 客户端"}}}),
        )
        .await;
        assert_eq!(st, 200);
        assert!(res["result"]["doc_id"].as_str().unwrap().starts_with("kn_"));

        let stats = server.stats();
        assert_eq!(stats.total_requests, 6);
        assert_eq!(stats.last_method.as_deref(), Some("tools/call"));
        assert!(stats.last_request_at.is_some());

        // Graceful shutdown via oneshot::Sender<()>
        shutdown_tx.send(()).unwrap();
        server.shutdown().await.unwrap();
        assert!(TcpStream::connect(addr).await.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn summaries_highlight_crud_version_restore_doc_chunks_and_rss_backfill() {
        let root = temp_space_dir("v2-ops");
        let space = SpaceConfig::default_at(root.join("space"), "交互升级测试");
        let mut idx = KnowledgeIndex::open(space, root.join("cache/idx.db")).unwrap();

        let mut fm = model::Frontmatter::new_note("Nginx 性能调优", "trade-core");
        fm.tags = vec!["nginx".into(), "perf".into()];
        fm.favorite = true;
        fm.source_url = "https://example.com/nginx".into();
        let doc_id = idx
            .write_document("notes/nginx.md", &fm, "# Nginx\n第一版正文，包含 keepalive 配置。")
            .unwrap();

        // Update once to produce a version snapshot (v1)
        let mut fm2 = fm.clone();
        fm2.revision = 2;
        idx.write_document("notes/nginx.md", &fm2, "# Nginx\n第二版正文，修改了 worker_connections。")
            .unwrap();
        let versions = idx.list_versions(&doc_id).unwrap();
        assert_eq!(versions.len(), 1);

        // Highlights: add -> update -> summary count -> delete
        let hl = Highlight {
            id: "hl_edit_1".into(),
            doc_id: doc_id.clone(),
            quote: "worker_connections".into(),
            prefix: "修改了 ".into(),
            suffix: "。".into(),
            start_offset: 10,
            color: HighlightColor::Yellow,
            note: "初版批注".into(),
            revision: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        idx.upsert_highlight(&hl).unwrap();
        assert!(idx.update_highlight("hl_edit_1", HighlightColor::Green, "更新后的批注").unwrap());
        let hls = idx.list_highlights(&doc_id).unwrap();
        assert_eq!(hls.len(), 1);
        assert_eq!(hls[0].color, HighlightColor::Green);
        assert_eq!(hls[0].note, "更新后的批注");

        let summaries = idx.list_document_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].highlight_count, 1);
        assert!(summaries[0].favorite);
        assert_eq!(summaries[0].tags, vec!["nginx", "perf"]);
        assert_eq!(summaries[0].source_url, "https://example.com/nginx");

        assert!(idx.delete_highlight("hl_edit_1").unwrap());
        assert!(idx.list_highlights(&doc_id).unwrap().is_empty());

        // Restore version v1 -> body returns to v1 & creates new snapshot of v2
        idx.restore_version(&doc_id, versions[0].version).unwrap();
        let (_, restored_body, _) = idx.get_document_body(&doc_id).unwrap().unwrap();
        assert!(restored_body.contains("第一版正文"));
        assert_eq!(idx.list_versions(&doc_id).unwrap().len(), 2);

        // Single-doc chunk search with fallback_leading & ai_exclude hard block
        let doc_chunks = idx
            .search_doc_chunks(&doc_id, "总结这篇笔记", 4, true, true)
            .unwrap();
        assert!(!doc_chunks.is_empty());

        let mut priv_fm = model::Frontmatter::new_note("绝密笔记", "trade-core");
        priv_fm.ai_exclude = true;
        let priv_id = idx
            .write_document("notes/priv.md", &priv_fm, "# 绝密\n绝不可外发")
            .unwrap();
        assert!(
            idx.search_doc_chunks(&priv_id, "绝密", 4, true, true)
                .unwrap()
                .is_empty()
        );
        assert!(
            !idx.search_doc_chunks(&priv_id, "绝密", 4, false, false)
                .unwrap()
                .is_empty()
        );

        // RSS backfill pulls recent N items even when unprimed and primes remaining items
        let rss_xml = r#"<rss version="2.0"><channel><title>Tech</title>
            <item><guid>1</guid><title>Post 1</title><link>https://example.com/1</link><description>One</description></item>
            <item><guid>2</guid><title>Post 2</title><link>https://example.com/2</link><description>Two</description></item>
            <item><guid>3</guid><title>Post 3</title><link>https://example.com/3</link><description>Three</description></item>
        </channel></rss>"#;
        let mut feed = FeedSubscription {
            id: "f_backfill".into(),
            title: "Tech".into(),
            url: "https://example.com/rss".into(),
            slug: "tech".into(),
            interval_minutes: 60,
            primed: false,
            auto_embed: false,
        };
        let added = ingest::ingest_feed_xml_backfill(&mut idx, &mut feed, rss_xml, 2).unwrap();
        assert_eq!(added, 2);
        assert!(feed.primed);
        // Subsequent regular sync adds 0 (item 3 was primed as baseline!)
        let added_again = ingest_feed_xml_to_index(&mut idx, &mut feed, rss_xml).unwrap();
        assert_eq!(added_again, 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wechat_dual_img_attr_github_relative_images_and_cf_html_clipboard() {
        // 1. WeChat dual-attribute `src="data:image/svg+xml,..."` + `data-src="https://mmbiz.qpic.cn/..."` with `&amp;`
        let wx_html = concat!(
            r#"<h1 id="activity-name">Rust 异步实践</h1>"#,
            r#"<a id="js_name">底层技术</a>"#,
            r#"<div id="js_content">"#,
            r#"<p>正文开篇</p>"#,
            r#"<img src="data:image/svg+xml,%3Csvg/%3E" data-src="https://mmbiz.qpic.cn/mmbiz_png/abc/640?wx_fmt=png&amp;from=appmsg" alt="架构图" />"#,
            r#"<img src="data:image/svg+xml,%3Csvg/%3E" />"#,
            r#"</div>"#,
        );
        let wx = extract_wechat_html(wx_html, "https://mp.weixin.qq.com/s?__biz=1&mid=2&idx=1&sn=abc").unwrap();
        assert_eq!(wx.title, "Rust 异步实践");
        assert_eq!(wx.author, "底层技术");
        assert_eq!(
            wx.image_urls,
            vec!["https://mmbiz.qpic.cn/mmbiz_png/abc/640?wx_fmt=png&from=appmsg"]
        );
        assert!(
            wx.markdown_body.contains("https://mmbiz.qpic.cn/mmbiz_png/abc/640?wx_fmt=png&from=appmsg"),
            "markdown must use real data-src URL, not placeholder svg: {}",
            wx.markdown_body
        );
        assert!(
            !wx.markdown_body.contains("data:image/svg+xml"),
            "spacer svg placeholders must be stripped: {}",
            wx.markdown_body
        );

        // Verification wall detection
        let blocked = extract_wechat_html("<html><body>当前环境异常，完成验证后即可继续访问</body></html>", "https://mp.weixin.qq.com/s/1");
        assert!(blocked.is_err());

        // 2. GitHub README relative image resolution (markdown + HTML <img> + blob URL, skipping svg badges)
        let readme = concat!(
            "![CI](https://img.shields.io/badge/build-passing-green.svg)\n",
            "![架构图](docs/arch.png)\n",
            "![截图](./assets/demo.webp)\n",
            "<img src=\"../shared/flow.jpg\" alt=\"流程\" />\n",
            "![Blob](https://github.com/acme/demo/blob/main/img/shot.png)\n",
        );
        let (rewritten, imgs) =
            ingest::resolve_github_markdown_images(readme, "acme", "demo", "main", "guide");
        assert!(rewritten.contains("https://raw.githubusercontent.com/acme/demo/main/guide/docs/arch.png"));
        assert!(rewritten.contains("https://raw.githubusercontent.com/acme/demo/main/guide/assets/demo.webp"));
        assert!(rewritten.contains("https://raw.githubusercontent.com/acme/demo/main/shared/flow.jpg"));
        assert!(rewritten.contains("https://raw.githubusercontent.com/acme/demo/main/img/shot.png"));
        assert_eq!(imgs.len(), 4);
        assert!(imgs.iter().all(|u| !u.contains("shields.io")));

        // 3. Windows CF_HTML clipboard envelope stripping
        let cf_html = concat!(
            "Version:0.9\r\nStartHTML:00000097\r\nEndHTML:00000180\r\n",
            "<html><body><!--StartFragment--><h1>剪藏标题</h1><p>正文内容</p><!--EndFragment--></body></html>"
        );
        let frag = ingest::extract_clipboard_html_fragment(cf_html);
        assert_eq!(frag, "<h1>剪藏标题</h1><p>正文内容</p>");
    }

    #[tokio::test]
    async fn github_extractor_supports_repo_issue_comments_blob_release_gist_and_pat() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_auth_srv = Arc::clone(&seen_auth);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                for line in req.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        seen_auth_srv.lock().unwrap().push(v.trim().to_owned());
                    }
                }
                let (ct, body) = match path {
                    "/repos/acme/atelier" => (
                        "application/json",
                        r#"{"default_branch":"main","stargazers_count":420,"forks_count":35,"language":"Rust","license":{"spdx_id":"MIT"},"description":"Native workbench","topics":["rust","gpui"]}"#.to_string(),
                    ),
                    "/repos/acme/atelier/readme" => (
                        "text/plain",
                        "# Atelier\n\n![Logo](docs/logo.png)\n".to_string(),
                    ),
                    "/repos/acme/atelier/issues/7" => (
                        "application/json",
                        r#"{"title":"Support WeChat & GitHub","state":"open","user":{"login":"alice"},"created_at":"2026-12-07T00:00:00Z","body":"Please add comments.","labels":[{"name":"enhancement"}]}"#.to_string(),
                    ),
                    "/repos/acme/atelier/issues/7/comments?per_page=30" => (
                        "application/json",
                        r#"[{"user":{"login":"bob"},"created_at":"2026-12-07T01:00:00Z","body":"Done with PAT support!"}]"#.to_string(),
                    ),
                    "/repos/acme/atelier/contents/src/main.rs?ref=main" => (
                        "text/plain",
                        "fn main() { println!(\"ok\"); }\n".to_string(),
                    ),
                    "/repos/acme/atelier/releases/tags/v1.2.0" => (
                        "application/json",
                        r###"{"tag_name":"v1.2.0","name":"Atelier v1.2.0","published_at":"2026-12-07T00:00:00Z","body":"## Highlights\n- Faster search","assets":[{"name":"atelier-mac.dmg","size":10485760}]}"###.to_string(),
                    ),
                    "/gists/abc123def" => (
                        "application/json",
                        r#"{"description":"Nginx 502 snippet","owner":{"login":"ops"},"files":{"check.sh":{"content":"tail -n 100 /var/log/nginx/error.log"}}}"#.to_string(),
                    ),
                    _ => ("application/json", r#"{"message":"Not Found"}"#.to_string()),
                };
                let status = if body.contains("Not Found") { "404 Not Found" } else { "200 OK" };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let engine = ingest::IngestEngine::new(&atelier_ai::NetworkClientConfig::default())
            .unwrap()
            .with_github_api_base(format!("http://{addr}"));
        let pat = Some("ghp_test_token_12345");

        // 1. Repo with `.git` suffix + README relative image rewrite
        let repo = engine
            .extract_url("https://github.com/acme/atelier.git", pat)
            .await
            .unwrap();
        assert_eq!(repo.title, "acme/atelier");
        assert!(repo.markdown_body.contains("Stars 420"));
        assert!(repo.markdown_body.contains("License `MIT`"));
        assert!(repo.image_urls.contains(&"https://raw.githubusercontent.com/acme/atelier/main/docs/logo.png".to_string()));

        // 2. Issue + Comments thread
        let issue = engine
            .extract_url("https://github.com/acme/atelier/issues/7", pat)
            .await
            .unwrap();
        assert!(issue.title.contains("#7"));
        assert!(issue.markdown_body.contains("## 评论线程"));
        assert!(issue.markdown_body.contains("Done with PAT support!"));

        // 3. Blob code file wrapped in fenced rust block
        let blob = engine
            .extract_url("https://github.com/acme/atelier/blob/main/src/main.rs", pat)
            .await
            .unwrap();
        assert!(blob.markdown_body.contains("```rust"));
        assert!(blob.markdown_body.contains("fn main()"));

        // 4. Release notes + assets
        let rel = engine
            .extract_url("https://github.com/acme/atelier/releases/tag/v1.2.0", pat)
            .await
            .unwrap();
        assert!(rel.markdown_body.contains("Faster search"));
        assert!(rel.markdown_body.contains("atelier-mac.dmg"));

        // 5. Gist
        let gist = engine
            .extract_url("https://gist.github.com/ops/abc123def", pat)
            .await
            .unwrap();
        assert_eq!(gist.title, "Nginx 502 snippet");
        assert!(gist.markdown_body.contains("```bash"));

        // Verify Vault PAT Bearer header was sent on every GitHub API request
        let auths = seen_auth.lock().unwrap();
        assert!(auths.len() >= 5);
        assert!(auths.iter().all(|h| h == "Bearer ghp_test_token_12345"));

        srv.abort();
    }

    #[test]
    fn rfc07_non_derived_state_export_merge_and_local_mounts_decoupling() {
        let root = std::env::temp_dir().join(format!(
            "atelier-kn-sync-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let data_a = root.join("device_mac");
        let data_b = root.join("device_win");
        let space_a_dir = data_a.join("my-custom-mac-notes");
        let space_a = SpaceConfig::default_at(space_a_dir.clone(), "研发知识库");
        let logical = LogicalSpaceMeta::from_space_config(&space_a);
        assert!(!serde_json::to_string(&logical).unwrap().contains("my-custom-mac-notes"));

        let mut idx_a = KnowledgeIndex::open(space_a.clone(), data_a.join("cache.db")).unwrap();
        let fm = model::Frontmatter::new_note("零知识架构笔记", "atelier");
        let doc_id = fm.id.clone();
        idx_a
            .write_document(
                "notes/zk-arch.md",
                &fm,
                "# 正文\n\n重要段落用于五色划线同步测试",
            )
            .unwrap();
        std::fs::write(space_a_dir.join("assets").join("arch.png"), b"PNG-DATA").unwrap();
        let now = chrono::Utc::now();
        let hl = model::Highlight {
            id: "hl_sync_1".into(),
            doc_id: doc_id.clone(),
            quote: "重要段落".into(),
            prefix: "# 正文\n\n".into(),
            suffix: "用于五色划线".into(),
            start_offset: 10,
            color: model::HighlightColor::Yellow,
            note: "关键结论".into(),
            revision: 1,
            created_at: now,
            updated_at: now,
        };
        idx_a.upsert_highlight(&hl).unwrap();
        idx_a.mark_doc_read(&doc_id, true).unwrap();

        let exported_hls = idx_a.export_all_highlights().unwrap();
        let exported_states = idx_a.export_all_item_states().unwrap();
        let exported_reads = idx_a.export_all_read_states().unwrap();
        let (docs, assets) = idx_a.list_syncable_docs_and_assets().unwrap();
        assert_eq!(exported_hls.len(), 1);
        assert_eq!(exported_reads.len(), 1);
        assert_eq!(docs.len(), 1);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].0, "assets/arch.png");

        // On Device B, resolve_or_assign creates an independent local mount path
        let mut mounts_b = LocalSpaceMounts::load(&data_b);
        let space_b_dir = mounts_b.resolve_or_assign(&data_b, &logical).unwrap();
        assert_ne!(space_b_dir, space_a_dir);
        let space_b = logical.to_space_config(space_b_dir);
        let idx_b = KnowledgeIndex::open(space_b, data_b.join("cache.db")).unwrap();
        for h in &exported_hls {
            assert!(idx_b.upsert_synced_highlight(h).unwrap());
        }
        for s in &exported_states {
            idx_b.upsert_synced_item_state(s).unwrap();
        }
        for r in &exported_reads {
            assert!(idx_b.upsert_synced_read_state(r).unwrap());
        }
        assert_eq!(idx_b.export_all_highlights().unwrap()[0].id, hl.id);
        assert!(idx_b.export_all_read_states().unwrap()[0].is_read);
        assert!(idx_b.delete_synced_highlight(&hl.id).unwrap());
        assert!(idx_b.export_all_highlights().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }
}
