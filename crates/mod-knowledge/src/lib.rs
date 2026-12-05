//! RFC-02: `mod-knowledge` — Dynamic Sidecar Knowledge Hub Engine.

pub mod index;
pub mod ingest;
pub mod markdown;
pub mod mcp;
pub mod model;
pub mod rag;

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, EnvironmentLevel, HOST_API_MAJOR, HOST_API_MINOR,
    HostToModule, ModuleManifest, ModuleToHost, PermissionScope, capabilities,
};
use index::KnowledgeIndex;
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
}
