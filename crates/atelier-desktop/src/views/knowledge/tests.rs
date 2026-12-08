//! Comprehensive headless unit tests for `views::knowledge`.

use super::markdown_view::{
    InlineTarget, MdBlock, highlight_matches_paragraph, parse_inline_markdown,
    parse_inline_markdown_with_links, parse_markdown_blocks, parse_markdown_blocks_with_lines,
    parse_param_overrides, resolve_safe_local_image, should_skip_leading_h1,
    strip_inline_markdown, strip_leading_step_number, toggle_markdown_task_at_line,
};
use super::{
    KnowledgeDocSummary, KnowledgeFilterKind, build_highlight_anchor, filter_documents,
    format_relative_time, load_feeds, load_or_default_spaces, save_feeds,
};
use crate::theme::AtelierPalette;
use chrono::{Duration as ChronoDuration, Utc};
use mod_knowledge::model::{FeedSubscription, HighlightColor, KnowledgeKind};

#[::core::prelude::v1::test]
fn param_overrides_and_runbook_fence_parsing() {
    let ov = parse_param_overrides("lines=250, seconds=15\nenv=prod");
    assert_eq!(ov.get("lines").map(String::as_str), Some("250"));
    assert_eq!(ov.get("seconds").map(String::as_str), Some("15"));
    assert_eq!(ov.get("env").map(String::as_str), Some("prod"));

    let md = "# Title\n\n```bash atelier:ssh name=\"查 502\" confirm=true\ntail -n {{lines:100}} /var/log/nginx/error.log\n```\n";
    let blocks = parse_markdown_blocks(md);
    assert!(matches!(blocks[0], MdBlock::Heading { level: 1, .. }));
    match &blocks[1] {
        MdBlock::RunbookBlock {
            target_app,
            title,
            confirm_required,
            params,
            ..
        } => {
            assert_eq!(target_app, "ssh");
            assert_eq!(title, "查 502");
            assert!(*confirm_required);
            assert_eq!(params.get("lines").map(String::as_str), Some("100"));
        }
        other => panic!("expected RunbookBlock, got {other:?}"),
    }
}

#[::core::prelude::v1::test]
fn highlight_anchor_handles_cjk_formatted_text_and_reanchors() {
    let body = "前置内容：线上 Nginx 出现 **502 Bad Gateway** 或 `upstream timed out` 时先排查上游日志。";
    // Quote copied from rendered visible text (without markdown syntax markers!)
    let hl = build_highlight_anchor(
        "kn_1",
        body,
        "502 Bad Gateway",
        HighlightColor::Pink,
        "重点检查超时",
    )
    .expect("should locate quote");
    assert!(hl.reanchor(body).is_some());
    let edited = format!("新增一段中文说明。\n\n{body}");
    assert!(hl.reanchor(&edited).is_some());

    // Quote spanning bold + plain text works via stripped inline matching
    let cross_fmt = build_highlight_anchor(
        "kn_1",
        body,
        "出现 502 Bad Gateway 或",
        HighlightColor::Yellow,
        "跨格式划线",
    )
    .expect("should anchor cross-format visible quote");
    let vis = strip_inline_markdown(body);
    assert!(highlight_matches_paragraph(&cross_fmt, body, &vis));
}

#[::core::prelude::v1::test]
fn filter_documents_spaces_feeds_and_favorites_roundtrip() {
    let root = std::env::temp_dir().join(format!(
        "atelier-know-view-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let spaces = load_or_default_spaces(&root);
    assert_eq!(spaces.len(), 1);
    let feed = FeedSubscription {
        id: "f1".into(),
        title: "Rust".into(),
        url: "https://blog.rust-lang.org/feed.xml".into(),
        slug: "rust".into(),
        interval_minutes: 60,
        primed: false,
        auto_embed: false,
    };
    save_feeds(&spaces[0].root_dir, &[feed]).unwrap();
    let loaded = load_feeds(&spaces[0].root_dir);
    assert_eq!(loaded.len(), 1);
    assert!(!loaded[0].primed);

    let now = Utc::now();
    let docs = vec![
        KnowledgeDocSummary {
            id: "1".into(),
            rel_path: "runbooks/a.md".into(),
            title: "Nginx 502".into(),
            kind: KnowledgeKind::Runbook,
            project: "trade-core".into(),
            tags: vec!["nginx".into()],
            source_url: String::new(),
            ai_exclude: false,
            favorite: true,
            later: false,
            updated_at: now,
            highlight_count: 1,
            snippet_preview: None,
            search_score: None,
        },
        KnowledgeDocSummary {
            id: "2".into(),
            rel_path: "notes/secret.md".into(),
            title: "内网拓扑".into(),
            kind: KnowledgeKind::Note,
            project: "ops-sec".into(),
            tags: vec!["4a".into()],
            source_url: String::new(),
            ai_exclude: true,
            favorite: false,
            later: false,
            updated_at: now,
            highlight_count: 0,
            snippet_preview: None,
            search_score: None,
        },
    ];
    assert_eq!(
        filter_documents(&docs, None, KnowledgeFilterKind::AiExcluded, None, None).len(),
        1
    );
    assert_eq!(
        filter_documents(&docs, None, KnowledgeFilterKind::Favorite, None, None).len(),
        1
    );
    assert_eq!(
        filter_documents(&docs, None, KnowledgeFilterKind::All, Some("nginx"), None).len(),
        1
    );
    assert_eq!(
        filter_documents(&docs, None, KnowledgeFilterKind::All, None, Some("ops-sec")).len(),
        1
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[::core::prelude::v1::test]
fn markdown_image_block_parsing_and_runbook_compatibility() {
    let md = concat!(
        "# 架构说明\n\n",
        "第一段说明。\n",
        "![系统拓扑图](assets/2026-12/arch.png)\n",
        "![带标题图片](assets/shot.webp \"线上截图\")\n",
        "![外部链接](https://example.com/banner.jpg)\n\n",
        "#### 细节四级标题\n\n",
        "```bash atelier:ssh name=\"检查端口\"\n",
        "ss -tlnp | grep {{port:80}}\n",
        "```\n",
    );

    let blocks = parse_markdown_blocks(md);
    assert!(matches!(blocks[0], MdBlock::Heading { level: 1, .. }));
    assert!(matches!(blocks[1], MdBlock::Paragraph(_)));
    assert_eq!(
        blocks[2],
        MdBlock::Image {
            alt: "系统拓扑图".into(),
            src: "assets/2026-12/arch.png".into(),
        }
    );
    assert_eq!(
        blocks[3],
        MdBlock::Image {
            alt: "带标题图片".into(),
            src: "assets/shot.webp".into(),
        }
    );
    assert_eq!(
        blocks[4],
        MdBlock::Image {
            alt: "外部链接".into(),
            src: "https://example.com/banner.jpg".into(),
        }
    );
    assert_eq!(
        blocks[5],
        MdBlock::Heading {
            level: 4,
            text: "细节四级标题".into(),
        }
    );
    assert!(matches!(blocks[6], MdBlock::RunbookBlock { .. }));
}

#[::core::prelude::v1::test]
fn local_image_resolver_allows_in_space_relative_and_blocks_escapes() {
    let base = std::env::temp_dir().join(format!(
        "atelier-kn-img-sec-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let space_root = base.join("space");
    let assets_month = space_root.join("assets").join("2026-12");
    let notes_dir = space_root.join("notes");
    let clips_month = space_root.join("clips").join("2026-12");
    std::fs::create_dir_all(&assets_month).unwrap();
    std::fs::create_dir_all(&notes_dir).unwrap();
    std::fs::create_dir_all(&clips_month).unwrap();

    let valid_png = assets_month.join("arch.png");
    let sibling_webp = notes_dir.join("diag.webp");
    let disallowed_svg = assets_month.join("icon.svg");
    let outside_png = base.join("outside.png");
    std::fs::write(&valid_png, b"fake-png").unwrap();
    std::fs::write(&sibling_webp, b"fake-webp").unwrap();
    std::fs::write(&disallowed_svg, b"<svg/>").unwrap();
    std::fs::write(&outside_png, b"secret-outside").unwrap();

    let canon_valid = std::fs::canonicalize(&valid_png).unwrap();

    // Canonical space-relative path (new ingest.rs format)
    assert_eq!(
        resolve_safe_local_image(&space_root, Some("clips/2026-12/clip.md"), "assets/2026-12/arch.png"),
        Some(canon_valid.clone())
    );
    // Document-relative `../../assets/...` inside space
    assert_eq!(
        resolve_safe_local_image(&space_root, Some("clips/2026-12/clip.md"), "../../assets/2026-12/arch.png"),
        Some(canon_valid.clone())
    );
    // Legacy clipped image `../assets/2026-12/arch.png` compatibility inside clips/YYYY-MM/
    assert_eq!(
        resolve_safe_local_image(&space_root, Some("clips/2026-12/clip.md"), "../assets/2026-12/arch.png"),
        Some(canon_valid.clone())
    );
    // `./` and sibling inside notes/
    assert_eq!(
        resolve_safe_local_image(&space_root, Some("notes/doc.md"), "./assets/2026-12/arch.png"),
        Some(canon_valid)
    );
    assert_eq!(
        resolve_safe_local_image(&space_root, Some("notes/doc.md"), "diag.webp"),
        Some(std::fs::canonicalize(&sibling_webp).unwrap())
    );

    // Path traversal escaping space_root MUST be rejected
    assert!(resolve_safe_local_image(&space_root, Some("notes/doc.md"), "../etc/passwd").is_none());
    assert!(resolve_safe_local_image(&space_root, Some("notes/doc.md"), "../../outside.png").is_none());
    assert!(resolve_safe_local_image(&space_root, Some("notes/doc.md"), "assets/../../outside.png").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "../outside.png").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "/etc/passwd").is_none());
    assert!(
        resolve_safe_local_image(&space_root, None, outside_png.to_string_lossy().as_ref()).is_none()
    );
    assert!(resolve_safe_local_image(&space_root, None, r"C:\Windows\win.png").is_none());

    // Remote URLs & data/file URIs MUST be rejected
    assert!(resolve_safe_local_image(&space_root, None, "https://example.com/a.png").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "http://127.0.0.1/a.png").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "file:///etc/passwd").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "data:image/png;base64,AAAA").is_none());

    // Unsupported extensions MUST be rejected
    assert!(resolve_safe_local_image(&space_root, None, "assets/2026-12/icon.svg").is_none());
    assert!(resolve_safe_local_image(&space_root, None, "notes/doc.md").is_none());

    // Symlink escaping space_root MUST be rejected via canonicalize check
    #[cfg(unix)]
    {
        let link_path = assets_month.join("escape.png");
        std::os::unix::fs::symlink(&outside_png, &link_path).unwrap();
        assert!(
            resolve_safe_local_image(&space_root, None, "assets/2026-12/escape.png").is_none(),
            "symlink escaping space_root must be rejected"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[::core::prelude::v1::test]
fn markdown_blocks_inline_links_tasks_quotes_nested_lists_and_eof_fence() {
    assert!(should_skip_leading_h1(
        "Nginx 502 线上排查手册 (Runbook)",
        "Nginx 502 线上排查手册"
    ));
    assert!(!should_skip_leading_h1("其他文档", "Nginx 502 线上排查手册"));
    assert_eq!(strip_leading_step_number("1. 快速排查"), "快速排查");
    assert_eq!(strip_leading_step_number("2、排查上游"), "排查上游");
    assert_eq!(strip_leading_step_number("核心原则"), "核心原则");

    let md = concat!(
        "> 引用第一行\n",
        "> 引用第二行\n\n",
        "1. 第一步\n",
        "  - 嵌套子项\n",
        "- [x] 已完成\n",
        "- [ ] 待办事项\n",
        "---\n",
        "| 列A | 列B |\n",
        "| --- | --- |\n",
        "| 值1 | `code` |\n\n",
        "```rust\n",
        "fn unclosed_eof_live_typing() {}\n",
    );
    let located = parse_markdown_blocks_with_lines(md);
    // Consecutive quotes merge into one Quote block
    assert_eq!(
        located[0].block,
        MdBlock::Quote("引用第一行\n引用第二行".into())
    );
    assert!(matches!(located[1].block, MdBlock::OrderedListItem { depth: 0, .. }));
    assert!(matches!(located[2].block, MdBlock::ListItem { depth: 1, .. }));
    assert!(matches!(located[3].block, MdBlock::TaskItem { checked: true, line_idx: 5, .. }));
    assert!(matches!(located[4].block, MdBlock::TaskItem { checked: false, line_idx: 6, .. }));
    assert!(matches!(located[5].block, MdBlock::HorizontalRule));
    assert!(matches!(located[6].block, MdBlock::Table { ref headers, ref rows } if headers.len() == 2 && rows.len() == 1));
    // Unclosed code fence at EOF is preserved instead of silently dropped!
    assert!(matches!(located[7].block, MdBlock::Code { ref lang, ref code } if lang == "rust" && code.contains("unclosed_eof_live_typing")));

    // Interactive task toggling preserves indentation & toggles cleanly
    let toggled = toggle_markdown_task_at_line(md, 6).expect("toggle unchecked task");
    assert!(toggled.contains("- [x] 待办事项"));
    let toggled_back = toggle_markdown_task_at_line(&toggled, 6).expect("toggle back");
    assert!(toggled_back.contains("- [ ] 待办事项"));

    // Inline markdown + clickable link extraction + strikethrough + bare URL
    let pal = AtelierPalette::dark();
    let (vis, runs, links) = parse_inline_markdown_with_links(
        "查看 **重点** ~~过时~~ `pg_stat` [[锁诊断|锁排查]] [官网](https://example.com) https://rust-lang.org",
        &[],
        &pal,
    );
    assert!(!vis.contains("**") && !vis.contains("~~") && !vis.contains('`') && !vis.contains("[["));
    assert!(vis.contains("重点") && vis.contains("过时") && vis.contains("pg_stat") && vis.contains("锁排查") && vis.contains("官网"));
    assert_eq!(runs.len(), 6);
    assert_eq!(links.len(), 3);
    assert_eq!(links[0].1, InlineTarget::Wikilink("锁诊断".into()));
    assert_eq!(links[1].1, InlineTarget::ExternalUrl("https://example.com".into()));
    assert_eq!(links[2].1, InlineTarget::ExternalUrl("https://rust-lang.org".into()));

    let (vis2, runs2) = parse_inline_markdown("普通 **加粗** 文本", &[], &pal);
    assert_eq!(vis2, "普通 加粗 文本");
    assert_eq!(runs2.len(), 1);

    // Relative time formatting
    let now = Utc::now();
    assert_eq!(format_relative_time(now - ChronoDuration::seconds(20), now), "刚刚更新");
    assert_eq!(format_relative_time(now - ChronoDuration::minutes(12), now), "12 分钟前更新");
    assert_eq!(format_relative_time(now - ChronoDuration::hours(3), now), "3 小时前更新");
    assert_eq!(format_relative_time(now - ChronoDuration::days(2), now), "2 天前更新");
}

#[::core::prelude::v1::test]
fn clip_url_normalization_and_github_host_detection() {
    use super::tasks::{is_github_url, normalize_user_clip_url};

    assert_eq!(
        normalize_user_clip_url("github.com/zed-industries/zed"),
        "https://github.com/zed-industries/zed"
    );
    assert_eq!(
        normalize_user_clip_url("  mp.weixin.qq.com/s/abc123  "),
        "https://mp.weixin.qq.com/s/abc123"
    );
    // Unsafe schemes must never be rewritten into https://
    assert_eq!(
        normalize_user_clip_url("file:///etc/passwd"),
        "file:///etc/passwd"
    );
    assert_eq!(
        normalize_user_clip_url("javascript:alert(1)"),
        "javascript:alert(1)"
    );

    assert!(is_github_url("https://github.com/rust-lang/rust/issues/1"));
    assert!(is_github_url("https://gist.github.com/user/deadbeef"));
    assert!(!is_github_url("https://mp.weixin.qq.com/s/xyz"));
    assert!(!is_github_url("https://evilgithub.com/owner/repo"));
}

#[::core::prelude::v1::test]
fn inline_links_tilde_fences_safe_urls_and_anchored_highlight_blocks() {
    use super::markdown_view::{highlight_matches_block, is_safe_http_url};

    // `[注意]` must NOT merge into `[官网](https://example.com)`, and balanced parens in URL survive
    let pal = AtelierPalette::dark();
    let (vis, _, links) = parse_inline_markdown_with_links(
        "[注意] 请看 [Rust 百科](https://en.wikipedia.org/wiki/Rust_(programming_language))",
        &[],
        &pal,
    );
    assert!(vis.starts_with("[注意] 请看 Rust 百科"));
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0].1,
        InlineTarget::ExternalUrl(
            "https://en.wikipedia.org/wiki/Rust_(programming_language)".into()
        )
    );

    // Protocol safety for source_url / inline links
    assert!(is_safe_http_url("https://github.com/zed-industries/zed"));
    assert!(is_safe_http_url("http://example.com"));
    assert!(!is_safe_http_url("file:///System/Applications/Calculator.app"));
    assert!(!is_safe_http_url("javascript:alert(1)"));

    // `~~~` code fence is parsed as Code (never leaks `# comment` as Heading)
    let md = "~~~bash\n# shell comment\necho ok\n~~~\n";
    let blocks = parse_markdown_blocks(md);
    assert_eq!(blocks.len(), 1);
    assert!(matches!(blocks[0], MdBlock::Code { ref lang, ref code } if lang == "bash" && code.contains("# shell comment")));

    // Repeated phrase highlighted in paragraph 2 must ONLY match block 2, NOT block 1!
    let full = "第一段提到 502 Bad Gateway 错误。\n\n第二段详细分析 502 Bad Gateway 根因。";
    let offset = full.rfind("502 Bad Gateway").unwrap();
    let prefix: String = full[..offset].chars().rev().take(24).collect::<String>().chars().rev().collect();
    let suffix: String = full[offset + "502 Bad Gateway".len()..].chars().take(24).collect();
    let hl = mod_knowledge::model::Highlight {
        id: "hl_test".into(),
        doc_id: "kn_1".into(),
        quote: "502 Bad Gateway".into(),
        prefix,
        suffix,
        start_offset: offset,
        color: HighlightColor::Yellow,
        note: "只在第二段".into(),
        revision: 1,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    assert!(!highlight_matches_block(&hl, full, 1, 2, "第一段提到 502 Bad Gateway 错误。", "第一段提到 502 Bad Gateway 错误。"));
    assert!(highlight_matches_block(&hl, full, 3, 3, "第二段详细分析 502 Bad Gateway 根因。", "第二段详细分析 502 Bad Gateway 根因。"));
}

#[::core::prelude::v1::test]
fn knowledge_doc_find_and_reader_word_selection_helpers() {
    use super::find_matching_lines;
    use super::markdown_view::word_byte_range_at;

    let body = "# Runbook\n检查 nginx_error 日志\n重启 Gateway 服务\n查看 NGINX 状态";
    assert_eq!(find_matching_lines(body, "nginx"), vec![2, 4]);
    assert_eq!(find_matching_lines(body, "gateway"), vec![3]);
    assert!(find_matching_lines(body, "   ").is_empty());

    let line = "检查 nginx_error 与生产网关日志";
    let ascii_pos = line.find("error").unwrap();
    let ascii_range = word_byte_range_at(line, ascii_pos);
    assert_eq!(&line[ascii_range], "nginx_error");

    let cjk_pos = line.find("生产").unwrap();
    let cjk_range = word_byte_range_at(line, cjk_pos);
    assert_eq!(&line[cjk_range], "与生产网关日志");
}
