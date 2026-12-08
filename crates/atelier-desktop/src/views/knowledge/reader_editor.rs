//! Main Knowledge workspace rendering:
//! - 44px quiet toolbar with clickable breadcrumbs, mode switcher, favorite toggle,
//!   Highlights / Ask-this-doc triggers, and click-outside-dismissable `更多` menu
//! - v3 680/240 margin-notes Reader with relative time, source URL + Re-sync, live Runbook
//!   per-parameter bar, hover-to-highlight paragraph actions, clickable tasks & inline links
//! - Streamlined SplitPreview & Editor with labeled metadata strip, kind switcher,
//!   Markdown/Runbook quick-insert toolbar, inline `[[wikilink]]` picker, and `⌘S` save hint

use super::drawers::render_drawer;
use super::markdown_view::{
    LocatedMdBlock, MdBlock, ReaderTextCtx, highlight_matches_block, highlight_matches_paragraph,
    highlight_wash_and_ink, is_safe_http_url, parse_markdown_blocks_with_lines, render_code_block,
    render_image_block, render_inline_text, render_md_table, render_runbook_card,
    should_skip_leading_h1, strip_inline_markdown, strip_leading_step_number,
};
use super::{
    KnowledgeDrawer, KnowledgeFilterKind, KnowledgePaneMode, KnowledgeViewState, RagScope,
    format_relative_time, start_clip_specific_url_task, start_embedding_index_task,
    start_hybrid_search_task, start_resync_doc_task,
};
use crate::app::{AtelierApp, ResizeTarget};
use crate::icons::{Icon, icon_12, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, format_thousands, mono_font_family};
use crate::ui::{
    BtnKind, DropdownItem, bare_input_slot, bare_textarea, icon_btn_tip, kbd_on_pri,
    resize_divider_v, seg_container, seg_item, sidebar_row, status_dot, tip, toolbar, v3_btn,
    v3_input_sm, v3_select,
};
use chrono::{Local, Utc};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::notification::NotificationType;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::markdown::ParsedDocument;
use mod_knowledge::model::{Highlight, HighlightColor, KnowledgeKind};
use std::collections::HashSet;

fn kind_display_label(kind: KnowledgeKind) -> &'static str {
    match kind {
        KnowledgeKind::Runbook => "Runbook",
        KnowledgeKind::Clip => "剪藏",
        KnowledgeKind::Feed => "订阅",
        _ => "笔记",
    }
}

/// Renders the main Knowledge workspace (toolbar + 680/240 reading pane or editor + overlay drawer).
pub fn render_knowledge(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    render_knowledge_pane(app, pal, false, cx)
}

/// Renders the Knowledge workspace; when `compact` is true (e.g. inside Split view),
/// the toolbar trims to a quiet single-line header so half-screen panes stay spacious.
pub fn render_knowledge_pane(
    app: &AtelierApp,
    pal: &AtelierPalette,
    compact: bool,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let space_name = ks.active_space().name.clone();
    let editor_dirty = ks.pane_mode != KnowledgePaneMode::Reader && ks.is_editor_dirty(cx);

    // 44px Toolbar (`docs/design/src/pages/knowledge.mjs`)
    let left_hdr: AnyElement = if compact {
        let doc_title = ks
            .selected_parsed
            .as_ref()
            .map(|p| p.frontmatter.title.clone())
            .unwrap_or_else(|| "知识库".into());
        h_flex()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .gap(px(8.0))
            .items_center()
            .child(icon_16(Icon::BookOpen, pal.text_3))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(13.0))
                    .line_height(px(20.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(pal.text_1)
                    .child(doc_title),
            )
            .into_any_element()
    } else {
        let crumb_hover = pal.text_1;
        let mut crumb = h_flex()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .gap(px(6.0))
            .items_center()
            .text_size(px(13.0))
            .line_height(px(20.0))
            .text_color(pal.text_3)
            .child(
                div()
                    .id("kn-crumb-space")
                    .flex_none()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .hover(move |s| s.text_color(crumb_hover))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.knowledge.filter_kind = KnowledgeFilterKind::All;
                        this.knowledge.filter_tag = None;
                        this.knowledge.refresh_visible_docs();
                        cx.notify();
                    }))
                    .child(space_name),
            );
        if let Some(rel_path) = ks.selected_rel_path.as_deref() {
            let (crumb_dir, crumb_stem) = match rel_path.rsplit_once('/') {
                Some((dir, file)) => (Some(dir), file.trim_end_matches(".md")),
                None => (None, rel_path.trim_end_matches(".md")),
            };
            if let Some(dir) = crumb_dir {
                let dir_s = dir.to_string();
                let dir_filter = match dir.split('/').next().unwrap_or("") {
                    "runbooks" => Some(KnowledgeFilterKind::Runbook),
                    "clips" => Some(KnowledgeFilterKind::Clip),
                    "feeds" => Some(KnowledgeFilterKind::Feed),
                    _ => None,
                };
                let mut dir_el = div()
                    .id("kn-crumb-dir")
                    .flex_none()
                    .whitespace_nowrap()
                    .child(dir_s);
                if let Some(fk) = dir_filter {
                    dir_el = dir_el
                        .cursor_pointer()
                        .hover(move |s| s.text_color(crumb_hover))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.knowledge.filter_kind = fk;
                            this.knowledge.filter_tag = None;
                            this.knowledge.refresh_visible_docs();
                            cx.notify();
                        }));
                }
                crumb = crumb
                    .child(icon_12(Icon::ChevronRight, pal.text_3))
                    .child(dir_el);
            }
            crumb = crumb.child(icon_12(Icon::ChevronRight, pal.text_3)).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(pal.text_1)
                    .child(crumb_stem.to_string()),
            );
        }
        crumb.into_any_element()
    };

    let mut mode_seg = seg_container(pal).child(
        seg_item(
            "kn-mode-read",
            "阅读",
            ks.pane_mode == KnowledgePaneMode::Reader,
            pal,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            if this.knowledge.pane_mode != KnowledgePaneMode::Reader
                && this.knowledge.is_editor_dirty(cx)
            {
                this.knowledge.save_current_document(window, cx);
            }
            this.knowledge.pane_mode = KnowledgePaneMode::Reader;
            this.knowledge.wikilink_picker_open = false;
            cx.notify();
        })),
    );
    if !compact {
        mode_seg = mode_seg.child(
            seg_item(
                "kn-mode-split",
                if editor_dirty && ks.pane_mode == KnowledgePaneMode::SplitPreview {
                    "双栏 ·"
                } else {
                    "双栏"
                },
                ks.pane_mode == KnowledgePaneMode::SplitPreview,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.knowledge.pane_mode = KnowledgePaneMode::SplitPreview;
                this.knowledge.reader_sel = None;
                this.knowledge
                    .editor_body_input
                    .update(cx, |i, cx| i.focus(window, cx));
                cx.notify();
            })),
        );
    }
    mode_seg = mode_seg.child(
        seg_item(
            "kn-mode-edit",
            if editor_dirty && ks.pane_mode == KnowledgePaneMode::Editor {
                "编辑 ·"
            } else {
                "编辑"
            },
            ks.pane_mode == KnowledgePaneMode::Editor,
            pal,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.knowledge.pane_mode = KnowledgePaneMode::Editor;
            this.knowledge.reader_sel = None;
            this.knowledge
                .editor_body_input
                .update(cx, |i, cx| i.focus(window, cx));
            cx.notify();
        })),
    );

    let is_fav = ks
        .selected_parsed
        .as_ref()
        .is_some_and(|p| p.frontmatter.favorite);
    let fav_btn = (!compact && ks.selected_doc_id.is_some()).then(|| {
        let hover_bg = pal.raise;
        div()
            .id("kn-tb-fav")
            .flex()
            .flex_none()
            .size(px(28.0))
            .items_center()
            .justify_center()
            .rounded(dim::RAD_BTN)
            .bg(if is_fav {
                pal.raise_2
            } else {
                Hsla::transparent_black()
            })
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .tooltip(tip(if is_fav { "取消收藏" } else { "加入收藏" }))
            .on_click(cx.listener(|this, _, window, cx| {
                this.knowledge.toggle_current_favorite(window, cx);
                cx.notify();
            }))
            .child(icon_16(
                Icon::Bookmark,
                if is_fav { pal.accent_ink } else { pal.text_3 },
            ))
    });

    // Only surface Disk Sync button on the toolbar when external disk edits are pending
    let sync_disk_btn = (!compact && ks.disk_dirty).then(|| {
        v3_btn(
            "kn-tb-sync-disk",
            "同步",
            Some(Icon::Sync),
            BtnKind::Secondary,
            false,
            pal,
        )
        .child(status_dot(true, pal))
        .on_click(cx.listener(|this, _, window, cx| {
            this.knowledge.sync_disk_from_workspace(window, cx);
            cx.notify();
        }))
    });

    let clip_open = ks.active_drawer == KnowledgeDrawer::ClipUrl;
    let clip_btn = (!compact).then(|| {
        v3_btn(
            "kn-tb-clip",
            if ks.clip_busy { "抓取中" } else { "剪藏" },
            Some(Icon::Scissors),
            if clip_open {
                BtnKind::Active
            } else {
                BtnKind::Ghost
            },
            false,
            pal,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            if this.knowledge.active_drawer == KnowledgeDrawer::ClipUrl {
                this.knowledge.active_drawer = KnowledgeDrawer::None;
            } else {
                this.knowledge.active_drawer = KnowledgeDrawer::ClipUrl;
                this.knowledge
                    .clip_url_input
                    .update(cx, |i, cx| i.focus(window, cx));
            }
            this.knowledge.close_popovers();
            cx.notify();
        }))
    });

    let hl_open = ks.active_drawer == KnowledgeDrawer::Highlights;
    let hl_count = ks.selected_highlights.len();
    let hl_btn = (!compact).then(|| {
        v3_btn(
            "kn-tb-hl",
            "划线",
            Some(Icon::Highlighter),
            if hl_open {
                BtnKind::Active
            } else {
                BtnKind::Ghost
            },
            false,
            pal,
        )
        .when(hl_count > 0, |el| {
            el.child(
                div()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(hl_count.to_string()),
            )
        })
        .on_click(cx.listener(|this, _, _, cx| {
            this.knowledge.active_drawer =
                if this.knowledge.active_drawer == KnowledgeDrawer::Highlights {
                    KnowledgeDrawer::None
                } else {
                    KnowledgeDrawer::Highlights
                };
            this.knowledge.close_popovers();
            cx.notify();
        }))
    });

    let rag_open = ks.active_drawer == KnowledgeDrawer::RagChat;
    let ask_btn = (!compact).then(|| {
        v3_btn(
            "kn-tb-ask",
            "问这篇",
            Some(Icon::MessageSquare),
            if rag_open {
                BtnKind::Active
            } else {
                BtnKind::Ghost
            },
            false,
            pal,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            if this.knowledge.active_drawer == KnowledgeDrawer::RagChat {
                this.knowledge.active_drawer = KnowledgeDrawer::None;
            } else {
                if this.knowledge.selected_doc_id.is_some() {
                    this.knowledge.rag_scope = RagScope::CurrentDoc;
                } else {
                    this.knowledge.rag_scope = RagScope::Space;
                }
                this.knowledge.active_drawer = KnowledgeDrawer::RagChat;
                this.knowledge
                    .rag_question_input
                    .update(cx, |i, cx| i.focus(window, cx));
            }
            this.knowledge.close_popovers();
            cx.notify();
        }))
    });

    let share_open = ks.active_drawer == KnowledgeDrawer::Share;
    let share_btn = (!compact
        && app.config.sync.is_server_bound()
        && ks.selected_doc_id.is_some())
    .then(|| {
        v3_btn(
            "kn-tb-share",
            "分享",
            Some(Icon::Link),
            if share_open {
                BtnKind::Active
            } else {
                BtnKind::Ghost
            },
            false,
            pal,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            if this.knowledge.active_drawer == KnowledgeDrawer::Share {
                this.knowledge.active_drawer = KnowledgeDrawer::None;
            } else {
                this.knowledge.active_drawer = KnowledgeDrawer::Share;
                super::share_drawer::start_refresh_shares_task(this, cx);
            }
            this.knowledge.close_popovers();
            cx.notify();
        }))
    });

    let more_btn = icon_btn_tip(
        "kn-tb-more",
        Icon::MoreHorizontal,
        ks.more_menu_open,
        "更多操作",
        None,
        pal,
    )
        .on_click(cx.listener(|this, _, _, cx| {
            let next = !this.knowledge.more_menu_open;
            this.knowledge.close_popovers();
            this.knowledge.more_menu_open = next;
            cx.notify();
        }));

    let top_bar = toolbar(pal)
        .gap(px(8.0))
        .child(left_hdr)
        .child(mode_seg)
        .when_some(fav_btn, |el, b| el.child(b))
        .when_some(sync_disk_btn, |el, b| el.child(b))
        .when_some(clip_btn, |el, b| el.child(b))
        .when_some(hl_btn, |el, b| el.child(b))
        .when_some(ask_btn, |el, b| el.child(b))
        .when_some(share_btn, |el, b| el.child(b))
        .child(more_btn);

    let body_area: AnyElement = match &ks.selected_parsed {
        None => v_flex()
            .flex_1()
            .size_full()
            .items_center()
            .justify_center()
            .gap(px(12.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .line_height(px(20.0))
                    .text_color(pal.text_3)
                    .child("在左侧选择一篇笔记，或新建内容"),
            )
            .child(
                h_flex()
                    .px(px(16.0))
                    .gap(px(8.0))
                    .flex_wrap()
                    .justify_center()
                    .child(
                        v3_btn(
                            "kn-empty-note",
                            "新建笔记",
                            Some(Icon::Plus),
                            BtnKind::Primary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.knowledge.create_document(KnowledgeKind::Note, window, cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        v3_btn(
                            "kn-empty-rb",
                            "新建 Runbook",
                            Some(Icon::SquareTerminal),
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.knowledge
                                .create_document(KnowledgeKind::Runbook, window, cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        v3_btn(
                            "kn-empty-clip",
                            "网页剪藏",
                            Some(Icon::Scissors),
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.knowledge.active_drawer = KnowledgeDrawer::ClipUrl;
                            this.knowledge
                                .clip_url_input
                                .update(cx, |i, cx| i.focus(window, cx));
                            cx.notify();
                        })),
                    ),
            )
            .into_any_element(),
        Some(parsed) => match ks.pane_mode {
            KnowledgePaneMode::Reader => render_reader_body(app, parsed, compact, pal, cx),
            KnowledgePaneMode::SplitPreview if !compact => {
                render_split_preview_body(app, parsed, pal, cx)
            }
            KnowledgePaneMode::SplitPreview | KnowledgePaneMode::Editor => {
                render_editor_body(app, pal, cx)
            }
        },
    };

    // Dropdown menu for `更多` with click-outside backdrop dismissal
    let more_menu = if ks.more_menu_open {
        let has_doc = ks.selected_doc_id.is_some();
        let cur_doc_id = ks.selected_doc_id.clone().unwrap_or_default();
        let confirming_del = has_doc
            && ks.confirm_delete_doc_id.as_deref() == Some(cur_doc_id.as_str());
        let is_read = ks.selected_doc_is_read;
        let is_priv = ks
            .selected_parsed
            .as_ref()
            .is_some_and(|p| p.frontmatter.ai_exclude);
        let has_source_url = ks
            .selected_parsed
            .as_ref()
            .is_some_and(|p| !p.frontmatter.source_url.trim().is_empty());
        let doc_abs_path = ks
            .selected_rel_path
            .as_ref()
            .map(|r| ks.active_space().root_dir.join(r));
        let outline_open = ks.active_drawer == KnowledgeDrawer::Outline;
        let versions_open = ks.active_drawer == KnowledgeDrawer::Versions;
        let graph_open = ks.active_drawer == KnowledgeDrawer::Graph;
        let ver_count = ks.selected_versions.len();

        let mut menu = v_flex()
            .id("kn-more-menu")
            .w(px(224.0))
            .max_h_full()
            .p(px(4.0))
            .gap(px(2.0))
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line_2)
            .shadow_lg()
            .occlude()
            .on_click(|_, _, cx| cx.stop_propagation())
            .when(compact && has_doc, |el| {
                el.child(
                    sidebar_row(
                        "kn-m-compact-fav",
                        Some(Icon::Bookmark),
                        if is_fav { "取消收藏" } else { "加入收藏" },
                        None,
                        is_fav,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.confirm_delete_doc_id = None;
                        this.knowledge.toggle_current_favorite(window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    sidebar_row(
                        "kn-m-compact-hl",
                        Some(Icon::Highlighter),
                        "划线与批注",
                        (hl_count > 0).then(|| SharedString::from(hl_count.to_string())),
                        hl_open,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.confirm_delete_doc_id = None;
                        this.knowledge.active_drawer =
                            if this.knowledge.active_drawer == KnowledgeDrawer::Highlights {
                                KnowledgeDrawer::None
                            } else {
                                KnowledgeDrawer::Highlights
                            };
                        cx.notify();
                    })),
                )
                .child(
                    sidebar_row(
                        "kn-m-compact-rag",
                        Some(Icon::MessageSquare),
                        "问这篇",
                        None,
                        rag_open,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.confirm_delete_doc_id = None;
                        this.knowledge.rag_scope = RagScope::CurrentDoc;
                        this.knowledge.active_drawer = KnowledgeDrawer::RagChat;
                        this.knowledge
                            .rag_question_input
                            .update(cx, |i, cx| i.focus(window, cx));
                        cx.notify();
                    })),
                )
                .when(app.config.sync.is_server_bound(), |el| {
                    el.child(
                        sidebar_row(
                            "kn-m-compact-share",
                            Some(Icon::Link),
                            "安全分享",
                            None,
                            share_open,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.more_menu_open = false;
                            this.knowledge.confirm_delete_doc_id = None;
                            this.knowledge.active_drawer = KnowledgeDrawer::Share;
                            super::share_drawer::start_refresh_shares_task(this, cx);
                            cx.notify();
                        })),
                    )
                })
                .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            })
            .child(
                sidebar_row(
                    "kn-m-outline",
                    Some(Icon::List),
                    "文档大纲",
                    None,
                    outline_open,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.more_menu_open = false;
                    this.knowledge.confirm_delete_doc_id = None;
                    this.knowledge.active_drawer =
                        if this.knowledge.active_drawer == KnowledgeDrawer::Outline {
                            KnowledgeDrawer::None
                        } else {
                            KnowledgeDrawer::Outline
                        };
                    cx.notify();
                })),
            )
            .when(has_doc, |el| {
                el.child(
                    sidebar_row(
                        "kn-m-versions",
                        Some(Icon::History),
                        "历史版本",
                        (ver_count > 0).then(|| SharedString::from(ver_count.to_string())),
                        versions_open,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.active_drawer =
                            if this.knowledge.active_drawer == KnowledgeDrawer::Versions {
                                KnowledgeDrawer::None
                            } else {
                                KnowledgeDrawer::Versions
                            };
                        cx.notify();
                    })),
                )
            })
            .child(
                sidebar_row(
                    "kn-m-graph",
                    Some(Icon::Network),
                    "双链关系",
                    None,
                    graph_open,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.more_menu_open = false;
                    if this.knowledge.active_drawer == KnowledgeDrawer::Graph {
                        this.knowledge.active_drawer = KnowledgeDrawer::None;
                    } else {
                        this.knowledge.refresh_graph();
                        this.knowledge.active_drawer = KnowledgeDrawer::Graph;
                    }
                    cx.notify();
                })),
            )
            .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(
                sidebar_row("kn-m-note", Some(Icon::FileText), "新建笔记", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.create_document(KnowledgeKind::Note, window, cx);
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row(
                    "kn-m-rb",
                    Some(Icon::SquareTerminal),
                    "新建 Runbook",
                    None,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.knowledge.more_menu_open = false;
                    this.knowledge
                        .create_document(KnowledgeKind::Runbook, window, cx);
                    cx.notify();
                })),
            )
            .child(
                sidebar_row("kn-m-clip", Some(Icon::Scissors), "网页剪藏", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.active_drawer = KnowledgeDrawer::ClipUrl;
                        this.knowledge
                            .clip_url_input
                            .update(cx, |i, cx| i.focus(window, cx));
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row("kn-m-rss", Some(Icon::Rss), "订阅管理", None, false, pal).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.active_drawer = KnowledgeDrawer::RssFeeds;
                        cx.notify();
                    }),
                ),
            )
            .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(
                sidebar_row(
                    "kn-m-hybrid",
                    Some(Icon::Zap),
                    "混合语义检索",
                    Some(SharedString::from(if ks.hybrid_search_enabled {
                        "开"
                    } else {
                        "关"
                    })),
                    ks.hybrid_search_enabled,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.more_menu_open = false;
                    this.knowledge.hybrid_search_enabled = !this.knowledge.hybrid_search_enabled;
                    this.knowledge.hybrid_hits_cache = None;
                    this.knowledge.refresh_visible_docs();
                    if this.knowledge.hybrid_search_enabled
                        && !this.knowledge.search_query.trim().is_empty()
                    {
                        start_hybrid_search_task(this, cx);
                        return;
                    }
                    this.knowledge.status_msg = if this.knowledge.hybrid_search_enabled {
                        "已开启语义混合检索".into()
                    } else {
                        "已切换为本机全文检索".into()
                    };
                    cx.notify();
                })),
            )
            .child(
                sidebar_row(
                    "kn-m-embed",
                    Some(Icon::Layers),
                    if ks.embedding_busy {
                        "更新索引中"
                    } else {
                        "更新语义索引"
                    },
                    None,
                    ks.embedding_busy,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.more_menu_open = false;
                    start_embedding_index_task(this, cx);
                })),
            )
            .child(
                sidebar_row("kn-m-sync-disk", Some(Icon::Sync), "同步磁盘", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.sync_disk_from_workspace(window, cx);
                        cx.notify();
                    })),
            );

        if has_doc {
            menu = menu
                .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
                .when(has_source_url, |el| {
                    el.child(
                        sidebar_row(
                            "kn-m-resync",
                            Some(Icon::Sync),
                            if ks.resync_busy {
                                "重新抓取中"
                            } else {
                                "重新抓取原文"
                            },
                            None,
                            ks.resync_busy,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.more_menu_open = false;
                            start_resync_doc_task(this, cx);
                        })),
                    )
                })
                .child(
                    sidebar_row(
                        "kn-m-read",
                        Some(if is_read { Icon::BookOpen } else { Icon::Check }),
                        if is_read { "标为未读" } else { "标为已读" },
                        None,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.toggle_current_doc_read();
                        cx.notify();
                    })),
                )
                .child(
                    sidebar_row(
                        "kn-m-priv",
                        Some(Icon::EyeOff),
                        if is_priv {
                            "取消仅本机"
                        } else {
                            "设为仅本机"
                        },
                        None,
                        is_priv,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.more_menu_open = false;
                        this.knowledge.toggle_current_ai_exclude(window, cx);
                        cx.notify();
                    })),
                )
                .when_some(doc_abs_path, |el, path| {
                    el.child(
                        sidebar_row(
                            "kn-m-reveal",
                            Some(Icon::FolderOpen),
                            "在文件夹显示",
                            None,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.knowledge.more_menu_open = false;
                            cx.reveal_path(&path);
                            cx.notify();
                        })),
                    )
                })
                .child(
                    sidebar_row("kn-m-zip", Some(Icon::Download), "导出归档", None, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.more_menu_open = false;
                            this.knowledge.export_current_zip();
                            cx.notify();
                        })),
                )
                .child(
                    h_flex()
                        .id("kn-m-delete")
                        .flex_none()
                        .w_full()
                        .min_h(dim::ROW_H)
                        .px(px(8.0))
                        .gap(px(8.0))
                        .items_center()
                        .rounded(dim::RAD_ROW)
                        .bg(if confirming_del {
                            pal.danger_tint
                        } else {
                            Hsla::transparent_black()
                        })
                        .text_size(px(13.0))
                        .text_color(if confirming_del {
                            pal.danger
                        } else {
                            pal.text_2
                        })
                        .cursor_pointer()
                        .hover({
                            let hbg = pal.danger_tint;
                            move |s| s.bg(hbg)
                        })
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if this.knowledge.confirm_delete_doc_id.as_deref()
                                == Some(cur_doc_id.as_str())
                            {
                                this.knowledge.more_menu_open = false;
                                this.knowledge.delete_current_document(window, cx);
                            } else {
                                this.knowledge.confirm_delete_doc_id = Some(cur_doc_id.clone());
                            }
                            cx.notify();
                        }))
                        .child(icon_16(
                            Icon::Trash,
                            if confirming_del {
                                pal.danger
                            } else {
                                pal.text_3
                            },
                        ))
                        .child(if confirming_del {
                            "再次点击确认删除"
                        } else {
                            "删除笔记"
                        }),
                );
        }
        Some(
            div()
                .id("kn-more-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .justify_end()
                .items_start()
                .pt(px(48.0))
                .pb(px(12.0))
                .pr(px(12.0))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.more_menu_open = false;
                    this.knowledge.confirm_delete_doc_id = None;
                    cx.notify();
                }))
                .child(menu.overflow_y_scrollbar()),
        )
    } else {
        None
    };

    let drawer = if ks.active_drawer != KnowledgeDrawer::None {
        Some(render_drawer(app, pal, cx))
    } else {
        None
    };

    let doc_find_bar = if ks.doc_find_open {
        let matches = ks.doc_find_match_lines(cx);
        let has_q = !ks.doc_find_input.read(cx).value().trim().is_empty();
        let match_lbl = if !has_q {
            String::new()
        } else if matches.is_empty() {
            "无匹配".to_string()
        } else {
            format!("{} / {}", ks.doc_find_match_idx.min(matches.len() - 1) + 1, matches.len())
        };
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .h(px(40.0))
                .px(px(16.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.bg_2)
                .border_b_1()
                .border_color(pal.line)
                .child(icon_14(Icon::Search, pal.text_3))
                .child(
                    div()
                        .flex_1()
                        .max_w(px(280.0))
                        .min_w(px(120.0))
                        .child(v3_input_sm(&ks.doc_find_input, pal.bg_1, false)),
                )
                .when(!match_lbl.is_empty(), |el| {
                    el.child(
                        div()
                            .flex_none()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(match_lbl),
                    )
                })
                .child(
                    icon_btn_tip("kn-find-prev", Icon::ChevronLeft, false, "上一处匹配", None, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.step_doc_find(-1, cx);
                            cx.notify();
                        })),
                )
                .child(
                    icon_btn_tip("kn-find-next", Icon::ChevronRight, false, "下一处匹配", None, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.step_doc_find(1, cx);
                            cx.notify();
                        })),
                )
                .child(div().flex_1())
                .child(
                    icon_btn_tip("kn-find-close", Icon::X, false, "关闭页内查找", Some("Esc"), pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.close_doc_find();
                            cx.notify();
                        })),
                ),
        )
    } else {
        None
    };

    div()
        .key_context("KnowledgeWorkspace")
        .track_focus(&ks.reader_focus)
        .on_key_down(cx.listener(|this, e: &KeyDownEvent, window, cx| {
            let key = e.keystroke.key.as_str();
            let cmd = e.keystroke.modifiers.platform || e.keystroke.modifiers.control;
            if cmd && key.eq_ignore_ascii_case("c") {
                if let Some(sel) = this.knowledge.reader_sel.as_ref().filter(|s| s.has_non_empty()) {
                    let txt = sel.text.clone();
                    cx.write_to_clipboard(ClipboardItem::new_string(txt));
                    this.push_toast(NotificationType::Info, "已复制选中文本", window, cx);
                    cx.stop_propagation();
                }
            } else if key == "escape" && this.knowledge.reader_sel.is_some() {
                this.knowledge.reader_sel = None;
                cx.stop_propagation();
                cx.notify();
            }
        }))
        .relative()
        .size_full()
        .overflow_hidden()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                let mut changed = false;
                if this.knowledge.space_menu_open {
                    this.knowledge.close_popovers();
                    changed = true;
                }
                if this.knowledge.wikilink_picker_open {
                    this.knowledge.wikilink_picker_open = false;
                    changed = true;
                }
                if this.knowledge.reader_sel.is_some() {
                    this.knowledge.reader_sel = None;
                    changed = true;
                }
                if changed {
                    cx.notify();
                }
            }),
        )
        .child(
            v_flex()
                .size_full()
                .overflow_hidden()
                .child(top_bar)
                .when_some(doc_find_bar, |el, b| el.child(b))
                .child(
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .overflow_hidden()
                        .child(body_area),
                ),
        )
        .when_some(drawer, |el, d| el.child(d))
        .when_some(more_menu, |el, m| el.child(m))
        .into_any_element()
}

/// Renders one aligned `.blk` row (fluid up to 680px prose + optional 40px gap + 240px margin note).
fn blk_row(main_el: AnyElement, note_el: Option<AnyElement>, show_margin: bool, mt_px: f32) -> Div {
    let mut row = h_flex()
        .flex_none()
        .w_full()
        .mt(px(mt_px))
        .items_start();
    if show_margin {
        row = row
            .gap(px(40.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .max_w(dim::READER_COL_W)
                    .child(main_el),
            )
            .child(
                div()
                    .w(dim::NOTE_COL_W)
                    .flex_none()
                    .when_some(note_el, |el, n| el.child(n)),
            );
    } else {
        row = row.child(div().flex_1().min_w_0().child(main_el));
    }
    row
}

fn render_margin_note(
    hl: &Highlight,
    idx: usize,
    is_active: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let (_, ink) = highlight_wash_and_ink(hl.color, pal);
    let body_text = if hl.note.is_empty() {
        format!("“{}”", hl.quote)
    } else {
        hl.note.clone()
    };
    let ts = hl
        .updated_at
        .with_timezone(&Local)
        .format("%m 月 %d 日 %H:%M")
        .to_string();
    let hl_id = hl.id.clone();
    let hover_bg = pal.raise;

    div()
        .id(("kn-margin-note", idx))
        .flex()
        .flex_row()
        .w_full()
        .overflow_hidden()
        .p(px(6.0))
        .mx(px(-6.0))
        .gap(px(12.0))
        .rounded(dim::RAD_ROW)
        .bg(if is_active {
            pal.raise
        } else {
            Hsla::transparent_black()
        })
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .on_click(cx.listener(move |this, _, window, cx| {
            this.knowledge.start_edit_highlight(&hl_id, window, cx);
            cx.notify();
        }))
        .child(
            div()
                .flex_none()
                .w(px(2.0))
                .my(px(4.0))
                .rounded(px(1.0))
                .bg(ink),
        )
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_2)
                        .child(body_text),
                )
                .child(
                    div()
                        .mt(px(4.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(ts),
                ),
        )
        .into_any_element()
}

/// Renders the per-parameter live Runbook inputs bar (`lines [100]`, `seconds [5]`, `重置`).
fn render_live_param_bar(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Option<AnyElement> {
    if ks.runbook_param_fields.is_empty() {
        return None;
    }
    let modified = ks.has_modified_runbook_params(cx);
    let mut bar = h_flex()
        .w_full()
        .min_h(px(40.0))
        .px(px(12.0))
        .py(px(6.0))
        .gap(px(10.0))
        .flex_wrap()
        .items_center()
        .rounded(dim::RAD_ROW)
        .bg(pal.bg_2)
        .border_1()
        .border_color(if modified { pal.accent_border } else { pal.line })
        .child(
            h_flex()
                .flex_none()
                .gap(px(6.0))
                .items_center()
                .child(icon_14(Icon::PencilLine, pal.accent_ink))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("参数"),
                ),
        );

    for (key, _def, inp) in &ks.runbook_param_fields {
        bar = bar.child(
            h_flex()
                .flex_none()
                .h(px(28.0))
                .pl(px(8.0))
                .pr(px(4.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.line)
                .child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.accent_ink)
                        .child(key.clone()),
                )
                .child(
                    div()
                        .w(px(96.0))
                        .h_full()
                        .child(bare_input_slot(inp)),
                ),
        );
    }

    if modified {
        bar = bar.child(div().flex_1()).child(
            v3_btn("kn-rb-param-reset", "重置", None, BtnKind::Ghost, false, pal).on_click(
                cx.listener(|this, _, window, cx| {
                    this.knowledge.reset_runbook_params(window, cx);
                    cx.notify();
                }),
            ),
        );
    }

    Some(bar.into_any_element())
}

fn active_target_hints(app: &AtelierApp) -> (Option<String>, Option<String>) {
    let ssh_hint = app
        .ssh
        .active_tab()
        .map(|t| t.title.clone())
        .or_else(|| app.ssh.store.hosts.first().map(|h| h.name.clone()));
    let db_hint = app.database.current_connection().map(|c| c.config.name.clone());
    (ssh_hint, db_hint)
}

fn render_reader_body(
    app: &AtelierApp,
    parsed: &ParsedDocument,
    compact: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let fm = &parsed.frontmatter;
    let located_blocks = parse_markdown_blocks_with_lines(&parsed.body);
    let space_root = ks.active_space().root_dir.clone();
    let rel_path = ks
        .selected_rel_path
        .clone()
        .unwrap_or_else(|| format!("{}.md", fm.id));
    let show_margin = !compact && !ks.selected_highlights.is_empty();
    let is_runbook = fm.kind == KnowledgeKind::Runbook;
    let overrides = ks.effective_runbook_overrides(cx);
    let (ssh_hint, db_hint) = active_target_hints(app);

    let hover_fg = pal.text_1;
    let mut by_line = h_flex()
        .mt(px(8.0))
        .gap(px(14.0))
        .flex_wrap()
        .items_center()
        .text_size(px(13.0))
        .line_height(px(20.0))
        .text_color(pal.text_3)
        .child(kind_display_label(fm.kind));

    if !fm.project.is_empty() {
        let proj_cl = fm.project.clone();
        by_line = by_line.child(
            div()
                .id("kn-doc-proj")
                .cursor_pointer()
                .hover(move |s| s.text_color(hover_fg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_active_project(Some(proj_cl.clone()));
                    cx.notify();
                }))
                .child(app.project_label_for(&fm.project)),
        );
    }

    by_line = by_line.child(format_relative_time(fm.updated_at, Utc::now()));

    let ver_count = ks.selected_versions.len();
    by_line = by_line.child(
        div()
            .id("kn-doc-rev")
            .font_family(mono_font_family())
            .text_size(px(12.0))
            .cursor_pointer()
            .hover(move |s| s.text_color(hover_fg))
            .on_click(cx.listener(|this, _, window, cx| {
                if this.knowledge.active_drawer == KnowledgeDrawer::Versions {
                    this.knowledge.close_active_drawer(window, cx);
                } else {
                    this.knowledge.close_active_drawer(window, cx);
                    this.knowledge.active_drawer = KnowledgeDrawer::Versions;
                }
                cx.notify();
            }))
            .child(if ver_count > 0 {
                format!("v{} · {} 历史", fm.revision, ver_count)
            } else {
                format!("v{}", fm.revision)
            }),
    );

    if !ks.selected_backlinks.is_empty() {
        by_line = by_line.child(
            div()
                .id("kn-doc-backlinks-btn")
                .cursor_pointer()
                .hover(move |s| s.text_color(hover_fg))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.knowledge.close_active_drawer(window, cx);
                    this.knowledge.refresh_graph();
                    this.knowledge.active_drawer = KnowledgeDrawer::Graph;
                    cx.notify();
                }))
                .child(format!("{} 个反向链接", ks.selected_backlinks.len())),
        );
    }

    if fm.ai_exclude {
        by_line = by_line.child(
            h_flex()
                .gap(px(4.0))
                .items_center()
                .text_color(pal.text_2)
                .child(icon_14(Icon::EyeOff, pal.text_3))
                .child("仅本机 · 不发给 AI"),
        );
    }

    for (ti, tag) in fm.tags.iter().take(6).enumerate() {
        let tag_cl = tag.clone();
        by_line = by_line.child(
            div()
                .id(("kn-doc-tag", ti))
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .cursor_pointer()
                .hover(move |s| s.text_color(hover_fg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.knowledge.filter_tag = Some(tag_cl.clone());
                    this.knowledge.refresh_visible_docs();
                    cx.notify();
                }))
                .child(format!("#{tag}")),
        );
    }

    // Optional source URL strip for clipped/RSS articles
    let source_bar = (!fm.source_url.trim().is_empty()).then(|| {
        let src_url = fm.source_url.trim().to_owned();
        let src_open = src_url.clone();
        let src_label = if !fm.source_name.is_empty() {
            format!("{} · {}", fm.source_name, src_url)
        } else {
            src_url
        };
        h_flex()
            .mt(px(10.0))
            .h(px(32.0))
            .px(px(10.0))
            .gap(px(8.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line)
            .child(icon_14(Icon::Globe, pal.text_3))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(src_label),
            )
            .child(
                v3_btn(
                    "kn-src-open",
                    "打开原文",
                    Some(Icon::ExternalLink),
                    BtnKind::Ghost,
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if is_safe_http_url(&src_open) {
                        cx.open_url(&src_open);
                    } else {
                        this.knowledge.status_msg =
                            "来源链接协议不受支持（仅允许打开 http / https 网址）".into();
                        cx.notify();
                    }
                })),
            )
            .when(!compact, |el| {
                el.child(
                    v3_btn(
                        "kn-src-resync",
                        if ks.resync_busy { "抓取中" } else { "重新抓取" },
                        Some(Icon::Sync),
                        BtnKind::Ghost,
                        false,
                        pal,
                    )
                    .when(ks.resync_busy, |b| b.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        start_resync_doc_task(this, cx);
                    })),
                )
            })
    });

    let header_el = v_flex()
        .w_full()
        .child(
            div()
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child(rel_path),
        )
        .child(
            div()
                .mt(px(8.0))
                .text_size(if compact { px(22.0) } else { px(28.0) })
                .line_height(if compact { px(32.0) } else { px(36.0) })
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.text_1)
                .child(fm.title.clone()),
        )
        .child(by_line)
        .when_some(source_bar, |el, sb| el.child(sb))
        .into_any_element();

    let mut article = v_flex()
        .w_full()
        .max_w(if show_margin {
            px(960.0)
        } else {
            dim::READER_COL_W
        })
        .min_w_0()
        .pb(px(56.0))
        .child(blk_row(header_el, None, show_margin, 0.0));

    if let Some(param_bar) = render_live_param_bar(ks, pal, cx) {
        article = article.child(blk_row(param_bar, None, show_margin, 20.0));
    }

    let mut placed_hl_ids = HashSet::<String>::new();
    let mut rb_idx = 0usize;
    let mut code_idx = 0usize;
    let mut tbl_idx = 0usize;
    let mut h2_num = 0usize;
    let mut margin_idx = 0usize;
    let mut first_body_blk = true;
    let mut saw_first_block = false;

    let total_body_lines = parsed.body.lines().count().max(1) as u32;
    let block_starts: Vec<u32> = located_blocks.iter().map(|lb| lb.start_line).collect();
    let rctx = ReaderTextCtx::for_document(ks, cx);

    for (bidx, LocatedMdBlock { start_line, block }) in located_blocks.into_iter().enumerate() {
        let block_end_line = block_starts
            .get(bidx + 1)
            .map(|&nxt| nxt.saturating_sub(1).max(start_line))
            .unwrap_or(total_body_lines.max(start_line));
        if !saw_first_block {
            saw_first_block = true;
            if let MdBlock::Heading { level: 1, ref text } = block
                && should_skip_leading_h1(&fm.title, text)
            {
                continue;
            }
        }

        let top_gap = if first_body_blk { 28.0 } else { 16.0 };
        first_body_blk = false;
        let is_focused_block = ks
            .focused_line
            .is_some_and(|fl| fl >= start_line && fl <= block_end_line);

        match block {
            MdBlock::Heading { level, text } => {
                let heading_el: AnyElement = if level == 2 && is_runbook {
                    h2_num += 1;
                    let clean_text = strip_leading_step_number(&text).to_string();
                    h_flex()
                        .pt(px(8.0))
                        .gap(px(8.0))
                        .items_baseline()
                        .when(is_focused_block, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(16.0))
                        .line_height(px(24.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(
                            div()
                                .w(px(24.0))
                                .flex_none()
                                .font_family(mono_font_family())
                                .font_weight(FontWeight::NORMAL)
                                .text_color(pal.text_3)
                                .child(format!("{h2_num}")),
                        )
                        .child(div().flex_1().min_w_0().child(clean_text))
                        .into_any_element()
                } else if level == 2 {
                    div()
                        .pt(px(10.0))
                        .when(is_focused_block, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(18.0))
                        .line_height(px(26.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                } else if level == 1 {
                    div()
                        .pt(px(12.0))
                        .when(is_focused_block, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(20.0))
                        .line_height(px(28.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                } else {
                    div()
                        .pt(px(8.0))
                        .when(is_focused_block, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(if level == 3 { px(15.0) } else { px(13.0) })
                        .line_height(px(22.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                };
                article = article.child(blk_row(heading_el, None, show_margin, top_gap));
            }

            MdBlock::Paragraph(text) => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| {
                        highlight_matches_block(
                            h,
                            &parsed.body,
                            start_line,
                            block_end_line,
                            &text,
                            &visible_plain,
                        )
                    })
                    .collect();
                let note_el = if !matched.is_empty() {
                    let mut notes = v_flex().w_full().gap(px(12.0));
                    for h in &matched {
                        placed_hl_ids.insert(h.id.clone());
                        let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
                        notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
                        margin_idx += 1;
                    }
                    Some(notes.into_any_element())
                } else {
                    None
                };

                let para_inner = render_inline_text(
                    ("kn-rd-p-txt", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    pal.text_1,
                    &rctx,
                    pal,
                    cx,
                );

                // Quiet hover micro-actions: 1-click Quote-to-Highlight & Copy Paragraph (zero dead gap!)
                let grp: SharedString = format!("kn-p-grp-{bidx}").into();
                let quote_for_hl = visible_plain.trim().to_owned();
                let quote_for_cp = quote_for_hl.clone();
                let act_hover = pal.raise_2;
                let para_el = div()
                    .id(("kn-rd-p", bidx))
                    .group(grp.clone())
                    .relative()
                    .w_full()
                    .when(is_focused_block, |el| {
                        el.pl(px(10.0))
                            .border_l_2()
                            .border_color(pal.accent)
                    })
                    .child(para_inner)
                    .when(!compact && !quote_for_hl.is_empty(), |el| {
                        el.child(
                            div()
                                .absolute()
                                .top(px(2.0))
                                .right(px(-30.0))
                                .pl(px(4.0))
                                .opacity(0.0)
                                .group_hover(grp, |s| s.opacity(1.0))
                                .child(
                                    v_flex()
                                        .gap(px(2.0))
                                        .p(px(2.0))
                                        .rounded(dim::RAD_BTN)
                                        .bg(pal.bg_2)
                                        .border_1()
                                        .border_color(pal.line)
                                        .child(
                                            div()
                                                .id(("kn-p-hl-btn", bidx))
                                                .flex()
                                                .size(px(22.0))
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(4.0))
                                                .cursor_pointer()
                                                .hover(move |s| s.bg(act_hover))
                                                .tooltip(tip("划线并批注此段"))
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.knowledge.open_highlight_for_quote(
                                                        quote_for_hl.clone(),
                                                        window,
                                                        cx,
                                                    );
                                                    cx.notify();
                                                }))
                                                .child(icon_12(Icon::Highlighter, pal.text_2)),
                                        )
                                        .child(
                                            div()
                                                .id(("kn-p-cp-btn", bidx))
                                                .flex()
                                                .size(px(22.0))
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(4.0))
                                                .cursor_pointer()
                                                .hover(move |s| s.bg(act_hover))
                                                .tooltip(tip("复制整段"))
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        quote_for_cp.clone(),
                                                    ));
                                                    this.push_toast(
                                                        NotificationType::Info,
                                                        "已复制段落",
                                                        window,
                                                        cx,
                                                    );
                                                }))
                                                .child(icon_12(Icon::Copy, pal.text_2)),
                                        ),
                                ),
                        )
                    })
                    .into_any_element();

                article = article.child(blk_row(para_el, note_el, show_margin, top_gap));
            }

            MdBlock::Quote(text) => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| {
                        highlight_matches_block(
                            h,
                            &parsed.body,
                            start_line,
                            block_end_line,
                            &text,
                            &visible_plain,
                        )
                    })
                    .collect();
                let note_el = if !matched.is_empty() {
                    let mut notes = v_flex().w_full().gap(px(12.0));
                    for h in &matched {
                        placed_hl_ids.insert(h.id.clone());
                        let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
                        notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
                        margin_idx += 1;
                    }
                    Some(notes.into_any_element())
                } else {
                    None
                };
                let q_text = render_inline_text(
                    ("kn-rd-q", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    pal.text_2,
                    &rctx,
                    pal,
                    cx,
                );
                let q_el = div()
                    .flex()
                    .flex_row()
                    .w_full()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex_none()
                            .w(px(2.0))
                            .my(px(4.0))
                            .rounded(px(1.0))
                            .bg(pal.line_2),
                    )
                    .child(div().flex_1().min_w_0().child(q_text))
                    .into_any_element();
                article = article.child(blk_row(q_el, note_el, show_margin, top_gap));
            }

            MdBlock::ListItem { depth, text } => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| {
                        highlight_matches_block(
                            h,
                            &parsed.body,
                            start_line,
                            block_end_line,
                            &text,
                            &visible_plain,
                        )
                    })
                    .collect();
                let note_el = if !matched.is_empty() {
                    let mut notes = v_flex().w_full().gap(px(12.0));
                    for h in &matched {
                        placed_hl_ids.insert(h.id.clone());
                        let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
                        notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
                        margin_idx += 1;
                    }
                    Some(notes.into_any_element())
                } else {
                    None
                };
                let content = render_inline_text(
                    ("kn-rd-li", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    pal.text_1,
                    &rctx,
                    pal,
                    cx,
                );
                let li_el = h_flex()
                    .w_full()
                    .pl(px((depth as f32) * 18.0))
                    .gap(px(8.0))
                    .items_start()
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(15.0))
                            .line_height(px(26.0))
                            .text_color(pal.text_3)
                            .child(if depth == 0 { "·" } else { "◦" }),
                    )
                    .child(div().flex_1().min_w_0().child(content))
                    .into_any_element();
                article = article.child(blk_row(li_el, note_el, show_margin, 8.0));
            }

            MdBlock::OrderedListItem { depth, num, text } => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| {
                        highlight_matches_block(
                            h,
                            &parsed.body,
                            start_line,
                            block_end_line,
                            &text,
                            &visible_plain,
                        )
                    })
                    .collect();
                let note_el = if !matched.is_empty() {
                    let mut notes = v_flex().w_full().gap(px(12.0));
                    for h in &matched {
                        placed_hl_ids.insert(h.id.clone());
                        let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
                        notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
                        margin_idx += 1;
                    }
                    Some(notes.into_any_element())
                } else {
                    None
                };
                let content = render_inline_text(
                    ("kn-rd-ol", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    pal.text_1,
                    &rctx,
                    pal,
                    cx,
                );
                let li_el = h_flex()
                    .w_full()
                    .pl(px((depth as f32) * 18.0))
                    .gap(px(8.0))
                    .items_start()
                    .child(
                        div()
                            .flex_none()
                            .min_w(px(20.0))
                            .font_family(mono_font_family())
                            .text_size(px(13.0))
                            .line_height(px(26.0))
                            .text_color(pal.text_3)
                            .child(format!("{num}.")),
                    )
                    .child(div().flex_1().min_w_0().child(content))
                    .into_any_element();
                article = article.child(blk_row(li_el, note_el, show_margin, 8.0));
            }

            MdBlock::TaskItem {
                depth,
                checked,
                text,
                line_idx,
            } => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| {
                        highlight_matches_block(
                            h,
                            &parsed.body,
                            start_line,
                            block_end_line,
                            &text,
                            &visible_plain,
                        )
                    })
                    .collect();
                let note_el = if !matched.is_empty() {
                    let mut notes = v_flex().w_full().gap(px(12.0));
                    for h in &matched {
                        placed_hl_ids.insert(h.id.clone());
                        let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
                        notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
                        margin_idx += 1;
                    }
                    Some(notes.into_any_element())
                } else {
                    None
                };
                let content = render_inline_text(
                    ("kn-rd-task-txt", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    if checked { pal.text_3 } else { pal.text_1 },
                    &rctx,
                    pal,
                    cx,
                );
                let chk_hover = pal.raise_2;
                let chk_box = div()
                    .id(("kn-rd-task-chk", bidx))
                    .flex()
                    .flex_none()
                    .mt(px(5.0))
                    .size(px(16.0))
                    .items_center()
                    .justify_center()
                    .rounded(px(4.0))
                    .border_1()
                    .border_color(if checked { pal.accent_border } else { pal.line_2 })
                    .bg(if checked {
                        pal.raise_2
                    } else {
                        Hsla::transparent_black()
                    })
                    .cursor_pointer()
                    .hover(move |s| s.bg(chk_hover))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge.toggle_task_at_line(line_idx, window, cx);
                        cx.notify();
                    }))
                    .when(checked, |el| el.child(icon_12(Icon::Check, pal.accent_ink)));
                let task_el = h_flex()
                    .w_full()
                    .pl(px((depth as f32) * 18.0))
                    .gap(px(8.0))
                    .items_start()
                    .child(chk_box)
                    .child(div().flex_1().min_w_0().child(content))
                    .into_any_element();
                article = article.child(blk_row(task_el, note_el, show_margin, 8.0));
            }

            MdBlock::HorizontalRule => {
                let hr = div()
                    .w_full()
                    .h(px(1.0))
                    .bg(pal.line)
                    .into_any_element();
                article = article.child(blk_row(hr, None, show_margin, 20.0));
            }

            MdBlock::Table { headers, rows } => {
                let tid = tbl_idx;
                tbl_idx += 1;
                let tbl = render_md_table(tid, &headers, &rows, &rctx, pal, cx);
                article = article.child(blk_row(tbl, None, show_margin, 16.0));
            }

            MdBlock::Code { lang, code } => {
                let cid = code_idx;
                code_idx += 1;
                let copied = ks.is_recently_copied(&format!("kn-rd-code-{cid}"));
                let code_el =
                    render_code_block("kn-rd-code", cid, lang, code, copied, &rctx, pal, cx);
                article = article.child(blk_row(code_el, None, show_margin, 12.0));
            }

            MdBlock::RunbookBlock {
                target_app,
                title,
                code,
                confirm_required,
                params,
            } => {
                let idx_btn = rb_idx;
                rb_idx += 1;
                let hint = if target_app == "ssh" {
                    ssh_hint.clone()
                } else {
                    db_hint.clone()
                };
                let copied = ks.is_recently_copied(&format!("rb-dispatch-rb-{idx_btn}"));
                let rb_card = render_runbook_card(
                    &fm.id,
                    idx_btn,
                    target_app,
                    title,
                    code,
                    confirm_required,
                    params,
                    &overrides,
                    hint,
                    copied,
                    "rb-dispatch",
                    pal,
                    cx,
                );
                article = article.child(blk_row(rb_card, None, show_margin, 12.0));
            }

            MdBlock::Image { alt, src } => {
                let img_el = render_image_block(
                    &space_root,
                    ks.selected_rel_path.as_deref(),
                    &alt,
                    &src,
                    pal,
                );
                article = article.child(blk_row(img_el, None, show_margin, 16.0));
            }
        }
    }

    // Any highlights that didn't match a single paragraph cleanly still appear in a quiet trailing note row
    let leftover: Vec<&Highlight> = ks
        .selected_highlights
        .iter()
        .filter(|h| !placed_hl_ids.contains(&h.id))
        .collect();
    if !leftover.is_empty() && !compact {
        let mut notes = v_flex().w_full().gap(px(12.0));
        for h in leftover {
            let is_act = ks.active_highlight_id.as_deref() == Some(h.id.as_str());
            notes = notes.child(render_margin_note(h, margin_idx, is_act, pal, cx));
            margin_idx += 1;
        }
        article = article.child(blk_row(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("其他划线批注")
                .into_any_element(),
            Some(notes.into_any_element()),
            show_margin,
            24.0,
        ));
    }

    // Outgoing [[wikilinks]] & Backlinks
    if !parsed.links.is_empty() || !ks.selected_backlinks.is_empty() {
        let mut links_row = h_flex()
            .flex_wrap()
            .gap(px(12.0))
            .items_center()
            .text_size(px(13.0))
            .line_height(px(20.0))
            .text_color(pal.text_2)
            .child("相关笔记");

        for (i, link) in parsed.links.iter().enumerate() {
            let target = link.target_raw.clone();
            links_row = links_row.child(
                div()
                    .id(("kn-wl-out", i))
                    .pb(px(1.0))
                    .border_b_1()
                    .border_color(pal.line_2)
                    .text_color(pal.text_1)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge
                            .select_document_by_title_or_id(&target, window, cx);
                        cx.notify();
                    }))
                    .child(link.target_raw.clone()),
            );
        }
        for (i, (bid, btitle)) in ks.selected_backlinks.iter().enumerate() {
            let bid_cl = bid.clone();
            links_row = links_row.child(
                div()
                    .id(("kn-wl-back", i))
                    .pb(px(1.0))
                    .border_b_1()
                    .border_color(pal.line_2)
                    .text_color(pal.text_1)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge.select_document(&bid_cl, window, cx);
                        cx.notify();
                    }))
                    .child(btitle.clone()),
            );
        }
        article = article.child(blk_row(links_row.into_any_element(), None, show_margin, 28.0));
    }

    // GitHub Repository Radar: quick open in browser or 1-click clip repo README into Knowledge Hub
    if !parsed.github_repos.is_empty() {
        let mut repos_row = h_flex()
            .flex_wrap()
            .gap(px(8.0))
            .items_center()
            .text_size(px(13.0))
            .line_height(px(20.0))
            .text_color(pal.text_2)
            .child(
                h_flex()
                    .gap(px(4.0))
                    .items_center()
                    .mr(px(4.0))
                    .child(icon_12(Icon::GitBranch, pal.text_3))
                    .child("关联仓库"),
            );

        let hover_bg = pal.raise;
        for (i, repo) in parsed.github_repos.iter().enumerate() {
            let clean_slug = repo.strip_suffix(".git").unwrap_or(repo.as_str()).to_owned();
            let open_url = format!("https://github.com/{clean_slug}");
            let clip_url = open_url.clone();
            let clip_busy = ks.clip_busy;

            repos_row = repos_row.child(
                h_flex()
                    .items_center()
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .id(("kn-gh-open", i))
                            .h(px(24.0))
                            .px(px(8.0))
                            .gap(px(4.0))
                            .items_center()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_1)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover_bg))
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.open_url(&open_url);
                            }))
                            .child(clean_slug)
                            .child(icon_12(Icon::ExternalLink, pal.text_3)),
                    )
                    .child(div().w(px(1.0)).h(px(14.0)).bg(pal.line))
                    .child(
                        h_flex()
                            .id(("kn-gh-clip", i))
                            .h(px(24.0))
                            .px(px(7.0))
                            .gap(px(3.0))
                            .items_center()
                            .text_size(px(11.0))
                            .text_color(pal.text_2)
                            .cursor_pointer()
                            .when(clip_busy, |el| el.opacity(0.45))
                            .hover(move |s| s.bg(hover_bg))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                start_clip_specific_url_task(this, clip_url.clone(), cx);
                            }))
                            .child(icon_12(Icon::Scissors, pal.text_3))
                            .child("剪藏"),
                    ),
            );
        }
        article = article.child(blk_row(
            repos_row.into_any_element(),
            None,
            show_margin,
            20.0,
        ));
    }

    // Floating 5-color Highlight + Copy + Annotate pill bar anchored above mouse-dragged text
    let sel_toolbar = ks
        .reader_sel
        .as_ref()
        .filter(|s| !s.dragging && s.has_non_empty() && s.allow_highlight)
        .map(|sel| {
            let pane_bounds = ks.reader_pane_bounds.get();
            let pane_w = f32::from(pane_bounds.size.width).max(320.0);
            let pane_h = f32::from(pane_bounds.size.height).max(160.0);
            let rel_x = f32::from(sel.anchor_pos.x - pane_bounds.origin.x);
            let rel_y = f32::from(sel.anchor_pos.y - pane_bounds.origin.y);
            let left_px = (rel_x - 128.0).clamp(12.0, (pane_w - 280.0).max(12.0));
            let top_px = if rel_y > 54.0 {
                (rel_y - 46.0).min(pane_h - 46.0)
            } else {
                (rel_y + 18.0).min(pane_h - 46.0)
            };
            let sel_quote_copy = sel.text.clone();
            let sel_quote_note = sel.text.clone();
            let colors: &[(HighlightColor, &'static str)] = &[
                (HighlightColor::Yellow, "黄色划线"),
                (HighlightColor::Green, "绿色划线"),
                (HighlightColor::Blue, "蓝色划线"),
                (HighlightColor::Pink, "粉色划线"),
                (HighlightColor::Purple, "紫色划线"),
            ];
            let mut bar = h_flex()
                .id("kn-sel-hl-toolbar")
                .absolute()
                .top(px(top_px))
                .left(px(left_px))
                .h(px(34.0))
                .px(px(8.0))
                .gap(px(4.0))
                .items_center()
                .rounded(px(999.0))
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line_2)
                .shadow_lg()
                .occlude()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());
            let hover_dot = pal.raise_2;
            for (ci, &(color, label)) in colors.iter().enumerate() {
                let (_, ink) = highlight_wash_and_ink(color, pal);
                let q = sel.text.clone();
                bar = bar.child(
                    div()
                        .id(("kn-sel-hl-col", ci))
                        .flex()
                        .size(px(22.0))
                        .items_center()
                        .justify_center()
                        .rounded(px(999.0))
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover_dot))
                        .tooltip(tip(label))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if this.knowledge.quick_create_highlight(q.clone(), color, window, cx) {
                                this.push_toast(NotificationType::Success, "已添加划线", window, cx);
                            }
                            cx.notify();
                        }))
                        .child(div().size(px(12.0)).rounded(px(999.0)).bg(ink)),
                );
            }
            bar = bar
                .child(div().w(px(1.0)).h(px(16.0)).mx(px(2.0)).bg(pal.line))
                .child(
                    icon_btn_tip("kn-sel-hl-note", Icon::Highlighter, false, "添加划线批注", None, pal)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.knowledge.reader_sel = None;
                            this.knowledge.open_highlight_for_quote(
                                sel_quote_note.clone(),
                                window,
                                cx,
                            );
                            cx.notify();
                        })),
                )
                .child(
                    icon_btn_tip("kn-sel-hl-copy", Icon::Copy, false, "复制选中文本", Some("⌘C"), pal)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(
                                sel_quote_copy.clone(),
                            ));
                            this.knowledge.reader_sel = None;
                            this.push_toast(
                                NotificationType::Info,
                                "已复制选中文本",
                                window,
                                cx,
                            );
                            cx.notify();
                        })),
                );
            bar
        });

    let bounds_cell = ks.reader_pane_bounds.clone();
    let bounds_tracker = canvas(
        move |bounds, _, _| {
            bounds_cell.set(bounds);
        },
        |_, _, _, _| {},
    )
    .absolute()
    .inset_0();

    div()
        .relative()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .size_full()
        .overflow_hidden()
        .child(bounds_tracker)
        .child(
            div()
                .id("kn-reader-scroll")
                .track_scroll(&ks.reader_scroll)
                .size_full()
                .overflow_y_scroll()
                .child(
                    h_flex()
                        .w_full()
                        .justify_center()
                        .items_start()
                        .pt(if compact { px(24.0) } else { px(36.0) })
                        .px(if compact { px(20.0) } else { px(36.0) })
                        .child(article),
                ),
        )
        .vertical_scrollbar(&ks.reader_scroll)
        .when_some(sel_toolbar, |el, bar| el.child(bar))
        .into_any_element()
}

/// Compact labeled metadata bar shared by SplitPreview and Editor modes.
fn render_editor_meta_bar(
    app: &AtelierApp,
    id_prefix: &'static str,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let ks = &app.knowledge;
    let is_dirty = ks.is_editor_dirty(cx);
    let save_kbd = if cfg!(target_os = "macos") {
        "⌘S"
    } else {
        "⌃S"
    };
    let field_pill = |label: &'static str, inp: &Entity<gpui_component::input::InputState>, w_opt: Option<Pixels>| {
        let mut el = h_flex()
            .h(px(28.0))
            .px(px(8.0))
            .gap(px(6.0))
            .items_center()
            .rounded(dim::RAD_BTN)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line);
        if let Some(w) = w_opt {
            el = el.flex_none().w(w);
        } else {
            el = el.flex_1().min_w(px(160.0));
        }
        el.child(
            div()
                .flex_none()
                .text_size(px(11.0))
                .line_height(px(14.0))
                .text_color(pal.text_3)
                .child(label),
        )
        .child(bare_input_slot(inp))
    };

    h_flex()
        .flex_none()
        .w_full()
        .min_h(px(40.0))
        .px(px(16.0))
        .py(px(6.0))
        .gap(px(8.0))
        .flex_wrap()
        .items_center()
        .border_b_1()
        .border_color(pal.line)
        .child(field_pill("标题", &ks.editor_title_input, None))
        .child({
            let has_projects = !app.config.projects.is_empty();
            let mut pill = field_pill(
                "项目",
                &ks.editor_project_input,
                Some(if has_projects { px(164.0) } else { px(124.0) }),
            );
            if has_projects {
                let cur_p = ks.editor_project_input.read(cx).value().trim().to_owned();
                let mut proj_items = vec![DropdownItem::new(String::new(), "未归属", cur_p.is_empty())];
                for p in &app.config.projects {
                    proj_items.push(DropdownItem::new(
                        p.id.clone(),
                        p.name.clone(),
                        cur_p == p.id,
                    ));
                }
                pill = pill.child(v3_select(
                    SharedString::from(format!("{id_prefix}-proj-sel")),
                    "选",
                    proj_items,
                    pal,
                    cx,
                    |this, picked, window, cx| {
                        this.knowledge
                            .editor_project_input
                            .update(cx, |i, cx| i.set_value(picked, window, cx));
                        cx.notify();
                    },
                ));
            }
            pill
        })
        .child(field_pill("标签", &ks.editor_tags_input, Some(px(156.0))))
        .child({
            let cur_kind = ks.editor_kind;
            let kind_items = vec![
                DropdownItem::new(KnowledgeKind::Note, "笔记", cur_kind == KnowledgeKind::Note),
                DropdownItem::new(
                    KnowledgeKind::Runbook,
                    "Runbook",
                    cur_kind == KnowledgeKind::Runbook,
                ),
                DropdownItem::new(KnowledgeKind::Clip, "剪藏", cur_kind == KnowledgeKind::Clip),
                DropdownItem::new(KnowledgeKind::Feed, "订阅", cur_kind == KnowledgeKind::Feed),
            ];
            v3_select(
                SharedString::from(format!("{id_prefix}-kind-sel")),
                kind_display_label(ks.editor_kind),
                kind_items,
                pal,
                cx,
                |this, picked, _, cx| {
                    this.knowledge.editor_kind = picked;
                    cx.notify();
                },
            )
        })
        .when(is_dirty, |el| {
            el.child(
                v3_btn(
                    SharedString::from(format!("{id_prefix}-revert")),
                    "放弃",
                    None,
                    BtnKind::Ghost,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.knowledge.revert_current_document(window, cx);
                    cx.notify();
                })),
            )
        })
        .child(
            v3_btn(
                SharedString::from(format!("{id_prefix}-save")),
                "保存",
                Some(Icon::Check),
                BtnKind::Primary,
                false,
                pal,
            )
            .child(kbd_on_pri(save_kbd, pal))
            .on_click(cx.listener(|this, _, window, cx| {
                this.knowledge.save_current_document(window, cx);
                cx.notify();
            })),
        )
}

/// Quiet Markdown / Runbook quick-insert toolbar + inline `[[wikilink]]` picker.
fn render_markdown_insert_bar(
    ks: &KnowledgeViewState,
    id_prefix: &'static str,
    body_chars: usize,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let items: &[(&'static str, &'static str, &'static str)] = &[
        ("h2", "H2", "\n## 小节标题\n"),
        ("bold", "粗体", "**重点内容**"),
        ("code", "代码", "\n```bash\n\n```\n"),
        (
            "ssh",
            "SSH 步骤",
            "\n```bash atelier:ssh name=\"排查步骤\" confirm=false\necho {{target:status}}\n```\n",
        ),
        (
            "db",
            "DB 步骤",
            "\n```sql atelier:db name=\"只读查询\" confirm=false\nSELECT * FROM {{table:orders}} LIMIT 20;\n```\n",
        ),
        ("task", "任务", "\n- [ ] 待办事项"),
    ];

    let hover_bg = pal.raise;
    let mut bar = h_flex()
        .flex_none()
        .w_full()
        .min_h(px(34.0))
        .px(px(12.0))
        .py(px(4.0))
        .gap(px(4.0))
        .flex_wrap()
        .items_center()
        .border_b_1()
        .border_color(pal.line);

    for &(key, label, snippet) in items {
        bar = bar.child(
            h_flex()
                .id(SharedString::from(format!("{id_prefix}-ins-{key}")))
                .flex_none()
                .h(px(24.0))
                .px(px(8.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_2)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.knowledge.insert_markdown_snippet(snippet, window, cx);
                    cx.notify();
                }))
                .child(label),
        );
    }

    // Inline [[wikilink]] picker trigger
    let picker_open = ks.wikilink_picker_open;
    bar = bar
        .child(
            h_flex()
                .id(SharedString::from(format!("{id_prefix}-ins-wl")))
                .flex_none()
                .h(px(24.0))
                .px(px(8.0))
                .gap(px(4.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(if picker_open {
                    pal.raise_2
                } else {
                    Hsla::transparent_black()
                })
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(if picker_open { pal.text_1 } else { pal.text_2 })
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.wikilink_picker_open = !this.knowledge.wikilink_picker_open;
                    cx.notify();
                }))
                .child(icon_12(Icon::Link, pal.text_3))
                .child("双链"),
        )
        .child(div().flex_1())
        .child(
            div()
                .flex_none()
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child(format!("{} 字", format_thousands(body_chars))),
        );

    let mut wrap = v_flex().flex_none().w_full().child(bar);
    if picker_open {
        let mut picker_chips = h_flex().w_full().gap(px(6.0)).flex_wrap().items_center().child(
            div()
                .flex_none()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("插入双链："),
        );
        let cur_id = ks.selected_doc_id.as_deref();
        let mut shown = 0usize;
        for (i, d) in ks.all_docs.iter().enumerate() {
            if Some(d.id.as_str()) == cur_id {
                continue;
            }
            let title_ins = format!("[[{}]]", d.title);
            picker_chips = picker_chips.child(
                h_flex()
                    .id(SharedString::from(format!("{id_prefix}-wl-pick-{i}")))
                    .max_w(px(220.0))
                    .h(px(24.0))
                    .px(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_BTN)
                    .border_1()
                    .border_color(pal.line)
                    .text_size(px(12.0))
                    .text_color(pal.text_2)
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.knowledge.wikilink_picker_open = false;
                        this.knowledge
                            .insert_markdown_snippet(&title_ins, window, cx);
                        cx.notify();
                    }))
                    .child(div().min_w_0().truncate().child(d.title.clone())),
            );
            shown += 1;
        }
        if shown == 0 {
            picker_chips = picker_chips.child(
                div()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("当前空间暂无其他可链接笔记"),
            );
        }
        let picker = div()
            .id(SharedString::from(format!("{id_prefix}-wl-scroll")))
            .flex_none()
            .w_full()
            .max_h(px(148.0))
            .overflow_y_scrollbar()
            .px(px(12.0))
            .py(px(8.0))
            .bg(pal.bg_2)
            .border_b_1()
            .border_color(pal.line)
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(picker_chips);
        wrap = wrap.child(picker);
    }
    wrap
}

fn render_split_preview_body(
    app: &AtelierApp,
    parsed: &ParsedDocument,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let live_title = {
        let t = ks.editor_title_input.read(cx).value().trim().to_owned();
        if t.is_empty() {
            parsed.frontmatter.title.clone()
        } else {
            t
        }
    };
    let live_body = ks.editor_body_input.read(cx).value().to_string();
    let live_blocks = parse_markdown_blocks_with_lines(&live_body);
    let space_root = ks.active_space().root_dir.clone();
    let doc_id = parsed.frontmatter.id.clone();
    let is_runbook = ks.editor_kind == KnowledgeKind::Runbook;
    let overrides = ks.effective_runbook_overrides(cx);
    let (ssh_hint, db_hint) = active_target_hints(app);

    let mut preview = v_flex()
        .w_full()
        .max_w(dim::READER_COL_W)
        .gap(px(12.0))
        .pb(px(40.0))
        .child(
            div()
                .text_size(px(24.0))
                .line_height(px(32.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.text_1)
                .child(live_title.clone()),
        );

    let mut rb_idx = 0usize;
    let mut code_idx = 0usize;
    let mut tbl_idx = 0usize;
    let mut h2_num = 0usize;
    let mut saw_first_block = false;
    let rctx = ReaderTextCtx::for_document(ks, cx);

    for (bidx, LocatedMdBlock { start_line, block }) in live_blocks.into_iter().enumerate() {
        if !saw_first_block {
            saw_first_block = true;
            if let MdBlock::Heading { level: 1, ref text } = block
                && should_skip_leading_h1(&live_title, text)
            {
                continue;
            }
        }
        let is_focused = ks.focused_line.is_some_and(|fl| fl == start_line);
        match block {
            MdBlock::Heading { level, text } => {
                let el: AnyElement = if level == 2 && is_runbook {
                    h2_num += 1;
                    let clean_text = strip_leading_step_number(&text).to_string();
                    h_flex()
                        .pt(px(8.0))
                        .gap(px(8.0))
                        .items_baseline()
                        .when(is_focused, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(16.0))
                        .line_height(px(24.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(
                            div()
                                .w(px(20.0))
                                .flex_none()
                                .font_family(mono_font_family())
                                .font_weight(FontWeight::NORMAL)
                                .text_color(pal.text_3)
                                .child(format!("{h2_num}")),
                        )
                        .child(div().flex_1().min_w_0().child(clean_text))
                        .into_any_element()
                } else if level == 2 {
                    div()
                        .pt(px(8.0))
                        .when(is_focused, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(18.0))
                        .line_height(px(26.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                } else if level == 1 {
                    div()
                        .pt(px(8.0))
                        .when(is_focused, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(px(20.0))
                        .line_height(px(28.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                } else {
                    div()
                        .pt(px(4.0))
                        .when(is_focused, |el| {
                            el.px(px(8.0)).py(px(4.0)).rounded(dim::RAD_BTN).bg(pal.raise)
                        })
                        .text_size(if level == 3 { px(15.0) } else { px(13.0) })
                        .line_height(px(22.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(text)
                        .into_any_element()
                };
                preview = preview.child(el);
            }
            MdBlock::Paragraph(text) => {
                let visible_plain = strip_inline_markdown(&text);
                let matched: Vec<&Highlight> = ks
                    .selected_highlights
                    .iter()
                    .filter(|h| highlight_matches_paragraph(h, &text, &visible_plain))
                    .collect();
                let mut para_wrap = v_flex().w_full().gap(px(6.0)).child(render_inline_text(
                    ("kn-sp-p", bidx),
                    &text,
                    &matched,
                    px(15.0),
                    px(26.0),
                    pal.text_1,
                    &rctx,
                    pal,
                    cx,
                ));
                for h in matched {
                    if !h.note.is_empty() {
                        let (_, ink) = highlight_wash_and_ink(h.color, pal);
                        para_wrap = para_wrap.child(
                            div()
                                .flex()
                                .flex_row()
                                .w_full()
                                .pl(px(8.0))
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .flex_none()
                                        .w(px(2.0))
                                        .my(px(2.0))
                                        .rounded(px(1.0))
                                        .bg(ink),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(pal.text_3)
                                        .child(h.note.clone()),
                                ),
                        );
                    }
                }
                preview = preview.child(para_wrap);
            }
            MdBlock::Quote(text) => {
                preview = preview.child(
                    div()
                        .flex()
                        .flex_row()
                        .w_full()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex_none()
                                .w(px(2.0))
                                .my(px(4.0))
                                .rounded(px(1.0))
                                .bg(pal.line_2),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-sp-q", bidx),
                            &text,
                            &[],
                            px(15.0),
                            px(26.0),
                            pal.text_2,
                            &rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::ListItem { depth, text } => {
                preview = preview.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 18.0))
                        .gap(px(8.0))
                        .items_start()
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(15.0))
                                .line_height(px(26.0))
                                .text_color(pal.text_3)
                                .child(if depth == 0 { "·" } else { "◦" }),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-sp-li", bidx),
                            &text,
                            &[],
                            px(15.0),
                            px(26.0),
                            pal.text_1,
                            &rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::OrderedListItem { depth, num, text } => {
                preview = preview.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 18.0))
                        .gap(px(8.0))
                        .items_start()
                        .child(
                            div()
                                .flex_none()
                                .min_w(px(20.0))
                                .font_family(mono_font_family())
                                .text_size(px(13.0))
                                .line_height(px(26.0))
                                .text_color(pal.text_3)
                                .child(format!("{num}.")),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-sp-ol", bidx),
                            &text,
                            &[],
                            px(15.0),
                            px(26.0),
                            pal.text_1,
                            &rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::TaskItem {
                depth,
                checked,
                text,
                ..
            } => {
                preview = preview.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 18.0))
                        .gap(px(8.0))
                        .items_start()
                        .child(
                            div()
                                .flex()
                                .flex_none()
                                .mt(px(5.0))
                                .size(px(16.0))
                                .items_center()
                                .justify_center()
                                .rounded(px(4.0))
                                .border_1()
                                .border_color(if checked { pal.accent_border } else { pal.line_2 })
                                .bg(if checked {
                                    pal.raise_2
                                } else {
                                    Hsla::transparent_black()
                                })
                                .when(checked, |el| el.child(icon_12(Icon::Check, pal.accent_ink))),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-sp-task", bidx),
                            &text,
                            &[],
                            px(15.0),
                            px(26.0),
                            if checked { pal.text_3 } else { pal.text_1 },
                            &rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::HorizontalRule => {
                preview = preview.child(div().my(px(4.0)).w_full().h(px(1.0)).bg(pal.line));
            }
            MdBlock::Table { headers, rows } => {
                let tid = 1000 + tbl_idx;
                tbl_idx += 1;
                preview = preview.child(render_md_table(tid, &headers, &rows, &rctx, pal, cx));
            }
            MdBlock::Code { lang, code } => {
                let cid = code_idx;
                code_idx += 1;
                let copied = ks.is_recently_copied(&format!("kn-sp-code-{cid}"));
                preview = preview.child(render_code_block(
                    "kn-sp-code",
                    cid,
                    lang,
                    code,
                    copied,
                    &rctx,
                    pal,
                    cx,
                ));
            }
            MdBlock::RunbookBlock {
                target_app,
                title,
                code,
                confirm_required,
                params,
            } => {
                let idx_btn = rb_idx;
                rb_idx += 1;
                let hint = if target_app == "ssh" {
                    ssh_hint.clone()
                } else {
                    db_hint.clone()
                };
                let copied = ks.is_recently_copied(&format!("rb-split-dispatch-rb-{idx_btn}"));
                preview = preview.child(render_runbook_card(
                    &doc_id,
                    idx_btn,
                    target_app,
                    title,
                    code,
                    confirm_required,
                    params,
                    &overrides,
                    hint,
                    copied,
                    "rb-split-dispatch",
                    pal,
                    cx,
                ));
            }
            MdBlock::Image { alt, src } => {
                preview = preview.child(render_image_block(
                    &space_root,
                    ks.selected_rel_path.as_deref(),
                    &alt,
                    &src,
                    pal,
                ));
            }
        }
    }

    let body_chars = live_body.chars().filter(|c| !c.is_whitespace()).count();

    let left_grow = (app.knowledge_preview_ratio * 100.0).clamp(25.0, 75.0);
    let right_grow = (100.0 - left_grow).max(25.0);

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(render_editor_meta_bar(app, "kn-split", pal, cx))
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    v_flex()
                        .key_context("KnowledgeEditor")
                        .flex_grow()
                        .flex_shrink()
                        .flex_basis(px(0.0))
                        .w(px(left_grow))
                        .min_w_0()
                        .min_h_0()
                        .h_full()
                        .bg(pal.bg_1)
                        .overflow_hidden()
                        .child(render_markdown_insert_bar(
                            ks,
                            "kn-split",
                            body_chars,
                            pal,
                            cx,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .p(px(16.0))
                                .child(bare_textarea(&ks.editor_body_input, true)),
                        ),
                )
                .child(
                    resize_divider_v(
                        "kn-split-resize",
                        app.is_resizing(ResizeTarget::KnowledgeSplitPreview),
                        pal,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, e: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            if e.click_count >= 2 {
                                this.knowledge_preview_ratio = 0.5;
                                cx.notify();
                            } else {
                                this.begin_resize(
                                    ResizeTarget::KnowledgeSplitPreview,
                                    e.position,
                                    this.knowledge_preview_ratio,
                                    960.0,
                                    cx,
                                );
                            }
                        }),
                    ),
                )
                .child(
                    div()
                        .relative()
                        .flex_grow()
                        .flex_shrink()
                        .flex_basis(px(0.0))
                        .w(px(right_grow))
                        .min_w_0()
                        .min_h_0()
                        .h_full()
                        .bg(pal.bg_1)
                        .overflow_hidden()
                        .child(
                            div()
                                .id("kn-split-preview-scroll")
                                .track_scroll(&ks.split_preview_scroll)
                                .size_full()
                                .overflow_y_scroll()
                                .child(div().w_full().p(px(28.0)).child(preview)),
                        )
                        .vertical_scrollbar(&ks.split_preview_scroll),
                ),
        )
        .into_any_element()
}

fn render_editor_body(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let body_chars = ks
        .editor_body_input
        .read(cx)
        .value()
        .chars()
        .filter(|c| !c.is_whitespace())
        .count();

    v_flex()
        .size_full()
        .min_h_0()
        .overflow_hidden()
        .child(render_editor_meta_bar(app, "kn-ed", pal, cx))
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .justify_center()
                .overflow_hidden()
                .px(px(28.0))
                .py(px(16.0))
                .child(
                    v_flex()
                        .key_context("KnowledgeEditor")
                        .w_full()
                        .max_w(px(820.0))
                        .h_full()
                        .min_h_0()
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_hidden()
                        .child(render_markdown_insert_bar(ks, "kn-ed", body_chars, pal, cx))
                        .child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .p(px(16.0))
                                .child(bare_textarea(&ks.editor_body_input, true)),
                        ),
                ),
        )
        .into_any_element()
}
