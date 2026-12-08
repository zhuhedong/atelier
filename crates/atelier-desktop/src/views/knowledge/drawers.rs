//! Right-side overlay drawers for Knowledge Hub:
//! - Outline (works in both Reader & SplitPreview)
//! - Highlights (add, inline edit color/note, delete, click-to-locate)
//! - Versions (browse snapshots, preview body, two-step safe restore)
//! - ClipUrl (SSRF-safe URL clip with Enter submit + busy feedback + Clipboard HTML fallback)
//! - RssFeeds (add, sync, backfill recent 5, delete with 2-click confirm, batch refresh, OPML)
//! - RagChat (Current Document vs Whole Space toggle, Enter submit, formatted Markdown answer,
//!   line-jumping citations, explicit `ai_exclude` guard)
//! - Graph (bidirectional wikilink graph with "linked only" filter)

use super::markdown_view::{
    MdBlock, ReaderTextCtx, highlight_wash_and_ink, parse_markdown_blocks_with_lines,
    render_inline_text, render_md_table,
};
use super::{
    KnowledgeDrawer, KnowledgePaneMode, KnowledgeViewState, RagScope, clear_github_pat_from_vault,
    read_clipboard_rich_html, save_github_pat_to_vault, start_clip_html_task, start_clip_url_task,
    start_embedding_index_task, start_rag_query, start_rss_backfill_task, start_rss_check_all_task,
    start_rss_check_task,
};
use crate::app::{AtelierApp, MainSection, SettingsTab};
use crate::icons::{Icon, icon_12, icon_14};
use crate::theme::{AtelierPalette, dim, format_thousands, mono_font_family};
use crate::ui::{
    BtnKind, icon_btn_tip, seg_container, seg_item, status_dot, toggle_switch, v3_btn,
    v3_btn_state, v3_input, v3_textarea,
};
use chrono::Local;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::notification::NotificationType;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::markdown::{extract_toc, split_frontmatter};
use mod_knowledge::model::{HighlightColor, KnowledgeKind};
use std::collections::BTreeMap;

pub fn render_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let title = match ks.active_drawer {
        KnowledgeDrawer::Outline => "文档大纲",
        KnowledgeDrawer::Highlights => "划线与批注",
        KnowledgeDrawer::Versions => "历史版本",
        KnowledgeDrawer::ClipUrl => "网页剪藏",
        KnowledgeDrawer::RssFeeds => "订阅源",
        KnowledgeDrawer::RagChat => {
            if ks.rag_scope == RagScope::CurrentDoc {
                "问这篇"
            } else {
                "问知识库"
            }
        }
        KnowledgeDrawer::Graph => "双链关系",
        KnowledgeDrawer::Share => "安全分享",
        KnowledgeDrawer::None => "",
    };

    let body: AnyElement = match ks.active_drawer {
        KnowledgeDrawer::Outline => render_toc_drawer(ks, pal, cx),
        KnowledgeDrawer::Highlights => render_highlights_drawer(ks, pal, cx),
        KnowledgeDrawer::Versions => render_versions_drawer(ks, pal, cx),
        KnowledgeDrawer::ClipUrl => render_clip_drawer(app, pal, cx),
        KnowledgeDrawer::RssFeeds => render_rss_drawer(ks, pal, cx),
        KnowledgeDrawer::RagChat => render_rag_drawer(app, pal, cx),
        KnowledgeDrawer::Graph => render_graph_drawer(ks, pal, cx),
        KnowledgeDrawer::Share => super::share_drawer::render_share_drawer(app, pal, cx),
        KnowledgeDrawer::None => div().into_any_element(),
    };

    let panel = v_flex()
        .id("kn-drawer")
        .absolute()
        .top(dim::TOOL_H)
        .right(px(0.0))
        .bottom(px(0.0))
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            h_flex()
                .flex_none()
                .h(dim::TOOL_H)
                .pl(px(16.0))
                .pr(px(8.0))
                .gap(px(8.0))
                .items_center()
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(title),
                )
                .child(div().flex_1())
                .child(
                    icon_btn_tip("kn-drawer-close", Icon::X, false, "关闭侧栏", Some("Esc"), pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.knowledge.close_active_drawer(window, cx);
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(
            div()
                .id(("kn-drawer-scroll", ks.active_drawer as usize))
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(div().w_full().p(px(16.0)).child(body)),
        );

    div()
        .id("kn-drawer-backdrop")
        .absolute()
        .top(dim::TOOL_H)
        .left_0()
        .right_0()
        .bottom_0()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.knowledge.close_active_drawer(window, cx);
                cx.notify();
            }),
        )
        .child(panel)
        .into_any_element()
}

fn render_toc_drawer(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let body_src = if ks.pane_mode == KnowledgePaneMode::Reader {
        ks.selected_parsed
            .as_ref()
            .map(|p| p.body.clone())
            .unwrap_or_default()
    } else {
        ks.editor_body_input.read(cx).value().to_string()
    };
    let headings = extract_toc(&body_src);
    let total_lines = body_src.lines().count().max(1);

    if headings.is_empty() {
        return div()
            .py(px(12.0))
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child("当前笔记没有分级标题")
            .into_any_element();
    }

    let mut rows = v_flex().w_full().gap(px(2.0));
    for (i, h) in headings.iter().enumerate() {
        let indent_px = (h.level.saturating_sub(1) as f32) * 12.0;
        let active = ks.selected_toc_line == Some(h.line);
        let hover_bg = if active { pal.raise_2 } else { pal.raise };
        let line_no = h.line;
        let h_text = h.text.clone();
        let fg = if active || h.level <= 2 {
            pal.text_1
        } else {
            pal.text_2
        };
        rows = rows.child(
            h_flex()
                .id(("kn-toc-item", i))
                .flex_none()
                .w_full()
                .min_h(px(30.0))
                .pl(px(8.0 + indent_px))
                .pr(px(8.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(if active {
                    pal.raise_2
                } else {
                    Hsla::transparent_black()
                })
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.knowledge.scroll_to_line(line_no, total_lines);
                    this.knowledge.status_msg = format!("大纲定位：{h_text} · L{line_no}");
                    cx.notify();
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(if h.level == 1 { px(13.0) } else { px(12.0) })
                        .line_height(px(18.0))
                        .font_weight(if active || h.level == 1 {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(fg)
                        .child(h.text.clone()),
                )
                .child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!("L{}", h.line)),
                ),
        );
    }
    rows.into_any_element()
}

fn render_highlights_drawer(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let is_editing = ks.editing_highlight_id.is_some();
    let color_defs = [
        (HighlightColor::Yellow, "重点", pal.hl_yellow_ink),
        (HighlightColor::Green, "结论", pal.hl_green_ink),
        (HighlightColor::Blue, "疑问", pal.hl_blue_ink),
        (HighlightColor::Pink, "风险", pal.hl_pink_ink),
        (HighlightColor::Purple, "待办", pal.hl_purple_ink),
    ];
    let mut color_row = h_flex().gap(px(6.0)).flex_wrap().items_center();
    for (c, label, ink) in color_defs {
        let active = ks.highlight_color == c;
        let hover_bg = if active { pal.raise_2 } else { pal.raise };
        color_row = color_row.child(
            h_flex()
                .id(SharedString::from(format!("kn-hlc-{c:?}")))
                .h(px(28.0))
                .px(px(8.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(if active { pal.raise_2 } else { pal.raise })
                .border_1()
                .border_color(if active { pal.line_2 } else { pal.line })
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(if active { pal.text_1 } else { pal.text_2 })
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.knowledge.highlight_color = c;
                    cx.notify();
                }))
                .child(div().flex_none().size(px(8.0)).rounded_full().bg(ink))
                .child(label),
        );
    }

    let mut list = v_flex().w_full();
    if ks.selected_highlights.is_empty() {
        list = list.child(
            div()
                .py(px(12.0))
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_3)
                .child("这篇笔记还没有划线，可在阅读正文时悬浮段落点击划线图标快速填入"),
        );
    } else {
        let row_hover = pal.raise;
        let btn_hover = pal.raise_2;
        let del_hover = pal.danger_tint;
        for (i, hl) in ks.selected_highlights.iter().enumerate() {
            let (_, ink) = highlight_wash_and_ink(hl.color, pal);
            let hl_for_loc = hl.clone();
            let hl_id_edit = hl.id.clone();
            let hl_id_del = hl.id.clone();
            let is_cur_edit = ks.editing_highlight_id.as_deref() == Some(hl.id.as_str());
            let is_active = ks.active_highlight_id.as_deref() == Some(hl.id.as_str());

            list = list.child(
                div()
                    .id(("kn-dr-hl", i))
                    .flex()
                    .flex_row()
                    .flex_none()
                    .w_full()
                    .px(px(6.0))
                    .py(px(10.0))
                    .gap(px(10.0))
                    .rounded(dim::RAD_ROW)
                    .bg(if is_cur_edit || is_active {
                        pal.raise
                    } else {
                        Hsla::transparent_black()
                    })
                    .when(i > 0, |el| el.border_t_1().border_color(pal.line))
                    .cursor_pointer()
                    .hover(move |s| s.bg(row_hover))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.knowledge.pane_mode != KnowledgePaneMode::Reader
                            && this.knowledge.is_editor_dirty(cx)
                        {
                            this.knowledge.save_current_document(window, cx);
                        }
                        this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                        this.knowledge.locate_highlight(&hl_for_loc);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_none()
                            .w(px(2.0))
                            .my(px(2.0))
                            .rounded(px(1.0))
                            .bg(ink),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .line_height(px(20.0))
                                    .text_color(pal.text_1)
                                    .child(format!("“{}”", hl.quote)),
                            )
                            .when(!hl.note.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(pal.text_2)
                                        .child(hl.note.clone()),
                                )
                            })
                            .child(
                                h_flex()
                                    .mt(px(2.0))
                                    .gap(px(4.0))
                                    .items_center()
                                    .child(
                                        div()
                                            .flex_1()
                                            .text_size(px(11.0))
                                            .text_color(pal.text_3)
                                            .child(
                                                hl.updated_at
                                                    .with_timezone(&Local)
                                                    .format("%m 月 %d 日 %H:%M")
                                                    .to_string(),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id(("kn-hl-edit", i))
                                            .flex()
                                            .size(px(24.0))
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(btn_hover))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                cx.stop_propagation();
                                                this.knowledge
                                                    .start_edit_highlight(&hl_id_edit, window, cx);
                                                cx.notify();
                                            }))
                                            .child(icon_12(Icon::Pencil, pal.text_3)),
                                    )
                                    .child(
                                        div()
                                            .id(("kn-hl-del", i))
                                            .flex()
                                            .size(px(24.0))
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(del_hover))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                cx.stop_propagation();
                                                this.knowledge
                                                    .delete_highlight(&hl_id_del, window, cx);
                                                cx.notify();
                                            }))
                                            .child(icon_12(Icon::Trash, pal.text_3)),
                                    ),
                            ),
                    ),
            );
        }
    }

    v_flex()
        .w_full()
        .gap(px(10.0))
        .when(is_editing, |el| {
            el.child(
                h_flex()
                    .w_full()
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(dim::RAD_BTN)
                    .bg(pal.raise)
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.0))
                            .text_color(pal.accent_ink)
                            .child("正在编辑划线批注"),
                    )
                    .child(
                        v3_btn("kn-hl-edit-cancel", "取消", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.cancel_edit_highlight(window, cx);
                                cx.notify();
                            })),
                    ),
            )
        })
        .child(color_row)
        .when(is_editing, |el| {
            let cur_q = ks.highlight_quote_input.read(cx).value().to_string();
            el.child(
                div()
                    .w_full()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.text_3)
                    .child(format!("原摘录：“{cur_q}”")),
            )
        })
        .when(!is_editing, |el| {
            el.child(v3_input(&ks.highlight_quote_input, pal.bg_1, false))
        })
        .child(v3_input(&ks.highlight_note_input, pal.bg_1, false))
        .child(
            h_flex().justify_end().gap(px(8.0)).child(
                v3_btn(
                    "kn-add-hl",
                    if is_editing { "保存修改" } else { "添加划线" },
                    Some(if is_editing {
                        Icon::Check
                    } else {
                        Icon::Highlighter
                    }),
                    BtnKind::Primary,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.knowledge.save_or_add_highlight(window, cx);
                    cx.notify();
                })),
            ),
        )
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(list)
        .into_any_element()
}

fn render_versions_drawer(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    if ks.selected_versions.is_empty() {
        return div()
            .py(px(12.0))
            .text_size(px(12.0))
            .line_height(px(18.0))
            .text_color(pal.text_3)
            .child("暂无历史版本，每次保存修改或重新抓取前都会自动保留一份快照")
            .into_any_element();
    }

    let selected_ver = ks
        .selected_version_no
        .or_else(|| ks.selected_versions.first().map(|v| v.version));

    let mut list = v_flex().w_full().gap(px(4.0));
    let row_hover = pal.raise;
    for (i, ver) in ks.selected_versions.iter().enumerate() {
        let vno = ver.version;
        let active = selected_ver == Some(vno);
        let (_, body) = split_frontmatter(&ver.content);
        let chars = body.chars().filter(|c| !c.is_whitespace()).count();
        let ts = ver
            .created_at
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string();

        list = list.child(
            h_flex()
                .id(("kn-ver-row", i))
                .flex_none()
                .w_full()
                .h(px(36.0))
                .px(px(10.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(if active {
                    pal.raise_2
                } else {
                    Hsla::transparent_black()
                })
                .cursor_pointer()
                .hover(move |s| s.bg(if active { pal.raise_2 } else { row_hover }))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.knowledge.selected_version_no = Some(vno);
                    this.knowledge.confirm_restore_version = None;
                    cx.notify();
                }))
                .child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if active { pal.text_1 } else { pal.text_2 })
                        .child(format!("v{vno}")),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(ts),
                )
                .child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_size(px(11.0))
                        .text_color(pal.text_3)
                        .child(format!("{} 字", format_thousands(chars))),
                ),
        );
    }

    let preview_el = selected_ver
        .and_then(|vno| ks.selected_versions.iter().find(|v| v.version == vno))
        .map(|ver| {
            let vno = ver.version;
            let confirming = ks.confirm_restore_version == Some(vno);
            let (_, body) = split_frontmatter(&ver.content);
            let preview_text: String = body.chars().take(1800).collect();

            v_flex()
                .w_full()
                .gap(px(10.0))
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child(format!("快照预览 · v{vno}")),
                        )
                        .child(
                            v3_btn(
                                "kn-ver-restore",
                                if confirming { "确认恢复" } else { "恢复此版本" },
                                Some(Icon::History),
                                if confirming {
                                    BtnKind::Danger
                                } else {
                                    BtnKind::Secondary
                                },
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if this.knowledge.confirm_restore_version == Some(vno) {
                                    this.knowledge.restore_version(vno, window, cx);
                                } else {
                                    this.knowledge.confirm_restore_version = Some(vno);
                                }
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    div()
                        .id("kn-ver-preview-box")
                        .w_full()
                        .max_h(px(320.0))
                        .overflow_y_scrollbar()
                        .p(px(10.0))
                        .rounded(dim::RAD_ROW)
                        .bg(pal.bg_1)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_2)
                        .child(preview_text),
                )
        });

    v_flex()
        .w_full()
        .gap(px(12.0))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_3)
                .child("恢复历史版本时，当前正文也会自动存档为新快照，可随时切回"),
        )
        .child(list)
        .when_some(preview_el, |el, p| {
            el.child(div().h(px(1.0)).w_full().bg(pal.line)).child(p)
        })
        .into_any_element()
}

fn render_clip_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let has_pat = app
        .config
        .github_pat_secret_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let pat_status = if has_pat && app.vault_locked {
        "已配置 · 保险库已锁"
    } else if has_pat {
        "已配置"
    } else {
        "未配置"
    };

    let pat_card = ks.github_pat_form_open.then(|| {
        let mut card = v_flex()
            .w_full()
            .p(px(10.0))
            .gap(px(8.0))
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_1)
            .border_1()
            .border_color(pal.line)
            .child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.text_3)
                    .child("可选。用于抓取 GitHub 私有仓库并将 API 限额提升至 5,000 次/时，令牌加密保存在保险库中。"),
            );
        if app.vault_locked {
            card = card.child(
                h_flex()
                    .gap(px(8.0))
                    .items_center()
                    .child(icon_12(Icon::Lock, pal.text_3))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .child("请先解锁保险库再保存令牌"),
                    )
                    .child(
                        v3_btn(
                            "kn-gh-pat-unlock",
                            "去解锁",
                            None,
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_settings_tab = SettingsTab::Vault;
                            this.navigate_to(MainSection::Settings, cx);
                        })),
                    ),
            );
        } else {
            card = card
                .child(v3_input(&ks.github_pat_input, pal.bg_2, true).mask_toggle())
                .child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .child(div().flex_1())
                        .child(
                            v3_btn(
                                "kn-gh-pat-cancel",
                                "取消",
                                None,
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.clear_github_pat_input(window, cx);
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "kn-gh-pat-save",
                                "存入保险库",
                                Some(Icon::KeyRound),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                save_github_pat_to_vault(this, window, cx);
                            })),
                        ),
                );
        }
        card
    });

    v_flex()
        .w_full()
        .gap(px(12.0))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_3)
                .child("支持微信公众号、GitHub（仓库 / Issue / 文件 / Release / Gist）与普通网页；图片默认保存到当前空间 assets/"),
        )
        .child(v3_input(&ks.clip_url_input, pal.bg_1, true))
        .child(
            h_flex()
                .gap(px(8.0))
                .items_center()
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            toggle_switch("kn-clip-img-toggle", ks.clip_localize_images, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.knowledge.clip_localize_images =
                                        !this.knowledge.clip_localize_images;
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_2)
                                .child("保存图片"),
                        ),
                )
                .child(div().flex_1())
                .child(
                    v3_btn(
                        "kn-clip-go",
                        if ks.clip_busy { "抓取中" } else { "抓取入库" },
                        Some(Icon::Scissors),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(ks.clip_busy, |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        start_clip_url_task(this, cx);
                    })),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .gap(px(8.0))
                .child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .child(icon_14(Icon::KeyRound, pal.text_3))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child("GitHub 令牌"),
                        )
                        .when(has_pat && !app.vault_locked, |el| {
                            el.child(status_dot(true, pal))
                        })
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child(pat_status),
                        )
                        .when(has_pat, |el| {
                            el.child(
                                v3_btn(
                                    "kn-gh-pat-clear",
                                    "移除",
                                    None,
                                    BtnKind::Ghost,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    clear_github_pat_from_vault(this, cx);
                                })),
                            )
                        })
                        .child(
                            v3_btn(
                                "kn-gh-pat-toggle",
                                if has_pat { "更换" } else { "配置" },
                                None,
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.knowledge.github_pat_form_open {
                                    this.knowledge.clear_github_pat_input(window, cx);
                                } else {
                                    this.knowledge.github_pat_form_open = true;
                                    if !this.vault_locked {
                                        this.knowledge
                                            .github_pat_input
                                            .update(cx, |i, cx| i.focus(window, cx));
                                    }
                                }
                                cx.notify();
                            })),
                        ),
                )
                .when_some(pat_card, |el, c| el.child(c)),
        )
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(17.0))
                .text_color(pal.text_2)
                .child("从剪贴板导入富文本（遇公众号验证或登录墙时，浏览器复制正文后直接读取）"),
        )
        .child(v3_input(&ks.clip_html_title_input, pal.bg_1, false))
        .child(
            div()
                .w_full()
                .h(px(112.0))
                .child(v3_textarea(&ks.clip_html_input, pal.bg_1, true)),
        )
        .child(
            h_flex()
                .gap(px(8.0))
                .child(
                    v3_btn(
                        "kn-clip-read-cb",
                        "读取剪贴板",
                        Some(Icon::Clipboard),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        match read_clipboard_rich_html(cx) {
                            Some((content, is_html)) => {
                                let total_bytes = content.len();
                                let display_val = if total_bytes > 8192 {
                                    let preview: String = content.chars().take(1200).collect();
                                    format!(
                                        "{preview}\n\n…（已缓冲完整富文本 {:.1} KB，点击「转为笔记」将完整导入）",
                                        total_bytes as f64 / 1024.0
                                    )
                                } else {
                                    content.clone()
                                };
                                this.knowledge
                                    .clip_html_input
                                    .update(cx, |i, cx| i.set_value(display_val, window, cx));
                                // Store full buffer AFTER `set_value` (which triggers InputEvent::Change).
                                this.knowledge.pending_clip_html = Some(content);
                                this.knowledge.status_msg = if is_html {
                                    format!(
                                        "已读入富文本 HTML（{:.1} KB，含排版与图片链接）",
                                        total_bytes as f64 / 1024.0
                                    )
                                } else {
                                    "已读入剪贴板纯文本（未检测到富文本格式）".into()
                                };
                            }
                            None => {
                                this.knowledge.status_msg = "剪贴板为空".into();
                            }
                        }
                        cx.notify();
                    })),
                )
                .child(div().flex_1())
                .child(
                    v3_btn(
                        "kn-clip-html-go",
                        if ks.clip_busy { "导入中" } else { "转为笔记" },
                        None,
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(ks.clip_busy, |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        start_clip_html_task(this, cx);
                    })),
                ),
        )
        .into_any_element()
}

fn render_rss_drawer(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut feed_rows = v_flex().w_full();
    if ks.feeds.is_empty() {
        feed_rows = feed_rows.child(
            div()
                .py(px(8.0))
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("暂无订阅源"),
        );
    } else {
        let del_hover = pal.danger_tint;
        for (i, feed) in ks.feeds.iter().enumerate() {
            let fid_sync = feed.id.clone();
            let fid_backfill = feed.id.clone();
            let fid_del = feed.id.clone();
            let confirming_del = ks.confirm_delete_feed_id.as_deref() == Some(feed.id.as_str());
            let feed_busy =
                ks.rss_refreshing_all || ks.rss_busy_feeds.contains(feed.id.as_str());

            feed_rows = feed_rows.child(
                v_flex()
                    .id(("kn-feed-row", i))
                    .flex_none()
                    .w_full()
                    .py(px(10.0))
                    .gap(px(6.0))
                    .when(i > 0, |el| el.border_t_1().border_color(pal.line))
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .line_height(px(20.0))
                                            .text_color(pal.text_1)
                                            .truncate()
                                            .child(feed.title.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(mono_font_family())
                                            .text_size(px(11.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.text_3)
                                            .truncate()
                                            .child(feed.url.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("kn-feed-del", i))
                                    .flex()
                                    .flex_none()
                                    .h(px(24.0))
                                    .px(px(6.0))
                                    .items_center()
                                    .justify_center()
                                    .rounded(dim::RAD_BTN)
                                    .bg(if confirming_del {
                                        pal.danger_tint
                                    } else {
                                        Hsla::transparent_black()
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if confirming_del {
                                        pal.danger
                                    } else {
                                        pal.text_3
                                    })
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(del_hover))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.knowledge.confirm_delete_feed_id.as_deref()
                                            == Some(fid_del.as_str())
                                        {
                                            this.knowledge.delete_rss_feed(&fid_del);
                                        } else {
                                            this.knowledge.confirm_delete_feed_id =
                                                Some(fid_del.clone());
                                        }
                                        cx.notify();
                                    }))
                                    .child(if confirming_del {
                                        div().child("确认删").into_any_element()
                                    } else {
                                        icon_12(Icon::Trash, pal.text_3).into_any_element()
                                    }),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(6.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(11.0))
                                    .text_color(pal.text_3)
                                    .child(if feed.primed {
                                        "增量更新"
                                    } else {
                                        "未建基线 · 首次同步不刷屏"
                                    }),
                            )
                            .child(
                                v3_btn(
                                    ("kn-feed-backfill", i),
                                    "拉近期5篇",
                                    None,
                                    BtnKind::Ghost,
                                    false,
                                    pal,
                                )
                                .when(feed_busy, |el| el.opacity(0.45))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    start_rss_backfill_task(this, fid_backfill.clone(), 5, cx);
                                })),
                            )
                            .child(
                                v3_btn(
                                    ("kn-feed-check", i),
                                    if feed_busy { "同步中" } else { "同步" },
                                    None,
                                    BtnKind::Secondary,
                                    false,
                                    pal,
                                )
                                .when(feed_busy, |el| el.opacity(0.45))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    start_rss_check_task(this, fid_sync.clone(), cx);
                                })),
                            ),
                    ),
            );
        }
    }

    v_flex()
        .w_full()
        .gap(px(12.0))
        .child(v3_input(&ks.rss_title_input, pal.bg_1, false))
        .child(v3_input(&ks.rss_url_input, pal.bg_1, true))
        .child(
            h_flex().w_full().justify_end().child(
                v3_btn("kn-add-rss", "添加订阅", Some(Icon::Plus), BtnKind::Primary, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.add_rss_feed(window, cx);
                        cx.notify();
                    })),
            ),
        )
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!(
                            "共 {} 源 · {} 未读",
                            ks.feeds.len(),
                            ks.unread_feed_count
                        )),
                )
                .child(
                    v3_btn(
                        "kn-feed-check-all",
                        if ks.rss_refreshing_all {
                            "刷新中"
                        } else {
                            "全部刷新"
                        },
                        Some(Icon::Sync),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .when(ks.rss_refreshing_all, |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if !this.knowledge.rss_refreshing_all {
                            start_rss_check_all_task(this, cx);
                        }
                    })),
                ),
        )
        .child(feed_rows)
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_2)
                .child("导入 OPML"),
        )
        .child(
            div()
                .w_full()
                .h(px(96.0))
                .child(v3_textarea(&ks.opml_input, pal.bg_1, true)),
        )
        .child(
            h_flex().justify_end().child(
                v3_btn("kn-import-opml", "导入", None, BtnKind::Secondary, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.knowledge.import_opml(window, cx);
                        cx.notify();
                    }),
                ),
            ),
        )
        .into_any_element()
}

fn format_rag_cite_markers(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find("[cite:") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 6..];
        if let Some(end) = after.find(']') {
            let inner = &after[..end];
            if let Some((_, line)) = inner.rsplit_once(':') {
                out.push_str(&format!("`L{}`", line.trim()));
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("[cite:");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn render_formatted_rag_markdown(
    markdown: &str,
    rctx: &ReaderTextCtx,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let cleaned = format_rag_cite_markers(markdown);
    let blocks = parse_markdown_blocks_with_lines(&cleaned);
    let mut out = v_flex().w_full().gap(px(8.0));
    for (i, lb) in blocks.into_iter().enumerate() {
        match lb.block {
            MdBlock::Heading { text, .. } => {
                out = out.child(
                    div()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.text_1)
                        .child(text),
                );
            }
            MdBlock::Paragraph(text) => {
                out = out.child(render_inline_text(
                    ("kn-rag-p", i),
                    &text,
                    &[],
                    px(13.0),
                    px(22.0),
                    pal.text_1,
                    rctx,
                    pal,
                    cx,
                ));
            }
            MdBlock::ListItem { depth, text } => {
                out = out.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 12.0))
                        .gap(px(6.0))
                        .items_start()
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(13.0))
                                .line_height(px(22.0))
                                .text_color(pal.text_3)
                                .child("·"),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-rag-li", i),
                            &text,
                            &[],
                            px(13.0),
                            px(22.0),
                            pal.text_1,
                            rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::OrderedListItem { depth, num, text } => {
                out = out.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 12.0))
                        .gap(px(6.0))
                        .items_start()
                        .child(
                            div()
                                .flex_none()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(22.0))
                                .text_color(pal.text_3)
                                .child(format!("{num}.")),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-rag-ol", i),
                            &text,
                            &[],
                            px(13.0),
                            px(22.0),
                            pal.text_1,
                            rctx,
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
                out = out.child(
                    h_flex()
                        .w_full()
                        .pl(px((depth as f32) * 12.0))
                        .gap(px(6.0))
                        .items_start()
                        .child(
                            div()
                                .flex_none()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(22.0))
                                .text_color(pal.text_3)
                                .child(if checked { "[x]" } else { "[ ]" }),
                        )
                        .child(div().flex_1().min_w_0().child(render_inline_text(
                            ("kn-rag-task", i),
                            &text,
                            &[],
                            px(13.0),
                            px(22.0),
                            if checked { pal.text_3 } else { pal.text_1 },
                            rctx,
                            pal,
                            cx,
                        ))),
                );
            }
            MdBlock::Code { code, .. } | MdBlock::RunbookBlock { code, .. } => {
                out = out.child(
                    div()
                        .id(("kn-rag-code", i))
                        .w_full()
                        .p(px(8.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_x_scroll()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_1)
                        .child(code),
                );
            }
            MdBlock::Quote(text) => {
                out = out.child(
                    div()
                        .w_full()
                        .pl(px(8.0))
                        .border_l_2()
                        .border_color(pal.line_2)
                        .child(render_inline_text(
                            ("kn-rag-q", i),
                            &text,
                            &[],
                            px(12.0),
                            px(20.0),
                            pal.text_2,
                            rctx,
                            pal,
                            cx,
                        )),
                );
            }
            MdBlock::Table { headers, rows } => {
                out = out.child(render_md_table(10_000 + i, &headers, &rows, rctx, pal, cx));
            }
            MdBlock::HorizontalRule => {
                out = out.child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line));
            }
            MdBlock::Image { alt, src } => {
                let lbl = if alt.is_empty() { src } else { alt };
                out = out.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(format!("[图片：{lbl}]")),
                );
            }
        }
    }
    out
}

fn render_rag_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let active_rag = app.provider_for_role("rag");
    let active_emb = app.provider_for_role("embedding");
    let active_rag_id = active_rag.as_ref().map(|p| p.id.as_str());
    let rag_route_label = active_rag
        .as_ref()
        .map(|p| format!("{} · {}", p.name, p.chat_model))
        .unwrap_or_else(|| "未配置".into());
    let emb_route_label = active_emb
        .as_ref()
        .map(|p| {
            let m = p
                .embedding_model
                .as_deref()
                .unwrap_or("text-embedding-3-small");
            format!("{} · {m}", p.name)
        })
        .unwrap_or_else(|| "未配置".into());

    let cur_doc_private = ks.rag_scope == RagScope::CurrentDoc
        && ks
            .selected_parsed
            .as_ref()
            .is_some_and(|p| p.frontmatter.ai_exclude);
    let cur_doc_title = ks
        .selected_parsed
        .as_ref()
        .map(|p| p.frontmatter.title.clone());

    // Scope switcher: 当前笔记 | 整个空间
    let scope_seg = seg_container(pal)
        .child(
            seg_item(
                "kn-rag-scope-doc",
                "当前笔记",
                ks.rag_scope == RagScope::CurrentDoc,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.knowledge.rag_scope = RagScope::CurrentDoc;
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "kn-rag-scope-space",
                "整个空间",
                ks.rag_scope == RagScope::Space,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.knowledge.rag_scope = RagScope::Space;
                cx.notify();
            })),
        );

    let privacy_notice = if cur_doc_private {
        "当前笔记设为仅本机，不会发送给远程 AI；请改用「本机检索」或切换「整个空间」".to_string()
    } else if ks.rag_scope == RagScope::CurrentDoc {
        match cur_doc_title {
            Some(t) => format!("仅基于《{t}》回答"),
            None => "请先选择一篇笔记，或切换到「整个空间」".into(),
        }
    } else {
        format!(
            "已自动排除 {} 篇仅本机文档，不会发给 AI",
            ks.ai_exclude_count
        )
    };

    let prov_row = (app.config.ai_providers.len() > 1).then(|| {
        let mut row = h_flex().gap(px(6.0)).flex_wrap();
        for (i, p) in app.config.ai_providers.iter().enumerate() {
            let active = active_rag_id == Some(p.id.as_str());
            let pid = p.id.clone();
            row = row.child(
                v3_btn(
                    ("kn-rag-prov", i),
                    p.name.clone(),
                    None,
                    if active {
                        BtnKind::Active
                    } else {
                        BtnKind::Secondary
                    },
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.knowledge.rag_selected_provider = i;
                    this.config.ai_routing.rag_provider_id = Some(pid.clone());
                    this.save_config();
                    cx.notify();
                })),
            );
        }
        row
    });

    let (emb_docs, emb_chunks) = ks.embedding_stats;
    let index_bar = v_flex()
        .w_full()
        .gap(px(6.0))
        .when(ks.rag_scope == RagScope::Space, |el| {
            el.child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_1)
                                    .child(format!(
                                        "语义索引 · {} 篇 · {} 段",
                                        format_thousands(emb_docs),
                                        format_thousands(emb_chunks)
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(emb_route_label.clone()),
                            ),
                    )
                    .child(
                        v3_btn_state(
                            "kn-rag-build-embed",
                            if ks.embedding_busy { "索引中" } else { "更新索引" },
                            Some(Icon::Zap),
                            BtnKind::Secondary,
                            false,
                            ks.embedding_busy,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.knowledge.embedding_busy {
                                start_embedding_index_task(this, cx);
                            }
                        })),
                    ),
            )
        })
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .truncate()
                .child(format!("问答模型 · {rag_route_label}")),
        );

    let mut ans_area = v_flex().w_full().gap(px(12.0));
    if let Some(ans) = &ks.rag_answer {
        let ans_copy = ans.answer_markdown.clone();
        ans_area = ans_area.child(
            v_flex()
                .w_full()
                .p(px(12.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(ans.model.clone()),
                        )
                        .child(
                            icon_btn_tip("kn-rag-copy-ans", Icon::Copy, false, "复制回答", None, pal)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        ans_copy.clone(),
                                    ));
                                    this.push_toast(
                                        NotificationType::Info,
                                        "已复制 AI 回答",
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                )
                .child(render_formatted_rag_markdown(
                    &ans.answer_markdown,
                    &ReaderTextCtx::for_rag(ks),
                    pal,
                    cx,
                )),
        );
        if !ans.citations.is_empty() {
            ans_area = ans_area.child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(format!("引用来源 {}", ans.citations.len())),
            );
            let cite_hover = pal.raise;
            let mut cites = v_flex().w_full();
            for (i, cite) in ans.citations.iter().enumerate() {
                let doc_id = cite.doc_id.clone();
                let start_line = cite.start_line;
                let title = ks
                    .all_docs
                    .iter()
                    .find(|d| d.id == cite.doc_id)
                    .map(|d| d.title.clone())
                    .unwrap_or_else(|| cite.doc_id.clone());
                cites = cites.child(
                    v_flex()
                        .id(("kn-cite", i))
                        .flex_none()
                        .w_full()
                        .px(px(8.0))
                        .py(px(8.0))
                        .gap(px(4.0))
                        .rounded(dim::RAD_ROW)
                        .when(i > 0, |el| el.border_t_1().border_color(pal.line))
                        .cursor_pointer()
                        .hover(move |s| s.bg(cite_hover))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if !this.knowledge.all_docs.iter().any(|d| d.id == doc_id) {
                                this.knowledge.status_msg = "当前空间未找到该引用文档（可能已被移除）".into();
                                cx.notify();
                                return;
                            }
                            if this.knowledge.pane_mode != KnowledgePaneMode::Reader
                                && this.knowledge.is_editor_dirty(cx)
                            {
                                this.knowledge.save_current_document(window, cx);
                            }
                            this.knowledge.select_document(&doc_id, window, cx);
                            this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                            let total_lines = this
                                .knowledge
                                .selected_parsed
                                .as_ref()
                                .map(|p| p.body.lines().count().max(1))
                                .unwrap_or(1);
                            this.knowledge.scroll_to_line(start_line, total_lines);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w_full()
                                .truncate()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(format!("{title} · L{start_line}")),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(18.0))
                                .text_color(pal.text_3)
                                .child(cite.excerpt.clone()),
                        ),
                );
            }
            ans_area = ans_area.child(cites);
        }
    }

    let remote_disabled = ks.rag_busy || cur_doc_private;

    v_flex()
        .w_full()
        .gap(px(12.0))
        .child(h_flex().w_full().items_center().child(scope_seg))
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_start()
                .child(div().mt(px(2.0)).child(icon_14(
                    if cur_doc_private {
                        Icon::EyeOff
                    } else {
                        Icon::Info
                    },
                    if cur_doc_private {
                        pal.accent_ink
                    } else {
                        pal.text_3
                    },
                )))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(if cur_doc_private {
                            pal.text_2
                        } else {
                            pal.text_3
                        })
                        .child(privacy_notice),
                ),
        )
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(index_bar)
        .when_some(prov_row, |el, r| el.child(r))
        .child(v3_input(&ks.rag_question_input, pal.bg_1, false))
        .child(
            h_flex()
                .gap(px(8.0))
                .child(
                    v3_btn(
                        "kn-rag-local",
                        "本机检索",
                        Some(Icon::Search),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        start_rag_query(this, false, cx);
                    })),
                )
                .child(div().flex_1())
                .child(
                    v3_btn(
                        "kn-rag-remote",
                        if ks.rag_busy { "思考中" } else { "提问" },
                        Some(Icon::Send),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(remote_disabled, |el| el.opacity(0.45))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !remote_disabled {
                            start_rag_query(this, true, cx);
                        }
                    })),
                ),
        )
        .child(ans_area)
        .into_any_element()
}

fn render_graph_drawer(
    ks: &KnowledgeViewState,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let graph = &ks.graph_cache;
    let title_by_id: BTreeMap<&str, &str> = graph
        .nodes
        .iter()
        .map(|n| (n.doc_id.as_str(), n.title.as_str()))
        .collect();

    let mut sorted_nodes: Vec<_> = graph
        .nodes
        .iter()
        .filter(|n| {
            !ks.graph_only_linked
                || (n.in_degree + n.out_degree > 0)
                || ks.selected_doc_id.as_deref() == Some(n.doc_id.as_str())
        })
        .collect();
    sorted_nodes.sort_by(|a, b| {
        let a_sel = ks.selected_doc_id.as_deref() == Some(a.doc_id.as_str());
        let b_sel = ks.selected_doc_id.as_deref() == Some(b.doc_id.as_str());
        b_sel
            .cmp(&a_sel)
            .then_with(|| (b.in_degree + b.out_degree).cmp(&(a.in_degree + a.out_degree)))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut node_list = v_flex().w_full().gap(px(8.0));
    if sorted_nodes.is_empty() {
        node_list = node_list.child(
            div()
                .py(px(12.0))
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("暂无双链关联节点"),
        );
    } else {
        let row_hover = pal.raise;
        let chip_hover = pal.raise_2;
        for (i, node) in sorted_nodes.into_iter().enumerate() {
            let is_current = ks.selected_doc_id.as_deref() == Some(node.doc_id.as_str());
            let node_id = node.doc_id.clone();
            let ic = if node.ai_exclude {
                Icon::EyeOff
            } else {
                match node.kind {
                    KnowledgeKind::Runbook => Icon::SquareTerminal,
                    KnowledgeKind::Clip => Icon::Scissors,
                    KnowledgeKind::Feed => Icon::Rss,
                    _ => Icon::FileText,
                }
            };

            let outgoing: Vec<(String, String)> = graph
                .edges
                .iter()
                .filter(|e| e.from_id == node.doc_id)
                .map(|e| {
                    let lbl = title_by_id
                        .get(e.to_id.as_str())
                        .copied()
                        .unwrap_or(&e.label)
                        .to_owned();
                    (e.to_id.clone(), lbl)
                })
                .collect();
            let incoming: Vec<(String, String)> = graph
                .edges
                .iter()
                .filter(|e| e.to_id == node.doc_id)
                .map(|e| {
                    let lbl = title_by_id
                        .get(e.from_id.as_str())
                        .copied()
                        .unwrap_or(&e.from_id)
                        .to_owned();
                    (e.from_id.clone(), lbl)
                })
                .collect();

            let mut card = v_flex()
                .flex_none()
                .w_full()
                .p(px(10.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(if is_current { pal.raise_2 } else { pal.bg_1 })
                .border_1()
                .border_color(if is_current { pal.line_2 } else { pal.line })
                .child(
                    h_flex()
                        .id(("kn-gr-node", i))
                        .w_full()
                        .px(px(4.0))
                        .py(px(4.0))
                        .gap(px(6.0))
                        .items_center()
                        .rounded(dim::RAD_BTN)
                        .cursor_pointer()
                        .hover(move |s| s.bg(row_hover))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.knowledge.select_document(&node_id, window, cx);
                            this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                            cx.notify();
                        }))
                        .child(icon_14(ic, pal.text_3))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .font_weight(if is_current {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(pal.text_1)
                                .child(node.title.clone()),
                        )
                        .child(
                            div()
                                .flex_none()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child(format!("出 {} · 入 {}", node.out_degree, node.in_degree)),
                        ),
                );

            if outgoing.is_empty() && incoming.is_empty() {
                card = card.child(
                    div()
                        .px(px(4.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("暂无双链关联"),
                );
            } else {
                let mut neighbors = h_flex().w_full().flex_wrap().gap(px(6.0));
                for (j, (target_id, target_title)) in outgoing.into_iter().enumerate() {
                    let tid = target_id.clone();
                    neighbors = neighbors.child(
                        h_flex()
                            .id(SharedString::from(format!("kn-gr-out-{i}-{j}")))
                            .max_w_full()
                            .h(px(24.0))
                            .px(px(8.0))
                            .gap(px(4.0))
                            .items_center()
                            .rounded(dim::RAD_BTN)
                            .border_1()
                            .border_color(pal.line)
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_2)
                            .cursor_pointer()
                            .hover(move |s| s.bg(chip_hover))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.knowledge.select_document(&tid, window, cx);
                                this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                                cx.notify();
                            }))
                            .child(icon_12(Icon::ArrowRight, pal.text_3))
                            .child(div().min_w_0().truncate().child(target_title)),
                    );
                }
                for (j, (src_id, src_title)) in incoming.into_iter().enumerate() {
                    let sid = src_id.clone();
                    neighbors = neighbors.child(
                        h_flex()
                            .id(SharedString::from(format!("kn-gr-in-{i}-{j}")))
                            .max_w_full()
                            .h(px(24.0))
                            .px(px(8.0))
                            .gap(px(4.0))
                            .items_center()
                            .rounded(dim::RAD_BTN)
                            .border_1()
                            .border_color(pal.line)
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_2)
                            .cursor_pointer()
                            .hover(move |s| s.bg(chip_hover))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.knowledge.select_document(&sid, window, cx);
                                this.knowledge.pane_mode = KnowledgePaneMode::Reader;
                                cx.notify();
                            }))
                            .child(icon_12(Icon::Link, pal.text_3))
                            .child(div().min_w_0().truncate().child(src_title)),
                    );
                }
                card = card.child(neighbors);
            }

            node_list = node_list.child(card);
        }
    }

    v_flex()
        .w_full()
        .gap(px(12.0))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!(
                            "{} 节点 · {} 关联",
                            graph.nodes.len(),
                            graph.edges.len()
                        )),
                )
                .child(
                    v3_btn(
                        "kn-gr-linked-only",
                        "仅看关联",
                        None,
                        if ks.graph_only_linked {
                            BtnKind::Active
                        } else {
                            BtnKind::Ghost
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.knowledge.graph_only_linked = !this.knowledge.graph_only_linked;
                        cx.notify();
                    })),
                )
                .child(
                    icon_btn_tip("kn-gr-refresh", Icon::Sync, false, "刷新双链关系图", None, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.knowledge.refresh_graph();
                            cx.notify();
                        })),
                ),
        )
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(node_list)
        .into_any_element()
}
