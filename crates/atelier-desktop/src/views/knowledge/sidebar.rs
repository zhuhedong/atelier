//! Unified 248px left sidebar for Knowledge Hub (`docs/design/src/sides.mjs`).
//!
//! Quiet, borderless v3 rows with:
//! - Search box with instant clear (`×`), `Enter` jump, and matched snippet previews
//! - Multi-Space switcher with Create, Rename, Reveal in Finder/Explorer, Rescan & Safe Remove
//! - Active filter pills (Hybrid / Project / Tag) with 1-click clear
//! - Collection filters (All / Favorite / Runbook / Clip / Feed / Local-only)
//! - Dynamic section header and auto-saving document selection

use super::{KnowledgeDocSummary, KnowledgeFilterKind, count_for_filter, format_relative_time};
use crate::app::{AtelierApp, MainSection, RecentActivityItem, RecentActivityTarget};
use crate::icons::{Icon, icon_12, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, format_thousands};
use crate::ui::{
    BtnKind, RowLeading, bare_input_slot, sidebar_group, sidebar_project_filter_row, sidebar_row,
    sidebar_row2, tip, toggle_switch, v3_btn, v3_input_sm, with_context_menu,
};
use chrono::Utc;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::menu::PopupMenuItem;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::model::KnowledgeKind;

pub fn doc_row_icon(doc: &KnowledgeDocSummary) -> Icon {
    if doc.ai_exclude {
        Icon::EyeOff
    } else if doc.favorite {
        Icon::Bookmark
    } else {
        match doc.kind {
            KnowledgeKind::Runbook => Icon::SquareTerminal,
            KnowledgeKind::Clip => Icon::Scissors,
            KnowledgeKind::Feed => Icon::Rss,
            _ => Icon::FileText,
        }
    }
}

pub fn doc_row_meta(doc: &KnowledgeDocSummary) -> String {
    if let Some(snippet) = doc
        .snippet_preview
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return snippet.to_owned();
    }
    if doc.ai_exclude {
        return "仅本机 · 不发给 AI".into();
    }
    let kind_label = match doc.kind {
        KnowledgeKind::Runbook => "Runbook",
        KnowledgeKind::Clip => "剪藏",
        KnowledgeKind::Feed => "订阅",
        _ => "笔记",
    };
    if doc.highlight_count > 0 {
        format!("{kind_label} · {} 处划线", doc.highlight_count)
    } else if !doc.project.is_empty() {
        format!("{kind_label} · {}", doc.project)
    } else {
        format!("{kind_label} · {}", format_relative_time(doc.updated_at, Utc::now()))
    }
}

/// Renders the Knowledge section inside the unified 248px left sidebar.
pub fn render_knowledge_sidebar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ks = &app.knowledge;
    let active_space = ks.active_space().clone();
    let has_query = !ks.search_query.trim().is_empty();

    // 32px sidebar search capsule with instant clear (`×`) button
    let clear_hover = pal.raise_2;
    let filter_box = h_flex()
        .flex_none()
        .mx(px(12.0))
        .mt(px(4.0))
        .mb(px(8.0))
        .h(px(32.0))
        .px(px(8.0))
        .gap(px(6.0))
        .items_center()
        .rounded(dim::RAD_ROW)
        .bg(pal.raise)
        .child(icon_16(Icon::Search, pal.text_3))
        .child(bare_input_slot(&ks.search_input))
        .when(has_query, |el| {
            el.child(
                div()
                    .id("kn-search-clear")
                    .flex()
                    .flex_none()
                    .size(px(20.0))
                    .items_center()
                    .justify_center()
                    .rounded(px(4.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(clear_hover))
                    .tooltip(tip("清除搜索"))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.knowledge.clear_search(window, cx);
                        cx.notify();
                    }))
                    .child(icon_12(Icon::X, pal.text_3)),
            )
        });

    let mut list = v_flex().w_full().px(px(8.0)).pb(px(8.0)).gap(px(2.0));

    // Active filter indicators (only shown when non-default filters are active)
    if ks.hybrid_search_enabled {
        let hover_bg = pal.raise_2;
        list = list.child(
            h_flex()
                .id("kn-hybrid-active-row")
                .flex_none()
                .w_full()
                .h(px(28.0))
                .px(px(8.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(pal.raise)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_2)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.hybrid_search_enabled = false;
                    this.knowledge.hybrid_hits_cache = None;
                    this.knowledge.refresh_visible_docs();
                    this.knowledge.status_msg = "已切换为本机全文检索".into();
                    cx.notify();
                }))
                .child(icon_12(Icon::Zap, pal.accent_ink))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(if ks.hybrid_search_busy {
                            "语义混合检索中"
                        } else {
                            "混合检索已开启"
                        }),
                )
                .child(icon_12(Icon::X, pal.text_3)),
        );
    }

    if let Some(proj) = ks.filter_project.as_ref() {
        list = list.child(
            sidebar_project_filter_row("kn-proj-active-row", app.project_label_for(proj), pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_active_project(None);
                    cx.notify();
                })),
        );
    }

    if let Some(tag) = ks.filter_tag.as_ref() {
        let hover_bg = pal.raise_2;
        list = list.child(
            h_flex()
                .id("kn-tag-active-row")
                .flex_none()
                .w_full()
                .h(px(28.0))
                .px(px(8.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(pal.raise)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_2)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.knowledge.filter_tag = None;
                    this.knowledge.refresh_visible_docs();
                    cx.notify();
                }))
                .child(icon_12(Icon::Tag, pal.text_3))
                .child(div().flex_1().min_w_0().truncate().child(format!("#{tag}")))
                .child(icon_12(Icon::X, pal.text_3)),
        );
    }

    // Space selector row
    let hover_bg = pal.raise;
    list = list.child(
        h_flex()
            .id("kn-space-toggle")
            .w_full()
            .min_h(dim::ROW_H)
            .px(px(8.0))
            .gap(px(8.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .bg(if ks.space_menu_open {
                pal.raise
            } else {
                Hsla::transparent_black()
            })
            .text_size(px(13.0))
            .text_color(if ks.space_menu_open {
                pal.text_1
            } else {
                pal.text_2
            })
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .on_click(cx.listener(|this, _, _, cx| {
                let next = !this.knowledge.space_menu_open;
                this.knowledge.close_popovers();
                this.knowledge.space_menu_open = next;
                cx.notify();
            }))
            .child(icon_16(
                if active_space.default_ai_exclude {
                    Icon::EyeOff
                } else {
                    Icon::Library
                },
                pal.text_3,
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(active_space.name.clone()),
            )
            .child(icon_14(Icon::ChevronsUpDown, pal.text_3)),
    );

    if ks.space_menu_open {
        let mut sm = v_flex()
            .flex_none()
            .my(px(4.0))
            .p(px(4.0))
            .gap(px(2.0))
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line);

        for (i, sp) in ks.spaces.iter().enumerate() {
            let active = i == ks.active_space_idx;
            let confirming_rm = ks.confirm_remove_space_idx == Some(i);
            let meta = if sp.default_ai_exclude {
                Some(SharedString::from("仅本机"))
            } else {
                None
            };
            let row_main = sidebar_row(
                ("kn-sp-opt", i),
                Some(if sp.default_ai_exclude {
                    Icon::EyeOff
                } else {
                    Icon::Folder
                }),
                sp.name.clone(),
                meta,
                active,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.knowledge.switch_space(i, window, cx);
                this.knowledge.space_menu_open = false;
                cx.notify();
            }));

            if i == 0 {
                sm = sm.child(row_main);
            } else {
                let danger_hover = pal.danger_tint;
                sm = sm.child(
                    h_flex()
                        .w_full()
                        .gap(px(2.0))
                        .items_center()
                        .child(div().flex_1().min_w_0().child(row_main))
                        .child(
                            div()
                                .id(("kn-sp-rm", i))
                                .flex()
                                .flex_none()
                                .h(px(26.0))
                                .px(px(6.0))
                                .items_center()
                                .justify_center()
                                .rounded(dim::RAD_BTN)
                                .bg(if confirming_rm {
                                    pal.danger_tint
                                } else {
                                    Hsla::transparent_black()
                                })
                                .text_size(px(12.0))
                                .text_color(if confirming_rm {
                                    pal.danger
                                } else {
                                    pal.text_3
                                })
                                .cursor_pointer()
                                .hover(move |s| s.bg(danger_hover))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if this.knowledge.confirm_remove_space_idx == Some(i) {
                                        this.knowledge.remove_space(i, window, cx);
                                    } else {
                                        this.knowledge.confirm_remove_space_idx = Some(i);
                                    }
                                    cx.notify();
                                }))
                                .child(if confirming_rm {
                                    div().child("确认").into_any_element()
                                } else {
                                    icon_12(Icon::Trash, pal.text_3).into_any_element()
                                }),
                        ),
                );
            }
        }

        let reveal_root = active_space.root_dir.clone();
        let cur_space_name = active_space.name.clone();
        sm = sm.child(
            v_flex()
                .mt(px(4.0))
                .pt(px(4.0))
                .gap(px(2.0))
                .border_t_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .gap(px(4.0))
                        .child(
                            v3_btn(
                                "kn-sp-new-toggle",
                                "新建",
                                Some(Icon::Plus),
                                if ks.new_space_open {
                                    BtnKind::Active
                                } else {
                                    BtnKind::Ghost
                                },
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.new_space_open = !this.knowledge.new_space_open;
                                this.knowledge.renaming_space_open = false;
                                if this.knowledge.new_space_open {
                                    this.knowledge
                                        .new_space_name_input
                                        .update(cx, |i, cx| i.focus(window, cx));
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "kn-sp-rename-toggle",
                                "改名",
                                Some(Icon::Pencil),
                                if ks.renaming_space_open {
                                    BtnKind::Active
                                } else {
                                    BtnKind::Ghost
                                },
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let next = !this.knowledge.renaming_space_open;
                                this.knowledge.renaming_space_open = next;
                                this.knowledge.new_space_open = false;
                                if next {
                                    let val = cur_space_name.clone();
                                    this.knowledge.rename_space_input.update(cx, |i, cx| {
                                        i.set_value(val, window, cx);
                                        i.focus(window, cx);
                                    });
                                }
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(4.0))
                        .child(
                            v3_btn(
                                "kn-sp-reveal",
                                "打开目录",
                                Some(Icon::FolderOpen),
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.reveal_path(&reveal_root);
                                this.knowledge.space_menu_open = false;
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "kn-sp-rescan",
                                "同步",
                                Some(Icon::Sync),
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.rescan_space(window, cx);
                                this.knowledge.space_menu_open = false;
                                cx.notify();
                            })),
                        ),
                ),
        );

        if ks.renaming_space_open {
            sm = sm.child(
                h_flex()
                    .mt(px(4.0))
                    .p(px(4.0))
                    .gap(px(6.0))
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(v3_input_sm(&ks.rename_space_input, pal.bg_1, false)),
                    )
                    .child(
                        v3_btn("kn-sp-rename-ok", "确定", None, BtnKind::Primary, false, pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.rename_active_space(window, cx);
                                cx.notify();
                            })),
                    ),
            );
        }

        if ks.new_space_open {
            sm = sm.child(
                v_flex()
                    .mt(px(4.0))
                    .p(px(4.0))
                    .gap(px(8.0))
                    .child(v3_input_sm(&ks.new_space_name_input, pal.bg_1, false))
                    .child(
                        h_flex()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                h_flex()
                                    .gap(px(6.0))
                                    .items_center()
                                    .child(
                                        toggle_switch("kn-sp-priv", ks.new_space_ai_exclude, pal)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.knowledge.new_space_ai_exclude =
                                                    !this.knowledge.new_space_ai_exclude;
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.text_2)
                                            .child("仅本机"),
                                    ),
                            )
                            .child(div().flex_1())
                            .child(
                                v3_btn("kn-sp-create", "创建", None, BtnKind::Primary, false, pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if this.knowledge.create_space(window, cx) {
                                            this.knowledge.space_menu_open = false;
                                        }
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }
        list = list.child(sm);
    }

    // Collection filters (quiet v3 rows)
    for &(fk, ic, label) in KnowledgeFilterKind::ALL {
        let active = ks.filter_kind == fk && ks.filter_tag.is_none();
        let count = count_for_filter(&ks.all_docs, fk);
        let meta = if fk == KnowledgeFilterKind::Feed && ks.unread_feed_count > 0 {
            SharedString::from(format!(
                "{} 未读 · {}",
                format_thousands(ks.unread_feed_count),
                format_thousands(count)
            ))
        } else {
            SharedString::from(format_thousands(count))
        };
        list = list.child(
            sidebar_row(
                SharedString::from(format!("kn-fk-{fk:?}")),
                Some(ic),
                label,
                Some(meta),
                active,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.knowledge.filter_kind = fk;
                this.knowledge.filter_tag = None;
                this.knowledge.close_popovers();
                this.knowledge.refresh_visible_docs();
                cx.notify();
            })),
        );
    }

    // Dynamic section title reflecting search / tag / collection filter
    let section_title: String = if has_query {
        format!("搜索结果 · {}", format_thousands(ks.visible_docs.len()))
    } else if let Some(tag) = ks.filter_tag.as_ref() {
        format!("#{tag} · {}", format_thousands(ks.visible_docs.len()))
    } else {
        ks.filter_kind.section_label().to_string()
    };
    list = list.child(sidebar_group(section_title, None, false, pal));

    if ks.visible_docs.is_empty() {
        let any_filter = has_query
            || ks.filter_kind != KnowledgeFilterKind::All
            || ks.filter_tag.is_some()
            || ks.filter_project.is_some();
        list = list.child(
            v_flex()
                .px(px(8.0))
                .py(px(12.0))
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("没有符合条件的笔记"),
                )
                .when(any_filter, |el| {
                    el.child(
                        v3_btn("kn-reset-filters", "清除筛选", None, BtnKind::Secondary, false, pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.knowledge.filter_kind = KnowledgeFilterKind::All;
                                this.knowledge.filter_tag = None;
                                this.set_active_project(None);
                                this.knowledge.clear_search(window, cx);
                                cx.notify();
                            })),
                    )
                }),
        );
    } else {
        let space_root = active_space.root_dir.clone();
        for (i, doc) in ks.visible_docs.iter().enumerate() {
            let selected = ks.selected_doc_id.as_deref() == Some(doc.id.as_str());
            let doc_id = doc.id.clone();
            let doc_title = doc.title.clone();
            let doc_meta = doc_row_meta(doc);
            let doc_abs = space_root.join(&doc.rel_path);
            let is_fav = doc.favorite;
            let is_priv = doc.ai_exclude;
            let row_badge = if doc.kind == KnowledgeKind::Feed && ks.unread_doc_ids.contains(&doc.id) {
                Some(SharedString::from("未读"))
            } else {
                None
            };
            let view_handle = cx.entity().clone();
            let doc_id_click = doc_id.clone();
            let doc_title_click = doc_title.clone();
            let doc_meta_click = doc_meta.clone();

            list = list.child(with_context_menu(
                ("kn-doc-ctx", i),
                sidebar_row2(
                    ("kn-doc-row", i),
                    RowLeading::Icon(doc_row_icon(doc)),
                    doc_title.clone(),
                    doc_meta,
                    false,
                    row_badge,
                    selected,
                    pal,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.knowledge.space_menu_open = false;
                    this.knowledge.select_document(&doc_id_click, window, cx);
                    this.record_recent(RecentActivityItem {
                        key: format!("kn:{doc_id_click}"),
                        icon: Icon::FileText,
                        title: doc_title_click.clone(),
                        meta: doc_meta_click.clone(),
                        env: None,
                        target: RecentActivityTarget::KnowledgeDoc(doc_id_click.clone()),
                    });
                    this.navigate_to(MainSection::KnowledgeSlot, cx);
                })),
                move |menu, _window, _cx| {
                    let v1 = view_handle.clone();
                    let v2 = view_handle.clone();
                    let v3 = view_handle.clone();
                    let v4 = view_handle.clone();
                    let v5 = view_handle.clone();
                    let d1 = doc_id.clone();
                    let d2 = doc_id.clone();
                    let d3 = doc_id.clone();
                    let d4 = doc_id.clone();
                    let d5 = doc_id.clone();
                    let abs = doc_abs.clone();
                    menu.item(PopupMenuItem::new("打开文档").on_click(move |_, window, cx| {
                        let d = d1.clone();
                        v1.update(cx, |this, cx| {
                            this.knowledge.select_document(&d, window, cx);
                            this.navigate_to(MainSection::KnowledgeSlot, cx);
                        });
                    }))
                    .item(PopupMenuItem::new("在分屏中并排打开").on_click(
                        move |_, window, cx| {
                            let d = d2.clone();
                            v2.update(cx, |this, cx| {
                                this.knowledge.select_document(&d, window, cx);
                                this.navigate_to(MainSection::Split, cx);
                            });
                        },
                    ))
                    .separator()
                    .item(
                        PopupMenuItem::new(if is_fav { "取消收藏" } else { "加入收藏" }).on_click(
                            move |_, window, cx| {
                                let d = d3.clone();
                                v3.update(cx, |this, cx| {
                                    this.knowledge.select_document(&d, window, cx);
                                    this.knowledge.toggle_current_favorite(window, cx);
                                    cx.notify();
                                });
                            },
                        ),
                    )
                    .item(
                        PopupMenuItem::new(if is_priv {
                            "取消「仅本机 · 不发给 AI」"
                        } else {
                            "设为「仅本机 · 不发给 AI」"
                        })
                        .on_click(move |_, window, cx| {
                            let d = d4.clone();
                            v4.update(cx, |this, cx| {
                                this.knowledge.select_document(&d, window, cx);
                                this.knowledge.toggle_current_ai_exclude(window, cx);
                                cx.notify();
                            });
                        }),
                    )
                    .item(PopupMenuItem::new("在文件管理器中显示").on_click(
                        move |_, _, cx| {
                            cx.reveal_path(&abs);
                        },
                    ))
                    .separator()
                    .item(PopupMenuItem::new("删除文档").on_click(move |_, window, cx| {
                        let d = d5.clone();
                        v5.update(cx, |this, cx| {
                            this.knowledge.select_document(&d, window, cx);
                            this.knowledge.confirm_delete_doc_id = Some(d);
                            this.knowledge.more_menu_open = true;
                            this.navigate_to(MainSection::KnowledgeSlot, cx);
                        });
                    }))
                },
            ));
        }
    }

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(filter_box)
        .child(
            div()
                .id("kn-sidebar-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(list),
        )
        .into_any_element()
}
