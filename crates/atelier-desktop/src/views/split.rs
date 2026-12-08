//! Phase 2 — Generalized Split Workspace (`分屏`).
//!
//! Allows pairing any two views side-by-side (`Runbook` / `Knowledge` / `SSH` / `Database`),
//! adjusting the split ratio (`40/60`, `50/50`, `60/40`), swapping panes, and saving the current
//! combination as a reusable workspace preset. Preserves the v3 pencil-draft rule (Runbook steps
//! populate SSH Compose Bar or DB SQL editor as drafts and NEVER auto-execute).

use crate::app::{AtelierApp, MainSection, ResizeTarget};
use crate::icons::{Icon, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{
    self, BtnKind, env_badge, icon_btn_tip, seg_container, seg_item, status_dot, v3_btn,
};
use crate::views::knowledge::{
    MdBlock, parse_markdown_blocks, render_code_with_brass_overrides,
};
use crate::views::ssh::render_terminal_canvas_and_composer;
use atelier_host_core::WorkspacePreset;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::model::ExecutableSnippet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitPaneKind {
    Runbook,
    Knowledge,
    Ssh,
    Database,
}

impl SplitPaneKind {
    pub const ALL: &'static [(Self, &'static str, &'static str)] = &[
        (Self::Runbook, "runbook", "手册"),
        (Self::Knowledge, "knowledge", "知识库"),
        (Self::Ssh, "ssh", "终端"),
        (Self::Database, "database", "数据库"),
    ];

    pub fn from_key(key: &str) -> Self {
        match key.trim().to_ascii_lowercase().as_str() {
            "knowledge" => Self::Knowledge,
            "ssh" | "terminal" => Self::Ssh,
            "database" | "db" => Self::Database,
            _ => Self::Runbook,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Runbook => "runbook",
            Self::Knowledge => "knowledge",
            Self::Ssh => "ssh",
            Self::Database => "database",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Runbook => "Runbook",
            Self::Knowledge => "知识库",
            Self::Ssh => "终端",
            Self::Database => "数据库",
        }
    }
}

pub fn render_split(
    app: &AtelierApp,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let left_kind = SplitPaneKind::from_key(&app.config.window_layout.split_left);
    let right_raw = SplitPaneKind::from_key(&app.config.window_layout.split_right);
    let effective_right = if right_raw == left_kind {
        match left_kind {
            SplitPaneKind::Ssh => SplitPaneKind::Runbook,
            _ => SplitPaneKind::Ssh,
        }
    } else {
        right_raw
    };
    let ratio = app.config.window_layout.split_ratio_pct.clamp(20, 80);

    let mut left_seg = seg_container(pal);
    for &(kind, key, lbl) in SplitPaneKind::ALL {
        let on = left_kind == kind;
        left_seg = left_seg.child(
            seg_item(SharedString::from(format!("sp-l-{key}")), lbl, on, pal).on_click(
                cx.listener(move |this, _, _, cx| {
                    if SplitPaneKind::from_key(&this.config.window_layout.split_right) == kind {
                        std::mem::swap(
                            &mut this.config.window_layout.split_left,
                            &mut this.config.window_layout.split_right,
                        );
                    } else {
                        this.config.window_layout.split_left = key.into();
                    }
                    this.save_config();
                    cx.notify();
                }),
            ),
        );
    }

    let mut right_seg = seg_container(pal);
    for &(kind, key, lbl) in SplitPaneKind::ALL {
        let on = effective_right == kind;
        right_seg = right_seg.child(
            seg_item(SharedString::from(format!("sp-r-{key}")), lbl, on, pal).on_click(
                cx.listener(move |this, _, _, cx| {
                    if SplitPaneKind::from_key(&this.config.window_layout.split_left) == kind {
                        std::mem::swap(
                            &mut this.config.window_layout.split_left,
                            &mut this.config.window_layout.split_right,
                        );
                    } else {
                        this.config.window_layout.split_right = key.into();
                    }
                    this.save_config();
                    cx.notify();
                }),
            ),
        );
    }

    let active_ratio_pct = if ratio < 45 {
        40
    } else if ratio <= 55 {
        50
    } else {
        60
    };
    let mut ratio_seg = seg_container(pal);
    for (pct, lbl) in [(40u8, "4:6"), (50u8, "5:5"), (60u8, "6:4")] {
        let on = pct == active_ratio_pct;
        ratio_seg = ratio_seg.child(
            seg_item(SharedString::from(format!("sp-rat-{pct}")), lbl, on, pal).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.config.window_layout.split_ratio_pct = pct;
                    this.save_config();
                    cx.notify();
                }),
            ),
        );
    }

    let pane_pickers = h_flex()
        .id("sp-ctrl-scroll")
        .flex_1()
        .min_w_0()
        .gap(px(8.0))
        .items_center()
        .overflow_x_scroll()
        .child(
            div()
                .flex_none()
                .whitespace_nowrap()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("左"),
        )
        .child(left_seg)
        .child(
            icon_btn_tip("sp-swap", Icon::ArrowLeftRight, false, "对调左右窗格", None, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    std::mem::swap(
                        &mut this.config.window_layout.split_left,
                        &mut this.config.window_layout.split_right,
                    );
                    this.save_config();
                    cx.notify();
                })),
        )
        .child(
            div()
                .flex_none()
                .whitespace_nowrap()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("右"),
        )
        .child(right_seg);

    let ctrl_bar = h_flex()
        .flex_none()
        .w_full()
        .h(px(38.0))
        .px(px(12.0))
        .gap(px(8.0))
        .items_center()
        .bg(pal.bg_1)
        .border_b_1()
        .border_color(pal.line)
        .child(pane_pickers)
        .child(ratio_seg)
        .child(
            v3_btn(
                "sp-save-preset",
                "存为场景",
                Some(Icon::Bookmark),
                BtnKind::Secondary,
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                let (l, r) = this.effective_split_kinds();
                let name = format!("{} + {}", l.label(), r.label());
                if let Some(existing) = this.config.presets.iter_mut().find(|p| {
                    p.active_section == "split"
                        && p.split_left.as_deref() == Some(l.key())
                        && p.split_right.as_deref() == Some(r.key())
                        && p.active_project_id == this.active_project_id
                }) {
                    existing.name = name.clone();
                    let id = existing.id.clone();
                    this.config.active_preset_id = id;
                    this.save_config();
                    this.set_status_banner(format!("已更新分屏场景「{name}」"));
                    cx.notify();
                    return;
                }
                let id = format!("preset-{}", &uuid::Uuid::new_v4().simple().to_string()[..6]);
                let preset = WorkspacePreset {
                    id: id.clone(),
                    name: name.clone(),
                    active_section: "split".into(),
                    active_project_id: this.active_project_id.clone(),
                    split_left: Some(l.key().into()),
                    split_right: Some(r.key().into()),
                    description: format!("{} 与 {} 并排联动", l.label(), r.label()),
                };
                this.config.presets.push(preset);
                this.config.active_preset_id = id;
                this.save_config();
                this.set_status_banner(format!("已保存分屏场景「{name}」"));
                cx.notify();
            })),
        );

    let left_el = render_split_pane(left_kind, true, app, pal, window, cx);
    let right_el = render_split_pane(effective_right, false, app, pal, window, cx);
    let left_pct = (ratio as f32) / 100.0;
    let is_resizing = app
        .active_resize
        .is_some_and(|d| d.target == ResizeTarget::SplitWorkspace);
    let container_w = (app.config.window_layout.width
        - if app.sidebar_collapsed {
            0.0
        } else {
            app.sidebar_width
        })
    .max(480.0);

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(ctrl_bar)
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_basis(relative(left_pct))
                        .flex_shrink()
                        .h_full()
                        .min_w(px(220.0))
                        .overflow_hidden()
                        .child(left_el),
                )
                .child(
                    ui::resize_divider_v("sp-resize", is_resizing, pal)
                        .tooltip(ui::tip("拖动调整分屏比例 · 双击恢复 5:5"))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                if ev.click_count >= 2 {
                                    this.config.window_layout.split_ratio_pct = 50;
                                    this.save_config();
                                    cx.notify();
                                } else {
                                    this.begin_resize(
                                        ResizeTarget::SplitWorkspace,
                                        ev.position,
                                        f32::from(this.config.window_layout.split_ratio_pct),
                                        container_w,
                                        cx,
                                    );
                                }
                            }),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(220.0))
                        .h_full()
                        .overflow_hidden()
                        .child(right_el),
                ),
        )
        .into_any_element()
}

fn render_split_pane(
    kind: SplitPaneKind,
    _is_left: bool,
    app: &AtelierApp,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    match kind {
        SplitPaneKind::Runbook => render_runbook_pane(app, pal, cx).into_any_element(),
        SplitPaneKind::Ssh => render_terminal_pane(app, pal, window, cx).into_any_element(),
        // Knowledge and Database run in compact mode when embedded inside Split view so toolbars stay uncluttered.
        SplitPaneKind::Knowledge => {
            crate::views::knowledge::render_knowledge_pane(app, pal, true, cx)
        }
        SplitPaneKind::Database => {
            crate::views::database::render_database_pane(app, pal, true, cx)
        }
    }
}

fn render_runbook_pane(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let parsed_doc = app
        .knowledge
        .selected_parsed
        .as_ref()
        .filter(|p| !p.snippets.is_empty())
        .cloned()
        .or_else(|| app.knowledge.default_runbook_parsed.clone())
        .or_else(|| app.knowledge.selected_parsed.clone());

    let displayed_doc_id = parsed_doc.as_ref().map(|p| p.frontmatter.id.clone());
    let doc_title = parsed_doc
        .as_ref()
        .map(|p| p.frontmatter.title.clone())
        .unwrap_or_else(|| "运维手册".into());

    let target_host = app
        .ssh
        .active_tab()
        .map(|t| t.title.clone())
        .or_else(|| app.ssh.store.hosts.first().map(|h| h.name.clone()))
        .unwrap_or_else(|| "本机终端".into());

    let pane_header = h_flex()
        .flex_none()
        .w_full()
        .h(px(40.0))
        .pl(px(16.0))
        .pr(px(8.0))
        .gap(px(8.0))
        .items_center()
        .border_b_1()
        .border_color(pal.line)
        .child(icon_16(Icon::BookOpen, pal.text_3))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(13.0))
                .line_height(px(20.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .truncate()
                .child(doc_title.clone()),
        )
        .child(
            div()
                .flex_none()
                .whitespace_nowrap()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("Runbook"),
        )
        .child(
            icon_btn_tip(
                "split-open-kn",
                Icon::Maximize,
                false,
                "在知识库中全屏打开",
                None,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if let Some(did) = &displayed_doc_id {
                    this.knowledge.select_document(did, window, cx);
                }
                this.navigate_to(MainSection::KnowledgeSlot, cx);
            })),
        );

    let mut body = v_flex()
        .w_full()
        .px(px(32.0))
        .pt(px(32.0))
        .pb(px(40.0))
        .child(
            div()
                .flex_none()
                .text_size(px(22.0))
                .line_height(px(32.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.text_1)
                .child(doc_title),
        )
        .child(
            div()
                .flex_none()
                .mt(px(8.0))
                .text_size(px(14.0))
                .line_height(px(24.0))
                .text_color(pal.text_2)
                .child("按顺序操作，每一步只会填入目标输入框作为草稿，由你确认后发送"),
        );

    if let Some(doc) = parsed_doc {
        let overrides = if app.knowledge.selected_doc_id.as_deref() == Some(doc.frontmatter.id.as_str()) {
            app.knowledge.effective_runbook_overrides(cx)
        } else {
            std::collections::BTreeMap::new()
        };
        let doc_id_key = doc.frontmatter.id.clone();
        let blocks = parse_markdown_blocks(&doc.body);
        let mut step_no = 0usize;
        for blk in blocks {
            if let MdBlock::RunbookBlock {
                target_app,
                title,
                code,
                confirm_required,
                params,
            } = blk
            {
                step_no += 1;
                let n = step_no;
                let is_ssh = target_app == "ssh";
                let sent_time = app
                    .split_sent_steps
                    .iter()
                    .find(|(did, idx, _)| did == &doc_id_key && *idx == n)
                    .map(|(_, _, t)| t.clone());
                let snippet = ExecutableSnippet {
                    id: format!("sp_rb_{n}"),
                    doc_id: doc.frontmatter.id.clone(),
                    title: title.clone(),
                    lang: if is_ssh { "bash".into() } else { "sql".into() },
                    target_app: target_app.clone(),
                    code: code.clone(),
                    params: params.clone(),
                    confirm_required,
                    start_line: 1,
                };
                let title_cl = title.clone();
                let source_label = format!("Runbook 第 {n} 步");

                let is_used = sent_time.is_some();
                let snippet_refill = snippet.clone();
                let source_refill = source_label.clone();
                let title_refill = title_cl.clone();
                let doc_id_refill = doc_id_key.clone();
                let doc_id_ssh = doc_id_key.clone();
                let doc_id_db = doc_id_key.clone();
                let right_ctrl: AnyElement = if let Some(ts) = sent_time {
                    let hover_bg = pal.raise;
                    h_flex()
                        .id(("split-refill", n))
                        .flex_none()
                        .h(px(28.0))
                        .px(px(8.0))
                        .gap(px(6.0))
                        .items_center()
                        .rounded(dim::RAD_BTN)
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover_bg))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            let overrides = if this.knowledge.selected_doc_id.as_deref()
                                == Some(doc_id_refill.as_str())
                            {
                                this.knowledge.effective_runbook_overrides(cx)
                            } else {
                                std::collections::BTreeMap::new()
                            };
                            let rendered = snippet_refill.render_command(&overrides);
                            let now_hm = chrono::Local::now().format("%H:%M").to_string();
                            this.split_sent_steps
                                .retain(|(d, i, _)| !(d == &doc_id_refill && *i == n));
                            this.split_sent_steps
                                .push((doc_id_refill.clone(), n, now_hm));
                            if is_ssh {
                                this.dispatch_runbook_to_ssh_with_confirm(
                                    &rendered,
                                    &source_refill,
                                    confirm_required,
                                    window,
                                    cx,
                                );
                                cx.notify();
                            } else {
                                this.dispatch_runbook_to_db(&rendered, &title_refill, cx);
                            }
                        }))
                        .child(icon_14(Icon::Check, pal.text_3))
                        .child(format!("{ts} 已填入"))
                        .into_any_element()
                } else if is_ssh {
                    v3_btn(
                        ("split-fill-ssh", n),
                        "填入终端",
                        Some(Icon::PencilLine),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let overrides = if this.knowledge.selected_doc_id.as_deref()
                            == Some(doc_id_ssh.as_str())
                        {
                            this.knowledge.effective_runbook_overrides(cx)
                        } else {
                            std::collections::BTreeMap::new()
                        };
                        let rendered = snippet.render_command(&overrides);
                        let now_hm = chrono::Local::now().format("%H:%M").to_string();
                        this.split_sent_steps
                            .retain(|(d, i, _)| !(d == &doc_id_ssh && *i == n));
                        this.split_sent_steps.push((doc_id_ssh.clone(), n, now_hm));
                        this.dispatch_runbook_to_ssh_with_confirm(
                            &rendered,
                            &source_label,
                            confirm_required,
                            window,
                            cx,
                        );
                        cx.notify();
                    }))
                    .into_any_element()
                } else {
                    v3_btn(
                        ("split-fill-db", n),
                        "填入编辑器",
                        Some(Icon::PencilLine),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let overrides = if this.knowledge.selected_doc_id.as_deref()
                            == Some(doc_id_db.as_str())
                        {
                            this.knowledge.effective_runbook_overrides(cx)
                        } else {
                            std::collections::BTreeMap::new()
                        };
                        let rendered = snippet.render_command(&overrides);
                        let now_hm = chrono::Local::now().format("%H:%M").to_string();
                        this.split_sent_steps
                            .retain(|(d, i, _)| !(d == &doc_id_db && *i == n));
                        this.split_sent_steps.push((doc_id_db.clone(), n, now_hm));
                        this.dispatch_runbook_to_db(&rendered, &title_cl, cx);
                    }))
                    .into_any_element()
                };

                let host_tag = if is_ssh {
                    target_host.clone()
                } else {
                    app.database
                        .current_connection()
                        .map(|c| c.config.name.clone())
                        .unwrap_or_else(|| "数据库".into())
                };

                body = body
                    .child(
                        h_flex()
                            .flex_none()
                            .mt(px(24.0))
                            .mb(px(12.0))
                            .items_center()
                            .text_size(px(14.0))
                            .line_height(px(20.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.text_1)
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(20.0))
                                    .font_family(mono_font_family())
                                    .font_weight(FontWeight::NORMAL)
                                    .text_color(pal.text_3)
                                    .child(format!("{n}")),
                            )
                            .child(div().flex_1().min_w_0().child(title)),
                    )
                    .child(
                        v_flex()
                            .flex_none()
                            .w_full()
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(pal.line)
                            .overflow_hidden()
                            .when(is_used, |el| el.opacity(0.65))
                            .child(
                                h_flex()
                                    .flex_none()
                                    .h(px(40.0))
                                    .pl(px(12.0))
                                    .pr(px(6.0))
                                    .gap(px(8.0))
                                    .items_center()
                                    .child(icon_16(
                                        if is_ssh {
                                            Icon::Terminal
                                        } else {
                                            Icon::Database
                                        },
                                        pal.text_3,
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(13.0))
                                            .text_color(pal.text_2)
                                            .child(host_tag),
                                    )
                                    .when(confirm_required, |el| {
                                        el.child(
                                            div()
                                                .flex_none()
                                                .whitespace_nowrap()
                                                .text_size(px(12.0))
                                                .text_color(pal.text_3)
                                                .child("发送前需确认"),
                                        )
                                    })
                                    .child(right_ctrl),
                            )
                            .child(
                                div()
                                    .id(("split-rb-code", n))
                                    .mx(px(4.0))
                                    .mb(px(4.0))
                                    .p(px(12.0))
                                    .rounded(dim::RAD_ROW)
                                    .bg(pal.bg_0)
                                    .overflow_x_scroll()
                                    .child(render_code_with_brass_overrides(&code, &overrides, pal)),
                            ),
                    );
            }
        }
        if step_no == 0 {
            body = body.child(
                div()
                    .mt(px(24.0))
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("当前文档还没有可执行步骤，可在知识库中选择 Runbook 或新增代码块"),
            );
        }
    } else {
        body = body.child(
            div()
                .mt(px(24.0))
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child("当前知识空间尚无 Runbook 文档，请先在知识库新建或选择运维手册"),
        );
    }

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(pane_header)
        .child(
            div()
                .id("split-runbook-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(body),
        )
}

fn render_terminal_pane(
    app: &AtelierApp,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let active = app.ssh.active_tab();
    let live = active.is_some_and(|t| t.is_alive());
    let title = active
        .map(|t| t.title.clone())
        .unwrap_or_else(|| "本机终端".into());
    let env_str = active.map(|t| t.env.as_str()).unwrap_or("dev");
    let sub_addr = active
        .and_then(|t| {
            t.host_id
                .as_deref()
                .and_then(|hid| app.ssh.store.hosts.iter().find(|h| h.id == hid))
                .or(t.host_snapshot.as_ref())
                .map(|h| format!("{}@{}", h.username, h.hostname))
        })
        .unwrap_or_else(|| "本机终端".into());
    let bc_enabled = app.ssh.broadcast.is_enabled();
    let bc_plan = app.ssh.broadcast.plan_dispatch();

    let pane_header = h_flex()
        .flex_none()
        .w_full()
        .h(px(40.0))
        .pl(px(16.0))
        .pr(px(8.0))
        .gap(px(8.0))
        .items_center()
        .border_b_1()
        .border_color(pal.line)
        .child(status_dot(live, pal))
        .child(
            div()
                .flex_none()
                .whitespace_nowrap()
                .text_size(px(13.0))
                .line_height(px(20.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child(title),
        )
        .when_some(env_badge(env_str, pal), |el, b| el.child(b))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .truncate()
                .child(sub_addr),
        )
        .child(
            icon_btn_tip(
                "split-open-ssh",
                Icon::Maximize,
                false,
                "在终端中全屏打开",
                None,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.navigate_to(MainSection::SshSlot, cx);
            })),
        );

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(pane_header)
        .when(bc_enabled, |el| {
            el.child(crate::views::ssh::render_broadcast_strip(
                &app.ssh, &bc_plan, pal, cx,
            ))
        })
        .child(render_terminal_canvas_and_composer(app, false, pal, window, cx))
}
