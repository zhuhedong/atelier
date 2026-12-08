//! Atelier v3 — Launcher (`启动台`), mirroring `docs/design/src/pages/launcher.mjs`.

use crate::app::{AtelierApp, DevToolKind, MainSection, RecentActivityTarget, SettingsTab};
use crate::icons::{Icon, icon_16, icon_18};
use crate::theme::{AtelierPalette, dim};
use crate::ui::{self, BtnKind, DropdownItem, env_badge, kbd, pencil_label, v3_btn};
use atelier_host_core::{HostMetricsSnapshot, project_matches};
use atelier_protocol::EnvironmentLevel;
use chrono::{Datelike as _, Local, Weekday};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::model::KnowledgeKind;

fn cn_weekday(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "周一",
        Weekday::Tue => "周二",
        Weekday::Wed => "周三",
        Weekday::Thu => "周四",
        Weekday::Fri => "周五",
        Weekday::Sat => "周六",
        Weekday::Sun => "周日",
    }
}

pub fn render_launcher(
    app: &AtelierApp,
    _m: &HostMetricsSnapshot,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let vp_w: f32 = window.viewport_size().width.into();
    let avail_w = if app.sidebar_collapsed {
        vp_w
    } else {
        (vp_w - 248.0).max(480.0)
    };
    let stacked_cols = avail_w < 940.0;
    let show_mini_preview = if stacked_cols {
        avail_w >= 680.0
    } else {
        avail_w >= 1040.0
    };
    let outer_px = if avail_w < 840.0 { 24.0 } else { 40.0 };

    let now = Local::now();
    let date_str = format!(
        "{} 月 {} 日 {}",
        now.month(),
        now.day(),
        cn_weekday(now.weekday())
    );
    let proj_label = app.active_project_label();
    let kbd_label = if cfg!(target_os = "macos") {
        "⌘K"
    } else {
        "⌃⇧K"
    };

    // Header: Date + Real Project Dropdown + 48px Search launcher + Prefix hints
    #[derive(Clone)]
    enum LauncherProjChoice {
        All,
        Project(String),
        Manage,
    }
    let mut proj_items = vec![
        DropdownItem::new(
            LauncherProjChoice::All,
            "全部项目",
            app.active_project_id.is_none(),
        )
        .icon(Icon::Layers),
    ];
    for p in &app.config.projects {
        let sel = app
            .active_project_id
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(&p.id));
        let mut item = DropdownItem::new(
            LauncherProjChoice::Project(p.id.clone()),
            p.display_name().to_owned(),
            sel,
        )
        .icon(Icon::Folder);
        if p.env == EnvironmentLevel::Prod {
            item = item.meta("生产");
        }
        proj_items.push(item);
    }
    proj_items.push(
        DropdownItem::new(LauncherProjChoice::Manage, "管理项目...", false).icon(Icon::Settings),
    );

    let date_row = h_flex()
        .mb(px(12.0))
        .gap(px(8.0))
        .items_center()
        .text_size(px(13.0))
        .text_color(pal.text_3)
        .child(date_str)
        .child("·")
        .child(ui::v3_select_ghost(
            "lz-proj-dd",
            proj_label,
            proj_items,
            pal,
            cx,
            |this, choice, _window, cx| match choice {
                LauncherProjChoice::All => {
                    this.set_active_project(None);
                    cx.notify();
                }
                LauncherProjChoice::Project(pid) => {
                    this.set_active_project(Some(pid));
                    cx.notify();
                }
                LauncherProjChoice::Manage => {
                    this.open_project_management(cx);
                }
            },
        ));

    let search_hover = pal.bg_3;
    let search_border_hover = pal.line_2;
    let search_bar = h_flex()
        .id("lz-search-box")
        .flex_none()
        .w_full()
        .h(px(48.0))
        .pl(px(16.0))
        .pr(px(12.0))
        .gap(px(12.0))
        .items_center()
        .rounded(dim::RAD_CARD)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .text_size(px(15.0))
        .text_color(pal.text_3)
        .cursor_pointer()
        .hover(move |s| s.bg(search_hover).border_color(search_border_hover))
        .on_click(cx.listener(|this, _, window, cx| {
            this.open_palette_with_prefix("", window, cx);
        }))
        .child(icon_18(Icon::Search, pal.text_3))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .child("搜索笔记、主机和数据库，或输入动作"),
        )
        .child(kbd(kbd_label, pal));

    let hint_item = |id: &'static str, prefix: &'static str, label: &'static str, cx: &mut Context<AtelierApp>| {
        let hover_fg = pal.text_1;
        h_flex()
            .id(id)
            .gap(px(6.0))
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.text_color(hover_fg))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.open_palette_with_prefix(prefix, window, cx);
            }))
            .child(kbd(prefix, pal))
            .child(label)
    };

    let hints_row = h_flex()
        .mt(px(12.0))
        .gap(px(20.0))
        .items_center()
        .text_size(px(12.0))
        .text_color(pal.text_3)
        .child(hint_item("lz-h-kn", "/", "知识", cx))
        .child(hint_item("lz-h-ssh", "@", "主机", cx))
        .child(hint_item("lz-h-db", "#", "数据库", cx))
        .child(hint_item("lz-h-act", ">", "动作", cx));

    let head_block = v_flex()
        .flex_none()
        .w_full()
        .mb(px(40.0))
        .child(date_row)
        .child(search_bar)
        .child(hints_row);

    // ------------------------------------------------------------------------
    // Left Column (flex_1 ~ 680px): Continue Scene + Recent Items
    // ------------------------------------------------------------------------
    let active_host_name = app
        .ssh
        .active_tab()
        .map(|t| t.title.clone())
        .or_else(|| app.ssh.store.hosts.first().map(|h| h.name.clone()))
        .unwrap_or_else(|| "本机终端".into());
    let draft_count = usize::from(app.ssh.compose_draft_source.is_some())
        + usize::from(app.database.sql_draft_source.is_some());

    let active_preset = app
        .config
        .presets
        .iter()
        .find(|p| p.id == app.config.active_preset_id)
        .or_else(|| app.config.presets.first());
    let scene_title = active_preset
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "工作场景".into());
    let scene_desc = active_preset
        .map(|p| p.description.clone())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| format!("Runbook 与 {active_host_name} 并排"));
    let active_preset_id_for_restore = active_preset.map(|p| p.id.clone());

    let mut preset_pills = h_flex().gap(px(4.0)).flex_wrap().items_center();
    if app.config.presets.len() > 1 {
        for (idx, p) in app.config.presets.iter().enumerate() {
            let pid = p.id.clone();
            let is_cur = app.config.active_preset_id == p.id;
            preset_pills = preset_pills.child(
                v3_btn(
                    ("lz-pr", idx),
                    p.name.clone(),
                    None,
                    if is_cur {
                        BtnKind::Active
                    } else {
                        BtnKind::Ghost
                    },
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.config.active_preset_id = pid.clone();
                    this.save_config();
                    cx.notify();
                })),
            );
        }
    }

    let scene_card = div()
        .flex()
        .flex_row()
        .flex_none()
        .w_full()
        .p(px(20.0))
        .gap(px(24.0))
        .rounded(dim::RAD_SCENE)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden()
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .when(show_mini_preview, |el| el.min_h(px(168.0)))
                .justify_between()
                .child(
                    v_flex()
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(20.0))
                                .line_height(px(28.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .truncate()
                                .child(scene_title),
                        )
                        .child(
                            div()
                                .mt(px(4.0))
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .text_color(pal.text_2)
                                .child(scene_desc),
                        )
                        .when(draft_count > 0, |el| {
                            el.child(div().mt(px(12.0)).child(pencil_label(
                                format!("还有 {draft_count} 条草稿没发送"),
                                pal,
                            )))
                        }),
                )
                .child(
                    h_flex()
                        .mt(px(24.0))
                        .gap(px(8.0))
                        .flex_wrap()
                        .items_center()
                        .child(
                            v3_btn("lz-restore-scene", "恢复场景", None, BtnKind::Primary, true, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(pid) = &active_preset_id_for_restore {
                                        this.apply_workspace_preset(pid, cx);
                                    } else {
                                        this.navigate_to(MainSection::Split, cx);
                                    }
                                })),
                        )
                        .child(
                            v3_btn("lz-only-runbook", "只开 Runbook", None, BtnKind::Secondary, true, pal)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if let Some(rb) = this
                                        .knowledge
                                        .all_docs
                                        .iter()
                                        .find(|d| d.kind == KnowledgeKind::Runbook)
                                        .map(|d| d.id.clone())
                                    {
                                        this.knowledge.select_document(&rb, window, cx);
                                    }
                                    this.navigate_to(MainSection::KnowledgeSlot, cx);
                                })),
                        ),
                ),
        )
        .when(show_mini_preview, |el| el.child(render_mini_preview(pal)));

    // Recent items list (synthesized from live modules)
    let mut recent_list = v_flex().w_full();
    let row_hover = pal.raise;
    let make_recent = |id: SharedString,
                       ic: Icon,
                       title: String,
                       meta: String,
                       env: Option<&str>| {
        h_flex()
            .id(id)
            .flex_none()
            .h(px(40.0))
            .mx(px(-12.0))
            .px(px(12.0))
            .gap(px(12.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .cursor_pointer()
            .hover(move |s| s.bg(row_hover))
            .child(icon_16(ic, pal.text_3))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(13.0))
                    .text_color(pal.text_1)
                    .child(title),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap(px(12.0))
                    .items_center()
                    .child(
                        div()
                            .whitespace_nowrap()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(meta),
                    )
                    .when_some(env.and_then(|e| env_badge(e, pal)), |el, b| el.child(b)),
            )
    };

    let mut shown_recent = 0usize;
    let mut shown_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut shown_doc_id: Option<String> = None;
    let active_proj = app.active_project_id.as_deref();

    // 0. Real MRU history items recorded during this session (most recent first)
    for (idx, rec) in app.recent_items.iter().enumerate() {
        if shown_recent >= 6 {
            break;
        }
        let target = rec.target.clone();
        let matches_proj = match &target {
            RecentActivityTarget::KnowledgeDoc(did) => app
                .knowledge
                .all_docs
                .iter()
                .find(|d| d.id == *did)
                .is_some_and(|d| {
                    let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
                    project_matches(dp, active_proj)
                }),
            RecentActivityTarget::SshHost(hid) => app
                .ssh
                .store
                .hosts
                .iter()
                .find(|h| h.id == *hid)
                .is_some_and(|h| project_matches(h.project_id.as_deref(), active_proj)),
            RecentActivityTarget::DbConn(cid) => app
                .database
                .connections
                .iter()
                .find(|c| c.config.id == *cid)
                .is_some_and(|c| project_matches(c.config.project_id.as_deref(), active_proj)),
            RecentActivityTarget::RdpHost(hid) => app
                .rdp
                .store
                .hosts
                .iter()
                .find(|h| h.id == *hid)
                .is_some_and(|h| project_matches(h.project_id.as_deref(), active_proj)),
        };
        if !matches_proj {
            continue;
        }
        shown_keys.insert(rec.key.clone());
        if let RecentActivityTarget::KnowledgeDoc(did) = &target {
            shown_doc_id = Some(did.clone());
        }
        recent_list = recent_list.child(
            make_recent(
                SharedString::from(format!("lz-mru-{idx}")),
                rec.icon,
                rec.title.clone(),
                rec.meta.clone(),
                rec.env.as_deref(),
            )
            .on_click(cx.listener(move |this, _, window, cx| match &target {
                RecentActivityTarget::KnowledgeDoc(did) => {
                    this.knowledge.select_document(did, window, cx);
                    this.navigate_to(MainSection::KnowledgeSlot, cx);
                }
                RecentActivityTarget::SshHost(hid) => {
                    this.open_ssh_host(hid, cx);
                    window.focus(&this.ssh.canvas_focus);
                }
                RecentActivityTarget::DbConn(cid) => {
                    this.navigate_to(MainSection::Database, cx);
                    this.db_select_connection(cid.clone(), cx);
                }
                RecentActivityTarget::RdpHost(hid) => {
                    this.rdp.select_host(hid, window, cx);
                    this.navigate_to(MainSection::Rdp, cx);
                }
            })),
        );
        shown_recent += 1;
    }

    // 1. Starter fallback items if fewer than 5 MRU items exist
    if shown_recent < 5
        && let Some(doc) = app
            .knowledge
            .all_docs
            .iter()
            .filter(|d| {
                let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
                project_matches(dp, active_proj) && !shown_keys.contains(&format!("kn:{}", d.id))
            })
            .find(|d| d.kind == KnowledgeKind::Runbook)
            .or_else(|| {
                app.knowledge.all_docs.iter().find(|d| {
                    let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
                    project_matches(dp, active_proj) && !shown_keys.contains(&format!("kn:{}", d.id))
                })
            })
    {
        let did = doc.id.clone();
        shown_keys.insert(format!("kn:{did}"));
        shown_doc_id = Some(did.clone());
        let kind_lbl = match doc.kind {
            KnowledgeKind::Runbook => "Runbook",
            KnowledgeKind::Clip => "剪藏",
            KnowledgeKind::Feed => "订阅",
            _ => "笔记",
        };
        let meta = if doc.highlight_count > 0 {
            format!("{kind_lbl} · {} 处划线", doc.highlight_count)
        } else {
            kind_lbl.into()
        };
        let ic = if doc.ai_exclude {
            Icon::EyeOff
        } else {
            Icon::BookOpen
        };
        recent_list = recent_list.child(
            make_recent("lz-rec-doc".into(), ic, doc.title.clone(), meta, None).on_click(
                cx.listener(move |this, _, window, cx| {
                    this.knowledge.select_document(&did, window, cx);
                    this.navigate_to(MainSection::KnowledgeSlot, cx);
                }),
            ),
        );
        shown_recent += 1;
    }

    // 2. Top SSH host
    if shown_recent < 5
        && let Some(host) = app
            .ssh
            .store
            .hosts
            .iter()
            .find(|h| {
                project_matches(h.project_id.as_deref(), active_proj)
                    && !shown_keys.contains(&format!("ssh:{}", h.id))
            })
    {
        let hid = host.id.clone();
        shown_keys.insert(format!("ssh:{hid}"));
        let via = if host.gateway_id.is_some() {
            "4A"
        } else {
            "直连"
        };
        let connected = app.ssh.tabs.iter().any(|t| {
            t.is_alive()
                && (t.host_id.as_deref() == Some(host.id.as_str())
                    || (t.host_id.is_none() && t.title == host.name))
        });
        let meta = if connected {
            format!("已连接 · {via}")
        } else {
            via.into()
        };
        recent_list = recent_list.child(
            make_recent(
                "lz-rec-ssh".into(),
                Icon::Terminal,
                host.name.clone(),
                meta,
                Some(&host.env),
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.open_ssh_host(&hid, cx);
                window.focus(&this.ssh.canvas_focus);
            })),
        );
        shown_recent += 1;
    }

    // 3. Top Database connection
    if shown_recent < 5
        && let Some(conn) = app
            .database
            .connections
            .iter()
            .find(|c| {
                project_matches(c.config.project_id.as_deref(), active_proj)
                    && !shown_keys.contains(&format!("db:{}", c.config.id))
            })
    {
        let cid = conn.config.id.clone();
        shown_keys.insert(format!("db:{cid}"));
        let ro = app.database.workbench.toggles(&cid).read_only_lock;
        let meta = if ro { "只读" } else { "读写" }.to_string();
        recent_list = recent_list.child(
            make_recent(
                "lz-rec-db".into(),
                Icon::Database,
                conn.config.name.clone(),
                meta,
                Some(&conn.config.env),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.navigate_to(MainSection::Database, cx);
                this.db_select_connection(cid.clone(), cx);
            })),
        );
        shown_recent += 1;
    }

    // 4. Top RDP host
    if shown_recent < 5
        && let Some(host) = app
            .rdp
            .store
            .hosts
            .iter()
            .find(|h| {
                project_matches(h.project_id.as_deref(), active_proj)
                    && !shown_keys.contains(&format!("rdp:{}", h.id))
            })
    {
        let hid = host.id.clone();
        shown_keys.insert(format!("rdp:{hid}"));
        let meta = if host.ssh_tunnel_host_id.is_some() {
            "经 SSH 隧道"
        } else {
            "直连"
        }
        .to_string();
        recent_list = recent_list.child(
            make_recent(
                "lz-rec-rdp".into(),
                Icon::Monitor,
                host.name.clone(),
                meta,
                Some(&host.env),
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.rdp.select_host(&hid, window, cx);
                this.navigate_to(MainSection::Rdp, cx);
            })),
        );
        shown_recent += 1;
    }

    // 5. Private local-only doc (if distinct from earlier items)
    if shown_recent < 5
        && let Some(priv_doc) = app.knowledge.all_docs.iter().find(|d| {
            let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
            d.ai_exclude
                && shown_doc_id.as_deref() != Some(d.id.as_str())
                && !shown_keys.contains(&format!("kn:{}", d.id))
                && project_matches(dp, active_proj)
        })
    {
        let did = priv_doc.id.clone();
        recent_list = recent_list.child(
            make_recent(
                "lz-rec-priv".into(),
                Icon::EyeOff,
                priv_doc.title.clone(),
                "仅本机".into(),
                None,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.knowledge.select_document(&did, window, cx);
                this.navigate_to(MainSection::KnowledgeSlot, cx);
            })),
        );
        shown_recent += 1;
    }

    if shown_recent == 0 {
        recent_list = recent_list.child(
            div()
                .py(px(16.0))
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child(if active_proj.is_some() {
                    "当前项目下暂无关联资产，可在各模块中新建并归属到此项目"
                } else {
                    "暂无最近记录，可从上方搜索或新建笔记与主机"
                }),
        );
    }

    let continue_header = h_flex()
        .flex_none()
        .w_full()
        .min_h(px(28.0))
        .mb(px(12.0))
        .gap(px(8.0))
        .items_center()
        .justify_between()
        .child(
            div()
                .flex_none()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("继续"),
        )
        .when(app.config.presets.len() > 1, |el| el.child(preset_pills));

    let recent_header = h_flex()
        .w_full()
        .h(px(20.0))
        .mb(px(12.0))
        .items_center()
        .justify_between()
        .text_size(px(12.0))
        .text_color(pal.text_3)
        .child(if active_proj.is_some() {
            format!("项目资产 · {}", app.active_project_label())
        } else {
            "最近".into()
        })
        .when(active_proj.is_some(), |el| {
            let fg_hover = pal.text_1;
            el.child(
                div()
                    .id("lz-rec-clear-proj")
                    .cursor_pointer()
                    .hover(move |s| s.text_color(fg_hover))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.set_active_project(None);
                        cx.notify();
                    }))
                    .child("显示全部"),
            )
        });

    let left_col = v_flex()
        .flex_1()
        .min_w_0()
        .child(continue_header)
        .child(scene_card)
        .child(div().flex_none().mt(px(32.0)).child(recent_header))
        .child(recent_list);

    // ------------------------------------------------------------------------
    // Right Column (320px): Projects + Offline Micro-Tools
    // ------------------------------------------------------------------------
    let mut projects_col = v_flex().w_full().gap(px(4.0));
    if app.config.projects.is_empty() {
        projects_col = projects_col.child(
            h_flex()
                .py(px(12.0))
                .gap(px(10.0))
                .items_center()
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child("暂无项目配置"),
                )
                .child(
                    v3_btn(
                        "lz-proj-new",
                        "新建项目",
                        Some(Icon::Plus),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_project_management_new(window, cx);
                    })),
                ),
        );
    }

    for (i, proj) in app.config.projects.iter().enumerate() {
        let pid = proj.id.clone();
        let active = app
            .active_project_id
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(&proj.id));
        let counts = app.project_asset_counts(&proj.id);
        let count_line = counts.summary_line();
        let summary = if !count_line.is_empty() {
            count_line
        } else if !proj.description.trim().is_empty() {
            proj.description.clone()
        } else {
            "暂无关联资产".into()
        };

        let is_prod = proj.env == atelier_protocol::EnvironmentLevel::Prod;
        let right_meta: Option<AnyElement> = if active || is_prod {
            Some(
                h_flex()
                    .flex_none()
                    .mt(px(2.0))
                    .gap(px(8.0))
                    .items_center()
                    .when(is_prod, |el| {
                        el.when_some(ui::env_badge("prod", pal), |e, b| e.child(b))
                    })
                    .when(active, |el| {
                        el.child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.accent_ink)
                                .child("当前"),
                        )
                    })
                    .into_any_element(),
            )
        } else {
            None
        };

        projects_col = projects_col.child(
            h_flex()
                .id(("lz-pj", i))
                .flex_none()
                .mx(px(-12.0))
                .px(px(12.0))
                .py(px(8.0))
                .gap(px(12.0))
                .items_start()
                .rounded(dim::RAD_ROW)
                .when(active, |el| el.bg(pal.raise))
                .cursor_pointer()
                .hover(move |s| s.bg(row_hover))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let next = if this
                        .active_project_id
                        .as_deref()
                        .is_some_and(|a| a.eq_ignore_ascii_case(&pid))
                    {
                        None
                    } else {
                        Some(pid.clone())
                    };
                    this.set_active_project(next);
                    cx.notify();
                }))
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
                                .child(proj.display_name().to_owned()),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(summary),
                        ),
                )
                .when_some(right_meta, |el, m| el.child(m)),
        );
    }

    let tool_entries: &[(DevToolKind, Icon, &str)] = &[
        (DevToolKind::Json, Icon::Braces, "JSON 格式化"),
        (DevToolKind::Timestamp, Icon::Clock, "时间戳转换"),
        (DevToolKind::Jwt, Icon::KeyRound, "JWT 解码"),
        (DevToolKind::Cron, Icon::History, "Cron 表达式"),
        (DevToolKind::Regex, Icon::Search, "正则测试"),
        (DevToolKind::Http, Icon::Globe, "HTTP 接口调试"),
    ];
    let mut tools_col = v_flex().w_full();
    for (i, &(kind, ic, label)) in tool_entries.iter().enumerate() {
        tools_col = tools_col.child(
            h_flex()
                .id(("lz-tl", i))
                .flex_none()
                .h(px(36.0))
                .mx(px(-12.0))
                .px(px(12.0))
                .gap(px(12.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .text_size(px(13.0))
                .text_color(pal.text_2)
                .cursor_pointer()
                .hover(move |s| s.bg(row_hover))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.switch_devtool(kind, window, cx);
                    this.navigate_to(MainSection::DevTools, cx);
                }))
                .child(icon_16(ic, pal.text_3))
                .child(div().flex_1().min_w_0().truncate().child(label)),
        );
    }

    let manage_hover = pal.text_1;
    let projects_header = h_flex()
        .w_full()
        .h(px(20.0))
        .mb(px(12.0))
        .items_center()
        .justify_between()
        .text_size(px(12.0))
        .text_color(pal.text_3)
        .child("项目")
        .child(
            div()
                .id("lz-proj-manage")
                .cursor_pointer()
                .hover(move |s| s.text_color(manage_hover))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_project_management(cx);
                }))
                .child("管理"),
        );

    let right_col = v_flex()
        .when(!stacked_cols, |el| el.flex_none().w(px(320.0)))
        .when(stacked_cols, |el| el.flex_none().w_full())
        .child(projects_header)
        .child(projects_col)
        .child(div().flex_none().mt(px(32.0)).child(sec_header("小工具", Some("常用工具"), pal)))
        .child(tools_col);

    let onboarding_bar = if !app.config.onboarding_completed {
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .mb(px(24.0))
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(12.0))
                .flex_wrap()
                .items_center()
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .flex_1()
                        .min_w(px(240.0))
                        .gap(px(10.0))
                        .items_center()
                        .child(icon_16(Icon::ShieldCheck, pal.text_2))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .text_color(pal.text_2)
                                .child(if app.vault_locked {
                                    "首次使用建议先解锁保险库，并按需配置 AI 服务或本地 MCP"
                                } else {
                                    "保险库已解锁，可按需配置 AI 服务或本地 MCP"
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .flex_wrap()
                        .items_center()
                        .child(
                            v3_btn("ob-vault", "保险库", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_settings_tab = SettingsTab::Vault;
                                    this.navigate_to(MainSection::Settings, cx);
                                })),
                        )
                        .child(
                            v3_btn("ob-ai", "AI 服务", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_settings_tab = SettingsTab::RemoteAi;
                                    this.navigate_to(MainSection::Settings, cx);
                                })),
                        )
                        .child(
                            v3_btn("ob-mcp", "本地 MCP", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_settings_tab = SettingsTab::Mcp;
                                    this.navigate_to(MainSection::Settings, cx);
                                })),
                        )
                        .child(
                            v3_btn("ob-dismiss", "完成", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.config.onboarding_completed = true;
                                    this.save_config();
                                    cx.notify();
                                })),
                        ),
                ),
        )
    } else {
        None
    };

    let columns_block: AnyElement = if stacked_cols {
        v_flex()
            .flex_none()
            .w_full()
            .gap(px(32.0))
            .child(left_col)
            .child(right_col)
            .into_any_element()
    } else {
        h_flex()
            .flex_none()
            .w_full()
            .gap(px(40.0))
            .items_start()
            .child(left_col)
            .child(right_col)
            .into_any_element()
    };

    // Centered 1040px layout — typing any printable character opens Command Palette prefilled!
    div()
        .id("launcher-scroll")
        .size_full()
        .min_h_0()
        .overflow_y_scrollbar()
        .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
            let ks = &ev.keystroke;
            if this.palette_open
                || ks.modifiers.platform
                || ks.modifiers.control
                || ks.modifiers.alt
            {
                return;
            }
            if let Some(ch) = &ks.key_char
                && !ch.is_empty()
                && !ch.chars().all(char::is_control)
            {
                cx.stop_propagation();
                this.open_palette_with_prefix(ch, window, cx);
            }
        }))
        .child(
            h_flex()
                .w_full()
                .justify_center()
                .items_start()
                .pt(px(56.0))
                .px(px(outer_px))
                .pb(px(48.0))
                .child(
                    v_flex()
                        .w_full()
                        .max_w(px(1040.0))
                        .min_w_0()
                        .when_some(onboarding_bar, |el, b| el.child(b))
                        .child(head_block)
                        .child(columns_block),
                ),
        )
        .into_any_element()
}

fn sec_header(left: &'static str, right: Option<&'static str>, pal: &AtelierPalette) -> Div {
    h_flex()
        .w_full()
        .h(px(20.0))
        .mb(px(12.0))
        .items_center()
        .justify_between()
        .text_size(px(12.0))
        .text_color(pal.text_3)
        .child(left)
        .when_some(right, |el, r| el.child(r))
}

/// Miniature Runbook + Terminal preview card (`.mini`, 296×168px) from `launcher.html`.
fn render_mini_preview(pal: &AtelierPalette) -> Div {
    let line_bar = |pct: f32, col: Hsla, h: f32, mb: f32| {
        div()
            .w(relative(pct))
            .h(px(h))
            .mb(px(mb))
            .rounded(px(2.0))
            .bg(col)
    };
    let ink_dim = pal.text_1.opacity(0.16);
    let ink_head = pal.text_1.opacity(0.40);
    let ink_term = pal.text_1.opacity(0.22);

    let mini_doc = v_flex()
        .flex_none()
        .w(px(134.0))
        .h_full()
        .pt(px(14.0))
        .px(px(12.0))
        .border_r_1()
        .border_color(pal.line)
        .child(line_bar(0.72, ink_head, 6.0, 12.0))
        .child(line_bar(0.96, ink_dim, 4.0, 8.0))
        .child(line_bar(0.58, pal.hl_yellow_ink.opacity(0.75), 4.0, 8.0))
        .child(line_bar(0.84, ink_dim, 4.0, 8.0))
        .child(
            div()
                .w_full()
                .h(px(26.0))
                .mt(px(4.0))
                .mb(px(10.0))
                .rounded(px(4.0))
                .bg(pal.raise)
                .border_1()
                .border_color(pal.line),
        )
        .child(line_bar(0.90, ink_dim, 4.0, 8.0))
        .child(line_bar(0.62, ink_dim, 4.0, 8.0))
        .child(
            div()
                .w_full()
                .h(px(26.0))
                .mt(px(4.0))
                .rounded(px(4.0))
                .bg(pal.raise)
                .border_1()
                .border_color(pal.line),
        );

    let t_line = |segs: &[(f32, Hsla)]| {
        let mut r = h_flex().w_full().gap(px(4.0)).mb(px(8.0));
        for &(w_px, col) in segs {
            r = r.child(div().w(px(w_px)).h(px(4.0)).rounded(px(2.0)).bg(col));
        }
        r
    };

    let mini_term = v_flex()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(pal.term_bg)
        .pt(px(14.0))
        .px(px(10.0))
        .pb(px(10.0))
        .child(t_line(&[(36.0, pal.ansi_green), (64.0, ink_term)]))
        .child(t_line(&[
            (28.0, ink_term),
            (24.0, pal.ansi_red),
            (58.0, ink_term),
        ]))
        .child(t_line(&[
            (28.0, ink_term),
            (16.0, pal.ansi_yellow),
            (42.0, ink_term),
            (22.0, pal.ansi_cyan),
        ]))
        .child(t_line(&[
            (28.0, ink_term),
            (24.0, pal.ansi_red),
            (40.0, ink_term),
        ]))
        .child(t_line(&[(36.0, pal.ansi_green), (20.0, ink_term)]))
        .child(div().flex_1())
        .child(
            div()
                .w_full()
                .h(px(22.0))
                .rounded(px(5.0))
                .border_1()
                .border_dashed()
                .border_color(pal.accent_border),
        );

    h_flex()
        .flex_none()
        .w(px(296.0))
        .h(px(168.0))
        .rounded(dim::RAD_ROW)
        .bg(pal.bg_1)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden()
        .child(mini_doc)
        .child(mini_term)
}
