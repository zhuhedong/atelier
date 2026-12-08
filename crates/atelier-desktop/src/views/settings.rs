//! Atelier v3 — Settings (`设置`: 通用 / 保险库 / AI 服务 / 网络 / 同步与备份 / 模块 / 诊断).
//!
//! Mirrors `docs/design/src/sides.mjs` (`sideSettings`) and `docs/design/src/pages/settings.mjs`.

use crate::app::{AtelierApp, SettingsTab};
use crate::icons::{Icon, icon_16};
use crate::theme::{AtelierPalette, format_thousands, mono_font_family};
use crate::ui::{
    self, BtnKind, DropdownItem, browse_icon_btn, icon_btn_tip, kbd, kv_row, kv_row_top,
    seg_container, seg_item, settings_card, sidebar_row, sub_heading, toggle_switch, v3_btn,
    v3_btn_state, v3_input, v3_input_sm,
};
use atelier_host_core::HostMetricsSnapshot;
use atelier_protocol::EnvironmentLevel;
use atelier_vault::SecretScope;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::{h_flex, v_flex};

/// Renders the 8 settings sections inside the unified 248px left sidebar (`sides.mjs`).
pub fn render_settings_sidebar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut list = v_flex().w_full().px(px(8.0)).py(px(4.0)).gap(px(2.0));
    for &(tab, ic, label) in SettingsTab::ALL {
        let active = app.active_settings_tab == tab;
        list = list.child(
            sidebar_row(
                SharedString::from(format!("stab-{tab:?}")),
                Some(ic),
                label,
                None,
                active,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.active_settings_tab = tab;
                this.clear_settings_pending_confirms();
                cx.notify();
            })),
        );
    }
    div()
        .id("settings-sidebar-scroll")
        .size_full()
        .min_h_0()
        .overflow_y_scrollbar()
        .child(list)
        .into_any_element()
}

pub fn render_settings(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let body = match app.active_settings_tab {
        SettingsTab::General => render_general_tab(app, pal, cx),
        SettingsTab::Projects => crate::views::settings_projects::render_projects_tab(app, pal, cx),
        SettingsTab::Vault => render_vault_tab(app, pal, cx),
        SettingsTab::RemoteAi => crate::views::settings_ai::render_ai_tab(app, pal, cx),
        SettingsTab::Mcp => crate::views::settings_mcp::render_mcp_tab(app, pal, cx),
        SettingsTab::Network => render_network_tab(app, pal, cx),
        SettingsTab::Sync => crate::views::settings_sync::render_sync_tab(app, pal, cx),
        SettingsTab::Modules => crate::views::store::render_module_store(app, pal, cx),
        SettingsTab::Diagnostics => render_diagnostics_tab(app, m, pal, cx),
    };

    div()
        .id(("settings-scroll", app.active_settings_tab as usize))
        .size_full()
        .min_h_0()
        .min_w_0()
        .overflow_y_scrollbar()
        .px(px(44.0))
        .py(px(48.0))
        .child(v_flex().flex_none().w_full().max_w(px(760.0)).child(body))
        .into_any_element()
}

pub fn section_head(title: &'static str, lead: &'static str, pal: &AtelierPalette) -> Div {
    v_flex()
        .flex_none()
        .mb(px(20.0))
        .child(
            div()
                .text_size(px(20.0))
                .line_height(px(28.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child(title),
        )
        .child(
            div()
                .mt(px(4.0))
                .max_w(px(560.0))
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(pal.text_2)
                .child(lead),
        )
}

fn render_general_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let dark = app.config.dark_mode;
    let theme_seg = seg_container(pal)
        .child(
            seg_item("set-theme-dark", "深色", dark, pal).on_click(cx.listener(
                |this, _, window, cx| {
                    if !this.config.dark_mode {
                        this.toggle_theme_mode(window, cx);
                    }
                },
            )),
        )
        .child(
            seg_item("set-theme-light", "浅色", !dark, pal).on_click(cx.listener(
                |this, _, window, cx| {
                    if this.config.dark_mode {
                        this.toggle_theme_mode(window, cx);
                    }
                },
            )),
        );

    let (k_pal, k_sb, k_sp, k_set) = if cfg!(target_os = "macos") {
        ("⌘K", "⌘B", "⌘\\", "⌘,")
    } else {
        ("⌃⇧K", "⌃⇧B", "⌃⇧\\", "⌃,")
    };

    let at_min_font = app.config.terminal_font_size <= 11;
    let at_max_font = app.config.terminal_font_size >= 18;

    let card = settings_card(pal)
        .child(
            kv_row("外观", true, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_color(pal.text_1).child(if dark {
                            "石墨深色"
                        } else {
                            "纸面浅色"
                        }))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child("立即切换所有工作区配色"),
                        ),
                )
                .child(theme_seg),
        )
        .child({
            let mut proj_opts = vec![
                DropdownItem::new(None, "全部项目", app.active_project_id.is_none())
                    .icon(Icon::Layers),
            ];
            for p in &app.config.projects {
                let sel = app
                    .active_project_id
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&p.id));
                let mut item = DropdownItem::new(Some(p.id.clone()), p.display_name().to_owned(), sel)
                    .icon(Icon::Folder);
                if p.env == EnvironmentLevel::Prod {
                    item = item.meta("生产");
                }
                proj_opts.push(item);
            }
            kv_row("当前项目", false, pal)
                .child(div().flex_1().min_w_0())
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(ui::v3_select(
                            "set-proj-dd",
                            app.active_project_label(),
                            proj_opts,
                            pal,
                            cx,
                            |this, chosen, _window, cx| {
                                this.set_active_project(chosen);
                                cx.notify();
                            },
                        ))
                        .child(
                            v3_btn(
                                "set-proj-manage",
                                "管理项目",
                                None,
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_project_management(cx);
                            })),
                        ),
                )
        })
        .child(
            kv_row("终端字号", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .font_family(mono_font_family())
                        .text_color(pal.text_1)
                        .child(format!("{} px", app.config.terminal_font_size)),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .child(
                            v3_btn_state(
                                "set-tf-dec",
                                "减小",
                                None,
                                BtnKind::Secondary,
                                false,
                                at_min_font,
                                pal,
                            )
                            .when(!at_min_font, |el| {
                                el.on_click(cx.listener(|this, _, _, cx| {
                                    this.config.terminal_font_size =
                                        this.config.terminal_font_size.saturating_sub(1).max(11);
                                    this.save_config();
                                    cx.notify();
                                }))
                            }),
                        )
                        .child(
                            v3_btn_state(
                                "set-tf-inc",
                                "增大",
                                None,
                                BtnKind::Secondary,
                                false,
                                at_max_font,
                                pal,
                            )
                            .when(!at_max_font, |el| {
                                el.on_click(cx.listener(|this, _, _, cx| {
                                    this.config.terminal_font_size =
                                        (this.config.terminal_font_size + 1).min(18);
                                    this.save_config();
                                    cx.notify();
                                }))
                            }),
                        ),
                ),
        )
        .child(
            kv_row("启动引导", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_color(pal.text_2)
                        .child(if app.config.onboarding_completed {
                            "已完成首启引导"
                        } else {
                            "将在启动台顶部显示引导提示"
                        }),
                )
                .child(
                    v3_btn(
                        "set-toggle-onboard",
                        if app.config.onboarding_completed {
                            "重新显示"
                        } else {
                            "标记完成"
                        },
                        None,
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.config.onboarding_completed = !this.config.onboarding_completed;
                        this.save_config();
                        cx.notify();
                    })),
                ),
        )
        .child(
            kv_row("快捷键", false, pal).child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .flex_wrap()
                    .gap_x(px(16.0))
                    .gap_y(px(8.0))
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_2)
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(6.0))
                            .items_center()
                            .child(kbd(k_pal, pal))
                            .child("命令面板"),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(6.0))
                            .items_center()
                            .child(kbd(k_sb, pal))
                            .child("收起侧栏"),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(6.0))
                            .items_center()
                            .child(kbd(k_sp, pal))
                            .child("分屏"),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(6.0))
                            .items_center()
                            .child(kbd(k_set, pal))
                            .child("设置"),
                    ),
            ),
        );

    v_flex()
        .w_full()
        .child(section_head(
            "通用",
            "调整界面外观、默认项目与常用快捷键",
            pal,
        ))
        .child(card)
        .into_any_element()
}

fn scope_display(scope: SecretScope) -> (Icon, &'static str) {
    match scope {
        SecretScope::Ssh => (Icon::Terminal, "终端"),
        SecretScope::Db => (Icon::Database, "数据库"),
        SecretScope::Rdp => (Icon::Monitor, "远程桌面"),
        SecretScope::RemoteAi => (Icon::MessageSquare, "AI"),
        SecretScope::Sync => (Icon::Sync, "同步"),
        SecretScope::Proxy => (Icon::Globe, "代理"),
        SecretScope::Knowledge => (Icon::BookOpen, "知识库"),
        SecretScope::LocalMcp => (Icon::Plug, "本地 MCP"),
    }
}

fn render_vault_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let lock_mins = app.config.vault_idle_lock_mins;
    let vault_msg_is_err = app.vault_status_msg.contains("失败")
        || app.vault_status_msg.contains("请")
        || app.vault_status_msg.contains("不可用")
        || app.vault_status_msg.contains("错误");
    let show_unlocked_status = !app.vault_locked
        && !app.vault_status_msg.is_empty()
        && app.vault_status_msg != "已解锁";

    // Main Vault status card (matching `settings.html`)
    let mut main_card = settings_card(pal).child(
        kv_row("状态", true, pal)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_color(pal.text_1)
                            .child(if app.vault_locked { "已锁定" } else { "已解锁" }),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(if app.vault_locked && vault_msg_is_err {
                                pal.danger
                            } else {
                                pal.text_3
                            })
                            .truncate()
                            .child(if app.vault_locked {
                                app.vault_status_msg.clone()
                            } else {
                                format!("空闲 {lock_mins} 分钟后自动锁上")
                            }),
                    ),
            )
            .when(!app.vault_locked, |el| {
                el.child(
                    v3_btn("lock-vault", "立即锁定", Some(Icon::Lock), BtnKind::Secondary, false, pal)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.lock_vault_now(window, cx);
                        })),
                )
            }),
    );

    if app.vault_locked {
        main_card = main_card.child(
            kv_row("解锁方式", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input(&app.vault_pass_input, pal.bg_1, false).mask_toggle()),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            v3_btn(
                                "unlock-pass",
                                "解锁",
                                Some(Icon::LockOpen),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.unlock_or_init_vault_passphrase(window, cx);
                            })),
                        )
                        .child(
                            v3_btn(
                                "unlock-keyring",
                                "钥匙串",
                                None,
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.unlock_vault_keyring(cx);
                            })),
                        ),
                ),
        );
    }

    main_card = main_card
        .child({
            let lock_opts = [5u64, 15, 30, 60]
                .into_iter()
                .map(|m| DropdownItem::new(m, format!("{m} 分钟"), m == lock_mins))
                .collect();
            kv_row("自动锁定", false, pal)
                .child(div().flex_1().min_w_0())
                .child(ui::v3_select(
                    "vault-idle-dd",
                    format!("{lock_mins} 分钟"),
                    lock_opts,
                    pal,
                    cx,
                    |this, mins, _window, cx| {
                        this.config.vault_idle_lock_mins = mins;
                        if let Ok(mut v) = this.vault.lock() {
                            v.set_idle_timeout(std::time::Duration::from_secs(mins * 60));
                        }
                        this.save_config();
                        cx.notify();
                    },
                ))
        })
        .child(
            kv_row("系统钥匙串", false, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_color(pal.text_1).child("用登录钥匙串解锁"))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child("关掉后每次启动都要输入主口令"),
                        ),
                )
                .child(
                    toggle_switch("vault-keyring-sw", app.vault_keyring_enabled, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            let enabled = !this.vault_keyring_enabled;
                            this.vault_keyring_enabled = enabled;
                            this.config.vault_keyring_enabled = enabled;
                            if let Ok(mut v) = this.vault.lock() {
                                v.set_os_keyring_enabled(enabled);
                            }
                            this.save_config();
                            cx.notify();
                        }),
                    ),
                ),
        );

    let mut page = v_flex()
        .w_full()
        .child(section_head(
            "保险库",
            "口令、私钥和令牌只存在这台电脑的加密文件里。每个模块只能读到自己用途内的那几条",
            pal,
        ))
        .child(main_card)
        .when(show_unlocked_status, |el| {
            el.child(
                div()
                    .flex_none()
                    .mt(px(10.0))
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(if vault_msg_is_err {
                        pal.danger
                    } else {
                        pal.text_2
                    })
                    .child(app.vault_status_msg.clone()),
            )
        });

    if !app.vault_locked {
        // Add new secret card
        let mut scope_seg = seg_container(pal);
        for scope in [
            SecretScope::Ssh,
            SecretScope::Db,
            SecretScope::Rdp,
            SecretScope::RemoteAi,
            SecretScope::Sync,
            SecretScope::Proxy,
            SecretScope::Knowledge,
            SecretScope::LocalMcp,
        ] {
            let (_, lbl) = scope_display(scope);
            scope_seg = scope_seg.child(
                seg_item(
                    SharedString::from(format!("sc-{scope:?}")),
                    lbl,
                    app.secret_scope_selected == scope,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.secret_scope_selected = scope;
                    cx.notify();
                })),
            );
        }

        page = page
            .child(sub_heading("添加凭据", pal))
            .child(
                settings_card(pal)
                    .child(
                        kv_row("用途", true, pal).child(
                            h_flex()
                                .id("vault-scope-scroll")
                                .flex_1()
                                .min_w_0()
                                .overflow_x_scroll()
                                .child(scope_seg),
                        ),
                    )
                    .child(
                        kv_row("名称", false, pal).child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input(&app.secret_label_input, pal.bg_1, false)),
                        ),
                    )
                    .child(
                        kv_row("内容", false, pal)
                            .child(
                                div().flex_1().min_w_0().child(
                                    v3_input(&app.secret_val_input, pal.bg_1, true)
                                        .mask_toggle(),
                                ),
                            )
                            .child(
                                v3_btn("save-sec", "存入", None, BtnKind::Primary, false, pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.add_vault_secret(window, cx);
                                    })),
                            ),
                    ),
            );
    }

    // Search & scope filter bar for saved credentials (only when unlocked & non-empty)
    let vault_query = app.vault_search_input.read(cx).value().trim().to_lowercase();
    let scope_filter = app.vault_scope_filter;
    let filtered_secrets: Vec<&atelier_vault::SecretMetadata> = app
        .vault_secrets
        .iter()
        .filter(|sec| {
            let scope_ok = scope_filter.is_none_or(|sf| sf == sec.scope);
            let q_ok = vault_query.is_empty()
                || sec.label.to_lowercase().contains(&vault_query)
                || sec.id.to_lowercase().contains(&vault_query)
                || scope_display(sec.scope).1.to_lowercase().contains(&vault_query);
            scope_ok && q_ok
        })
        .collect();

    let vault_filter_bar = (!app.vault_locked && !app.vault_secrets.is_empty()).then(|| {
        let mut scope_seg = seg_container(pal).child(
            seg_item("vf-all", "全部", scope_filter.is_none(), pal).on_click(cx.listener(
                |this, _, _, cx| {
                    this.vault_scope_filter = None;
                    cx.notify();
                },
            )),
        );
        for (sc, lbl) in [
            (SecretScope::Ssh, "SSH"),
            (SecretScope::Db, "数据库"),
            (SecretScope::Rdp, "远程桌面"),
            (SecretScope::RemoteAi, "AI"),
            (SecretScope::Sync, "同步"),
        ] {
            scope_seg = scope_seg.child(
                seg_item(
                    SharedString::from(format!("vf-{sc:?}")),
                    lbl,
                    scope_filter == Some(sc),
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.vault_scope_filter = Some(sc);
                    cx.notify();
                })),
            );
        }
        h_flex()
            .flex_none()
            .w_full()
            .mb(px(8.0))
            .gap(px(8.0))
            .items_center()
            .flex_wrap()
            .child(
                div()
                    .flex_1()
                    .min_w(px(180.0))
                    .child(v3_input_sm(&app.vault_search_input, pal.bg_2, false)),
            )
            .child(scope_seg)
    });

    // Saved credentials table (`.cr`)
    let mut table = settings_card(pal).child(
        h_flex()
            .flex_none()
            .w_full()
            .h(px(36.0))
            .px(px(16.0))
            .gap(px(12.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(div().flex_1().min_w_0().child("名称与密钥 ID"))
            .child(div().flex_none().w(px(84.0)).child("用途"))
            .child(div().flex_none().w(px(236.0)).text_right().child("操作")),
    );

    if app.vault_locked {
        table = table.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(16.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("解锁后查看已保存的凭据"),
        );
    } else if app.vault_secrets.is_empty() {
        table = table.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(16.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("还没有保存凭据"),
        );
    } else if filtered_secrets.is_empty() {
        table = table.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(16.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("没有匹配的凭据"),
        );
    } else {
        let row_hover = pal.raise;
        for (i, sec) in filtered_secrets.iter().enumerate() {
            let (ic, scope_lbl) = scope_display(sec.scope);
            let sid_copy = sec.id.clone();
            let sid_rot = sec.id.clone();
            let sid_ask = sec.id.clone();
            let sid_del = sec.id.clone();
            let confirming = app.confirm_delete_secret_id.as_deref() == Some(sec.id.as_str());
            let rotating = app.rotating_secret_id.as_deref() == Some(sec.id.as_str());
            let copied = app
                .vault_copied_secret_id
                .as_ref()
                .is_some_and(|(id, at)| id == &sec.id && at.elapsed() < std::time::Duration::from_secs(2));
            table = table.child(
                v_flex()
                    .id(("sec-row", i))
                    .flex_none()
                    .w_full()
                    .border_t_1()
                    .border_color(pal.line)
                    .child(
                        h_flex()
                            .w_full()
                            .min_h(px(50.0))
                            .px(px(16.0))
                            .py(px(6.0))
                            .gap(px(12.0))
                            .items_center()
                            .hover(move |s| s.bg(row_hover))
                            .child(
                                h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(12.0))
                                    .items_center()
                                    .child(icon_16(ic, pal.text_3))
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_color(pal.text_1)
                                                    .child(sec.label.clone()),
                                            )
                                            .child(
                                                div()
                                                    .truncate()
                                                    .font_family(mono_font_family())
                                                    .text_size(px(11.0))
                                                    .line_height(px(16.0))
                                                    .text_color(pal.text_3)
                                                    .child(sec.id.clone()),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(84.0))
                                    .text_size(px(12.0))
                                    .text_color(pal.text_2)
                                    .truncate()
                                    .child(scope_lbl),
                            )
                            .child(
                                h_flex()
                                    .flex_none()
                                    .w(px(236.0))
                                    .gap(px(4.0))
                                    .items_center()
                                    .justify_end()
                                    .when(!confirming, |el| {
                                        el.child(
                                            v3_btn(
                                                ("rot-sec-ask", i),
                                                "更新",
                                                Some(Icon::Pencil),
                                                if rotating {
                                                    BtnKind::Active
                                                } else {
                                                    BtnKind::Ghost
                                                },
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                move |this, _, window, cx| {
                                                    if this.rotating_secret_id.as_deref()
                                                        == Some(sid_rot.as_str())
                                                    {
                                                        this.rotating_secret_id = None;
                                                        this.rotating_secret_val_input.update(
                                                            cx,
                                                            |inp, cx| {
                                                                inp.set_value(
                                                                    String::new(),
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        );
                                                    } else {
                                                        this.rotating_secret_id =
                                                            Some(sid_rot.clone());
                                                        this.confirm_delete_secret_id = None;
                                                        this.rotating_secret_val_input.update(
                                                            cx,
                                                            |inp, cx| {
                                                                inp.set_value(
                                                                    String::new(),
                                                                    window,
                                                                    cx,
                                                                );
                                                                inp.focus(window, cx);
                                                            },
                                                        );
                                                    }
                                                    cx.notify();
                                                },
                                            )),
                                        )
                                        .child(
                                            v3_btn(
                                                ("copy-sec-id", i),
                                                if copied { "已复制" } else { "复制 ID" },
                                                Some(if copied { Icon::Check } else { Icon::Copy }),
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        sid_copy.clone(),
                                                    ));
                                                    this.vault_copied_secret_id = Some((
                                                        sid_copy.clone(),
                                                        std::time::Instant::now(),
                                                    ));
                                                    this.vault_status_msg =
                                                        format!("已复制密钥 ID：{sid_copy}");
                                                    cx.notify();
                                                },
                                            )),
                                        )
                                        .child(
                                            v3_btn(
                                                ("del-sec-ask", i),
                                                "移除",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    this.confirm_delete_secret_id =
                                                        Some(sid_ask.clone());
                                                    this.rotating_secret_id = None;
                                                    cx.notify();
                                                },
                                            )),
                                        )
                                    })
                                    .when(confirming, |el| {
                                        el.child(
                                            v3_btn(
                                                ("del-sec-confirm", i),
                                                "确认移除",
                                                None,
                                                BtnKind::Danger,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                move |this, _, _, cx| {
                                                    this.confirm_delete_secret_id = None;
                                                    this.delete_vault_secret(&sid_del, cx);
                                                },
                                            )),
                                        )
                                        .child(
                                            v3_btn(
                                                ("del-sec-cancel", i),
                                                "取消",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                |this, _, _, cx| {
                                                    this.confirm_delete_secret_id = None;
                                                    cx.notify();
                                                },
                                            )),
                                        )
                                    }),
                            ),
                    )
                    .when(rotating, |el| {
                        el.child(
                            h_flex()
                                .w_full()
                                .px(px(16.0))
                                .pb(px(10.0))
                                .gap(px(8.0))
                                .items_center()
                                .child(
                                    div().flex_1().min_w_0().child(
                                        v3_input_sm(&app.rotating_secret_val_input, pal.bg_1, true)
                                            .mask_toggle(),
                                    ),
                                )
                                .child(
                                    v3_btn(
                                        ("rot-sec-save", i),
                                        "保存新凭据",
                                        Some(Icon::Check),
                                        BtnKind::Primary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.rotate_vault_secret(window, cx);
                                    })),
                                )
                                .child(
                                    v3_btn(
                                        ("rot-sec-cancel", i),
                                        "取消",
                                        None,
                                        BtnKind::Ghost,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.rotating_secret_id = None;
                                        this.rotating_secret_val_input
                                            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
                                        cx.notify();
                                    })),
                                ),
                        )
                    }),
            );
        }
    }

    let heading_text = if filtered_secrets.len() != app.vault_secrets.len() && !app.vault_locked {
        format!(
            "已保存 {} 条（显示 {} 条）",
            format_thousands(app.vault_secrets.len()),
            format_thousands(filtered_secrets.len())
        )
    } else {
        format!("已保存 {} 条", format_thousands(app.vault_secrets.len()))
    };

    page.child(sub_heading(heading_text, pal))
        .when_some(vault_filter_bar, |el, bar| el.child(bar))
        .child(table)
        .into_any_element()
}

fn render_network_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let card = settings_card(pal)
        .child(
            kv_row("全局代理", true, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input(&app.proxy_input, pal.bg_1, true)),
                )
                .child(
                    v3_btn("save-proxy", "保存", None, BtnKind::Primary, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.save_network_proxy(cx);
                        }),
                    ),
                ),
        )
        .child(
            kv_row_top("内网直连", false, pal).child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.0))
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.no_proxy_rules_input, pal.bg_1, true)),
                            )
                            .child(
                                v3_btn("save-noproxy", "保存规则", None, BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_no_proxy_rules(cx);
                                    })),
                            )
                            .child(
                                v3_btn("reset-noproxy", "默认", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.reset_no_proxy_rules(window, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child("以逗号或空格分隔（如 localhost, 10., *.corp.internal）；同时作用于 AI、同步、模块下载与 HTTP 探测"),
                    ),
            ),
        )
        .child(
            kv_row_top("规则测试", false, pal).child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.0))
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.no_proxy_test_input, pal.bg_1, true)),
                            )
                            .child(
                                v3_btn("test-route", "测试", None, BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.test_network_route(cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(if app.no_proxy_test_result.contains("请输入") {
                                pal.danger
                            } else {
                                pal.text_3
                            })
                            .child(app.no_proxy_test_result.clone()),
                    ),
            ),
        );

    let mut ca_card = settings_card(pal).child(
        kv_row("添加证书", true, pal)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(v3_input(&app.custom_ca_input, pal.bg_1, true)),
            )
            .child(
                browse_icon_btn("browse-ca-btn", "选择 PEM 根证书文件", pal).on_click(
                    cx.listener(|_this, _, window, cx| {
                        ui::pick_file_for(
                            "选择企业根证书 (.pem / .crt)",
                            window,
                            cx,
                            |this, path, window, cx| {
                                let p = path.display().to_string();
                                this.custom_ca_input
                                    .update(cx, |i, cx| i.set_value(p, window, cx));
                                this.add_custom_ca_cert(window, cx);
                            },
                        );
                    }),
                ),
            )
            .child(
                v3_btn("add-ca-btn", "添加", Some(Icon::Plus), BtnKind::Secondary, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.add_custom_ca_cert(window, cx);
                    })),
            ),
    );
    if app.config.network.custom_ca_pem_paths.is_empty() {
        ca_card = ca_card.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(14.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("未添加企业根证书，当前默认信任系统根证书"),
        );
    } else {
        for (i, ca_path) in app.config.network.custom_ca_pem_paths.iter().enumerate() {
            let exists = ca_path.is_file();
            ca_card = ca_card.child(
                h_flex()
                    .id(("ca-row", i))
                    .flex_none()
                    .w_full()
                    .h(px(44.0))
                    .px(px(16.0))
                    .gap(px(12.0))
                    .items_center()
                    .border_t_1()
                    .border_color(pal.line)
                    .child(icon_16(Icon::ShieldCheck, if exists { pal.text_3 } else { pal.danger }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_1)
                            .child(ca_path.display().to_string()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(if exists { pal.text_3 } else { pal.danger })
                            .child(if exists { "有效" } else { "文件缺失" }),
                    )
                    .child(
                        v3_btn(("rm-ca", i), "移除", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.remove_custom_ca_cert(i, cx);
                            })),
                    ),
            );
        }
    }

    let status_line = (!app.network_status_msg.is_empty()).then(|| {
        div()
            .flex_none()
            .mt(px(10.0))
            .text_size(px(12.0))
            .line_height(px(18.0))
            .text_color(if app.network_status_is_err {
                pal.danger
            } else {
                pal.text_2
            })
            .child(app.network_status_msg.clone())
    });

    v_flex()
        .w_full()
        .child(section_head(
            "网络",
            "内网地址和堡垒机默认直连，外网服务、同步与模块下载按这里的代理规则与企业证书转发",
            pal,
        ))
        .child(card)
        .when_some(status_line, |el, s| el.child(s))
        .child(sub_heading("自定义根证书 (PEM)", pal))
        .child(ca_card)
        .into_any_element()
}

fn friendly_module_label(id: &str) -> String {
    match id {
        "atelier-modman" => "模块管理".into(),
        "atelier-sync" => "同步与备份".into(),
        "atelier-ai" => "AI 服务".into(),
        "mod-knowledge" => "知识库".into(),
        "mod-ssh" => "终端".into(),
        "mod-db" => "数据库".into(),
        "mod-rdp" => "远程桌面".into(),
        "mod-demo" => "索引服务".into(),
        other => other.to_string(),
    }
}

fn friendly_mode_label(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("sidecar") || lower.contains("ipc") || lower.contains("独立") {
        "独立进程"
    } else if lower.contains("embed") || lower.contains("inproc") || lower.contains("内嵌") {
        "主进程内"
    } else {
        "本机通道"
    }
}

fn render_diagnostics_tab(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let host_pid = std::process::id();
    let tasks = app.tasks.snapshot();
    let managed = app.engine.managed_module_statuses();

    let health_card = settings_card(pal)
        .child(
            kv_row("主进程", true, pal).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_1)
                    .child(format!(
                        "PID {host_pid} · 内存 {:.1} MB · 已运行 {:.0}s",
                        m.host_rss_mb,
                        m.uptime_ms as f64 / 1000.0
                    )),
            ),
        )
        .child(
            kv_row("本地通道", false, pal).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_2)
                    .child(format!(
                        "{} · 延迟 {:.2} ms · 索引 {} 条",
                        friendly_mode_label(&m.mode.label()),
                        m.ipc_rtt_us as f64 / 1000.0,
                        format_thousands(m.catalog_count)
                    )),
            ),
        )
        .child({
            let data_dir = app.paths.data_dir.clone();
            let data_dir_str = data_dir.display().to_string();
            let data_copy = data_dir_str.clone();
            kv_row("数据目录", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .truncate()
                        .child(data_dir_str),
                )
                .child(
                    icon_btn_tip("diag-copy-data", Icon::Copy, false, "复制数据目录路径", None, pal)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(data_copy.clone()));
                            this.push_toast(
                                gpui_component::notification::NotificationType::Info,
                                "已复制数据目录路径",
                                window,
                                cx,
                            );
                            cx.notify();
                        })),
                )
                .child(
                    icon_btn_tip("diag-open-data", Icon::FolderOpen, false, "在系统文件管理器中打开", None, pal)
                        .on_click(cx.listener(move |_, _, _, cx| {
                            cx.reveal_path(&data_dir);
                        })),
                )
        })
        .child({
            let cache_dir = app.paths.cache_dir.clone();
            let cache_dir_str = cache_dir.display().to_string();
            let cache_copy = cache_dir_str.clone();
            kv_row("缓存目录", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .truncate()
                        .child(cache_dir_str),
                )
                .child(
                    icon_btn_tip("diag-copy-cache", Icon::Copy, false, "复制缓存目录路径", None, pal)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(cache_copy.clone()));
                            this.push_toast(
                                gpui_component::notification::NotificationType::Info,
                                "已复制缓存目录路径",
                                window,
                                cx,
                            );
                            cx.notify();
                        })),
                )
                .child(
                    icon_btn_tip("diag-open-cache", Icon::FolderOpen, false, "在系统文件管理器中打开", None, pal)
                        .on_click(cx.listener(move |_, _, _, cx| {
                            cx.reveal_path(&cache_dir);
                        })),
                )
        });

    let mut task_card = settings_card(pal).child(
        h_flex()
            .flex_none()
            .w_full()
            .h(px(36.0))
            .px(px(16.0))
            .gap(px(16.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(div().flex_none().w(px(110.0)).child("模块"))
            .child(div().flex_1().min_w_0().child("任务"))
            .child(div().flex_none().w(px(110.0)).text_right().child("状态")),
    );

    if tasks.is_empty() {
        task_card = task_card.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(16.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("暂无后台任务"),
        );
    } else {
        for (i, t) in tasks.iter().take(16).enumerate() {
            let (status_badge, status_color, failed_err) = match &t.status {
                atelier_host_core::TaskStatus::Queued => ("排队中".to_string(), pal.text_3, None),
                atelier_host_core::TaskStatus::Running { percent } => {
                    (format!("进行中 {percent}%"), pal.text_2, None)
                }
                atelier_host_core::TaskStatus::Completed => ("已完成".to_string(), pal.text_2, None),
                atelier_host_core::TaskStatus::Failed(err) => {
                    ("失败".to_string(), pal.danger, Some(err.clone()))
                }
            };
            task_card = task_card.child(
                h_flex()
                    .id(("t-row", i))
                    .flex_none()
                    .w_full()
                    .min_h(px(44.0))
                    .px(px(16.0))
                    .py(px(8.0))
                    .gap(px(16.0))
                    .items_start()
                    .border_t_1()
                    .border_color(pal.line)
                    .child(
                        div()
                            .flex_none()
                            .w(px(110.0))
                            .pt(px(2.0))
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .truncate()
                            .child(friendly_module_label(&t.module_id)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.0))
                            .child(div().text_color(pal.text_1).truncate().child(t.title.clone()))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(t.detail.clone()),
                            )
                            .when_some(failed_err, |el, err_txt| {
                                el.child(
                                    div()
                                        .w_full()
                                        .text_size(px(12.0))
                                        .line_height(px(17.0))
                                        .text_color(pal.danger)
                                        .child(err_txt),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(96.0))
                            .pt(px(2.0))
                            .text_right()
                            .whitespace_nowrap()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(status_color)
                            .child(status_badge),
                    ),
            );
        }
    }

    let mut sidecar_card = settings_card(pal).child(
        h_flex()
            .flex_none()
            .w_full()
            .h(px(36.0))
            .px(px(16.0))
            .gap(px(12.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(div().flex_none().w(px(132.0)).child("模块"))
            .child(div().flex_1().min_w_0().child("运行状态"))
            .child(div().flex_none().w(px(82.0)).text_right().child("内存"))
            .child(div().flex_none().w(px(156.0)).text_right().child("操作")),
    );
    for (idx, st) in managed.iter().enumerate() {
        let pid_str = st
            .pid
            .map(|p| format!("PID {p}"))
            .unwrap_or_else(|| if st.alive { "主进程内".into() } else { "已停止".into() });
        let state_detail = if st.alive {
            format!(
                "{} · {} · 空闲 {}s",
                friendly_mode_label(&st.mode_label),
                pid_str,
                st.idle_secs
            )
        } else {
            "已休眠 · 可随时重新启动".into()
        };
        let can_stop = st.alive && st.pid.is_some();
        let can_restart = !st.alive;
        sidecar_card = sidecar_card.child(
            h_flex()
                .id(("sc-row", idx))
                .flex_none()
                .w_full()
                .h(px(44.0))
                .px(px(16.0))
                .gap(px(12.0))
                .items_center()
                .border_t_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .flex_none()
                        .w(px(132.0))
                        .gap(px(8.0))
                        .items_center()
                        .child(crate::ui::status_dot(st.alive, pal))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(13.0))
                                .text_color(pal.text_1)
                                .truncate()
                                .child(friendly_module_label(&st.id)),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_2)
                        .child(state_detail),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(82.0))
                        .text_right()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!("{:.1} MB", st.rss_mb)),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .w(px(156.0))
                        .gap(px(6.0))
                        .items_center()
                        .justify_end()
                        .when(can_stop && !app.confirm_hibernate_sidecar, |el| {
                            el.child(
                                v3_btn(("sc-stop-ask", idx), "休眠", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_hibernate_sidecar = true;
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(can_stop && app.confirm_hibernate_sidecar, |el| {
                            el.child(
                                v3_btn(("sc-stop-go", idx), "确认休眠", None, BtnKind::Danger, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_hibernate_sidecar = false;
                                        this.engine.stop_sidecar_if_running();
                                        cx.notify();
                                    })),
                            )
                            .child(
                                v3_btn(("sc-stop-no", idx), "取消", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.confirm_hibernate_sidecar = false;
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(can_restart, |el| {
                            el.child(
                                v3_btn(("sc-restart", idx), "重新启动", Some(Icon::Play), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.restart_host_engine(cx);
                                    })),
                            )
                        }),
                ),
        );
    }

    v_flex()
        .w_full()
        .child(section_head(
            "诊断",
            "查看主进程与独立子进程运行状态、数据存放路径与后台任务记录",
            pal,
        ))
        .child(health_card)
        .child(sub_heading("模块进程", pal))
        .child(sidecar_card)
        .child(sub_heading("后台任务", pal))
        .child(task_card)
        .into_any_element()
}
