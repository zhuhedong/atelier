use crate::app::{AtelierApp, SettingsTab};
use crate::views::pill;
use atelier_host_core::HostMetricsSnapshot;
use atelier_vault::SecretScope;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};

pub fn render_settings(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut tabs = h_flex().gap_2();
    for &(tab, label) in SettingsTab::ALL {
        let active = app.active_settings_tab == tab;
        let mut b = Button::new(SharedString::from(format!("stab-{tab:?}")))
            .small()
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.active_settings_tab = tab;
                cx.notify();
            }));
        b = if active { b.primary() } else { b.outline() };
        tabs = tabs.child(b);
    }

    let body = match app.active_settings_tab {
        SettingsTab::Vault => render_vault_tab(app, cx),
        SettingsTab::RemoteAi => render_ai_tab(app, cx),
        SettingsTab::Network => render_network_tab(app, cx),
        SettingsTab::Diagnostics => render_diagnostics_tab(app, m, cx),
    };

    v_flex()
        .size_full()
        .p_5()
        .gap_4()
        .child(div().text_lg().font_semibold().child("安全与系统底座 (RFC-06)"))
        .child(tabs)
        .child(div().flex_1().w_full().overflow_hidden().child(body))
        .into_any_element()
}

fn render_vault_tab(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;

    let mut scope_row = h_flex().gap_1().items_center();
    for scope in [
        SecretScope::Ssh,
        SecretScope::Db,
        SecretScope::Rdp,
        SecretScope::RemoteAi,
        SecretScope::Sync,
    ] {
        let active = app.secret_scope_selected == scope;
        let mut b = Button::new(SharedString::from(format!("sc-{scope:?}")))
            .xsmall()
            .label(scope.label())
            .on_click(cx.listener(move |this, _, _, cx| {
                this.secret_scope_selected = scope;
                cx.notify();
            }));
        b = if active { b.primary() } else { b.outline() };
        scope_row = scope_row.child(b);
    }

    let mut secrets_list = v_flex().w_full().gap_1();
    if app.vault_locked {
        secrets_list = secrets_list.child(
            div()
                .p_3()
                .text_xs()
                .text_color(muted)
                .child("Vault 当前已锁定，解锁后可管理按最小权限 Scope 隔离的加密凭据。"),
        );
    } else if app.vault_secrets.is_empty() {
        secrets_list = secrets_list.child(
            div()
                .p_3()
                .text_xs()
                .text_color(muted)
                .child("Vault 已解锁，暂无凭据条目。可在上方添加第一条加密凭据。"),
        );
    } else {
        for (i, sec) in app.vault_secrets.iter().enumerate() {
            let sid = sec.id.clone();
            secrets_list = secrets_list.child(
                h_flex()
                    .id(("sec-row", i))
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(border)
                    .child(pill(sec.scope.label(), rgb(0x0F766E)))
                    .child(div().text_sm().font_semibold().child(sec.label.clone()))
                    .child(div().text_xs().text_color(muted).child(sec.id.clone()))
                    .child(div().flex_1())
                    .child(
                        Button::new(("del-sec", i))
                            .xsmall()
                            .outline()
                            .label("删除")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.delete_vault_secret(&sid, cx);
                            })),
                    ),
            );
        }
    }

    let mut pane = v_flex()
        .size_full()
        .gap_3()
        .child(
            v_flex()
                .p_4()
                .gap_3()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().font_semibold().child(format!(
                            "加密保险箱 ({})",
                            app.paths.vault_path.display()
                        )))
                        .child(pill(
                            if app.vault_locked {
                                "已锁定"
                            } else {
                                "已解锁 · AEAD"
                            },
                            if app.vault_locked {
                                rgb(0xD97706)
                            } else {
                                rgb(0x15803D)
                            },
                        )),
                )
                .child(div().text_xs().text_color(muted).child(app.vault_status_msg.clone()))
                .child(if app.vault_locked {
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(300.0)).child(Input::new(&app.vault_pass_input)))
                        .child(
                            Button::new("unlock-pass")
                                .primary()
                                .small()
                                .label("口令解锁 / 初始化")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.unlock_or_init_vault_passphrase(window, cx);
                                })),
                        )
                        .child(
                            Button::new("unlock-keyring")
                                .outline()
                                .small()
                                .label("系统 Keyring 一键解锁")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.unlock_vault_keyring(cx);
                                })),
                        )
                        .into_any_element()
                } else {
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            Button::new("lock-vault")
                                .outline()
                                .small()
                                .label("立即锁定并擦除内存密钥")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.lock_vault_now(cx);
                                })),
                        )
                        .into_any_element()
                }),
        );

    if !app.vault_locked {
        pane = pane.child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(div().text_sm().font_semibold().child("新增最小权限凭据"))
                .child(scope_row)
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&app.secret_label_input)))
                        .child(div().flex_1().child(Input::new(&app.secret_val_input)))
                        .child(
                            Button::new("save-sec")
                                .primary()
                                .small()
                                .label("加密存入")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.add_vault_secret(window, cx);
                                })),
                        ),
                ),
        );
    }

    pane.child(
        div()
            .flex_1()
            .w_full()
            .border_1()
            .border_color(border)
            .rounded_md()
            .overflow_hidden()
            .child(secrets_list),
    )
    .into_any_element()
}

fn render_ai_tab(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;

    let mut cards = v_flex().gap_3();
    for prov in &app.config.ai_providers {
        cards = cards.child(
            v_flex()
                .p_4()
                .gap_1()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().font_semibold().child(prov.name.clone()))
                        .child(pill(prov.kind.label(), rgb(0x2563EB))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child(format!("Endpoint: {}", prov.base_url)),
                )
                .child(div().text_xs().text_color(muted).child(format!(
                    "Chat 模型: {} · Embedding: {} · Vault 引用: {}",
                    prov.chat_model,
                    prov.embedding_model.as_deref().unwrap_or("未启用"),
                    prov.api_key_secret_id
                ))),
        );
    }

    v_flex()
        .size_full()
        .gap_3()
        .child(div().text_xs().text_color(muted).child(
            "远程 AI 网关由主壳统一托管，供 mod-knowledge (RAG)、mod-ssh (报错诊断) 与 mod-db (AI SQL 助手) 共用，API Key 仅以 Vault Secret ID 引用。",
        ))
        .child(cards)
        .into_any_element()
}

fn render_network_tab(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;

    v_flex()
        .size_full()
        .gap_3()
        .child(
            v_flex()
                .p_4()
                .gap_3()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(div().text_sm().font_semibold().child("统一代理与内网直连分流 (RFC-06 NetworkProfile)"))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&app.proxy_input).cleanable(true)))
                        .child(
                            Button::new("save-proxy")
                                .primary()
                                .small()
                                .label("保存代理配置")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let val = this.proxy_input.read(cx).value().trim().to_owned();
                                    this.config.network.proxy_url =
                                        if val.is_empty() { None } else { Some(val) };
                                    this.save_config();
                                    this.status_banner = "已保存 NetworkProfile（下发全部 Sidecar）".into();
                                    cx.notify();
                                })),
                        ),
                )
                .child(div().text_xs().text_color(muted).child(format!(
                    "默认内网直连规则 (NO_PROXY): {}",
                    app.config.network.no_proxy_rules.join(" , ")
                )))
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(280.0)).child(Input::new(&app.no_proxy_test_input)))
                        .child(
                            Button::new("test-route")
                                .outline()
                                .small()
                                .label("测试分流")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let host = this.no_proxy_test_input.read(cx).value().to_string();
                                    let bypass = this.config.network.should_bypass_proxy(&host);
                                    this.no_proxy_test_result = if bypass {
                                        format!("{host} -> 命中 NO_PROXY，走内网直连")
                                    } else {
                                        format!("{host} -> 走全局代理（如未设代理则直连）")
                                    };
                                    cx.notify();
                                })),
                        )
                        .child(div().text_xs().child(app.no_proxy_test_result.clone())),
                ),
        )
        .into_any_element()
}

fn render_diagnostics_tab(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;
    let host_pid = std::process::id();
    let tasks = app.tasks.snapshot();

    let mut task_rows = v_flex().w_full().gap_1();
    for (i, t) in tasks.iter().take(12).enumerate() {
        task_rows = task_rows.child(
            h_flex()
                .id(("t-row", i))
                .w_full()
                .px_3()
                .py_2()
                .gap_2()
                .items_center()
                .border_b_1()
                .border_color(border)
                .child(pill(t.module_id.clone(), rgb(0x334155)))
                .child(div().text_xs().font_semibold().child(t.title.clone()))
                .child(div().text_xs().text_color(muted).flex_1().truncate().child(t.detail.clone()))
                .child(div().text_xs().child(t.status.label())),
        );
    }

    v_flex()
        .size_full()
        .gap_3()
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(div().text_sm().font_semibold().child("微内核多进程健康监视表"))
                .child(div().text_xs().child(format!(
                    "• atelier-desktop (Host) · PID {host_pid} · RSS {:.1} MB · 运行 {:.1}s",
                    m.host_rss_mb,
                    m.uptime_ms as f64 / 1000.0
                )))
                .child(div().text_xs().child(format!(
                    "• mod-demo (Sidecar) · {} · IPC RTT {:.2} ms · SHM {:.0} fps · 目录 {} 条",
                    m.mode.label(),
                    m.ipc_rtt_us as f64 / 1000.0,
                    m.shm_fps,
                    m.catalog_count
                )))
                .child(div().text_xs().text_color(muted).child(format!(
                    "数据根目录: {} · 缓存目录: {}",
                    app.paths.data_dir.display(),
                    app.paths.cache_dir.display()
                ))),
        )
        .child(div().text_sm().font_semibold().child("统一后台任务中心 (Task Center)"))
        .child(
            div()
                .flex_1()
                .w_full()
                .border_1()
                .border_color(border)
                .rounded_md()
                .overflow_hidden()
                .child(task_rows),
        )
        .into_any_element()
}
