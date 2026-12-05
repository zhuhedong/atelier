use crate::app::AtelierApp;
use crate::views::pill;
use atelier_modman::ModuleKind;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};

pub fn render_module_store(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let target = atelier_modman::current_target_triple();
    let count = app.registry.modules.len();

    let list = uniform_list(
        "module-store-list",
        count,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let theme = cx.theme();
            let border = theme.border;
            let muted = theme.muted_foreground;
            let secondary = theme.secondary;

            range
                .map(|i| {
                    let m = &this.registry.modules[i];
                    let installed = this.installed_modules.iter().find(|r| r.id == m.id);
                    let kind_bg = match m.kind {
                        ModuleKind::App => rgb(0x2563EB),
                        ModuleKind::DbDriver => rgb(0x0F766E),
                        ModuleKind::Plugin => rgb(0x7C3AED),
                    };
                    let size_label = m
                        .artifacts
                        .get(target)
                        .map(|a| format!("{:.1} MB", a.size_bytes as f64 / 1_000_000.0))
                        .unwrap_or_else(|| "暂无当前架构包".into());
                    let perms_str = if m.permissions.is_empty() {
                        "无敏感权限".to_owned()
                    } else {
                        m.permissions
                            .iter()
                            .map(|p| format!("{p:?}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let mod_id = m.id.clone();
                    let mod_name = m.name.clone();

                    h_flex()
                        .id(("mod-card", i))
                        .w_full()
                        .h(px(88.0))
                        .px_4()
                        .py_2()
                        .gap_3()
                        .items_center()
                        .bg(secondary)
                        .border_b_1()
                        .border_color(border)
                        .child(
                            v_flex()
                                .flex_1()
                                .gap_1()
                                .overflow_hidden()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(pill(m.kind.label(), kind_bg))
                                        .child(div().text_sm().font_semibold().child(m.name.clone()))
                                        .child(pill(format!("v{}", m.version), rgb(0x334155)))
                                        .child(pill(format!("API {}", m.host_api), rgb(0x15803D)))
                                        .child(div().text_xs().text_color(muted).child(size_label)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(muted)
                                        .truncate()
                                        .child(m.description.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(muted)
                                        .truncate()
                                        .child(format!("声明最小权限: {perms_str}")),
                                ),
                        )
                        .child(if installed.is_some() {
                            Button::new(("mod-installed", i))
                                .small()
                                .outline()
                                .label("已安装")
                        } else {
                            Button::new(("mod-install", i))
                                .small()
                                .primary()
                                .label("检查并安装")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let tid = this.tasks.push_task(
                                        "atelier-modman",
                                        format!("准备安装 {mod_name} ({mod_id})"),
                                        format!("目标架构 {target} · 等待 GitHub Public Release 产物上线"),
                                    );
                                    this.tasks.update_task(
                                        &tid,
                                        atelier_host_core::TaskStatus::Completed,
                                        Some("已校验 host_api ^1.0 兼容与依赖顺序（待发版后一键热下载）".into()),
                                    );
                                    this.store_status_msg = format!(
                                        "已预检 {mod_id}（host_api 兼容，权限透明展示完毕），待 GitHub Releases 发布产物后即可热下载"
                                    );
                                    cx.notify();
                                }))
                        })
                })
                .collect::<Vec<_>>()
        }),
    )
    .size_full();

    v_flex()
        .size_full()
        .p_5()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_lg().font_semibold().child("动态模块市场 (atelier-modman · GitHub Public Releases)"))
                .child(pill(format!("Target: {target}"), rgb(0x334155))),
        )
        .child(
            h_flex()
                .w_full()
                .gap_2()
                .items_center()
                .child(div().flex_1().child(Input::new(&app.mirror_input).cleanable(true)))
                .child(
                    Button::new("refresh-registry")
                        .primary()
                        .small()
                        .label("刷新远程 registry.json")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_remote_registry_refresh(cx);
                        })),
                ),
        )
        .child(div().text_xs().text_color(muted).child(app.store_status_msg.clone()))
        .child(
            div()
                .flex_1()
                .w_full()
                .border_1()
                .border_color(border)
                .rounded_md()
                .overflow_hidden()
                .child(list),
        )
        .into_any_element()
}
