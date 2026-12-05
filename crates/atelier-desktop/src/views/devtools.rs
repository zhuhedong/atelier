use crate::app::{AtelierApp, DevToolKind};
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};

pub fn render_devtools(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;
    let muted = theme.muted_foreground;

    let mut tabs = h_flex().gap_2();
    for &(kind, label) in DevToolKind::ALL {
        let active = app.active_devtool == kind;
        let mut btn = Button::new(SharedString::from(format!("dt-{kind:?}")))
            .small()
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.active_devtool = kind;
                this.run_devtool_action(false, cx);
            }));
        btn = if active { btn.primary() } else { btn.outline() };
        tabs = tabs.child(btn);
    }

    let (primary_label, secondary_label) = match app.active_devtool {
        DevToolKind::Json => ("格式化 JSON (Pretty)", "压缩 JSON (Minify)"),
        DevToolKind::Timestamp => ("解析 / 获取当前时间", "获取当前时间"),
        DevToolKind::Jwt => ("本地解码 JWT", "重新解析"),
        DevToolKind::Base64 => ("Base64 编码", "Base64 解码"),
        DevToolKind::Uuid => ("生成 5 个 UUID v4", "生成 10 个 UUID v4"),
    };

    v_flex()
        .size_full()
        .p_5()
        .gap_4()
        .child(
            v_flex()
                .gap_1()
                .child(div().text_lg().font_semibold().child("开发微工具（RFC-06 纯本地 0 延迟）"))
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child("全部运算纯 Rust 本机完成，不联网不泄密。"),
                ),
        )
        .child(tabs)
        .child(
            h_flex()
                .gap_2()
                .child(
                    Button::new("dt-run-1")
                        .primary()
                        .small()
                        .label(primary_label)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.run_devtool_action(false, cx);
                        })),
                )
                .child(
                    Button::new("dt-run-2")
                        .outline()
                        .small()
                        .label(secondary_label)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.run_devtool_action(true, cx);
                        })),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .w_full()
                .gap_4()
                .child(
                    v_flex()
                        .flex_1()
                        .h_full()
                        .gap_1()
                        .child(div().text_xs().text_color(muted).child("输入"))
                        .child(div().flex_1().child(Input::new(&app.devtool_input).h_full())),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .h_full()
                        .gap_1()
                        .child(div().text_xs().text_color(muted).child("输出结果"))
                        .child(
                            div()
                                .flex_1()
                                .w_full()
                                .p_3()
                                .rounded_md()
                                .bg(secondary)
                                .border_1()
                                .border_color(border)
                                .text_xs()
                                .overflow_hidden()
                                .child(app.devtool_output.clone()),
                        ),
                ),
        )
        .into_any_element()
}
