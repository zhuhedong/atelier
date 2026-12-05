use crate::app::{AtelierApp, MainSection};
use crate::views::{env_color, pill};
use atelier_host_core::HostMetricsSnapshot;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::Input;
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use std::sync::Arc;

pub fn render_launcher(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let secondary = theme.secondary;

    // Unified RFC-06 Project Cards row
    let mut project_cards = h_flex().w_full().gap_3();
    let all_active = app.active_project_id.is_none();
    project_cards = project_cards.child(
        v_flex()
            .w(px(170.0))
            .p_3()
            .gap_1()
            .rounded_md()
            .bg(secondary)
            .border_1()
            .border_color(if all_active { rgb(0x2563EB).into() } else { border })
            .child(div().text_sm().font_semibold().child("全部资产"))
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child(format!("聚合 {} 条跨模块索引", m.catalog_count)),
            )
            .child(
                Button::new("proj-all")
                    .xsmall()
                    .ghost()
                    .label(if all_active { "当前视图" } else { "切换全部" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_project_id = None;
                        cx.notify();
                    })),
            ),
    );

    for proj in &app.config.projects {
        let pid = proj.id.clone();
        let active = app.active_project_id.as_deref() == Some(proj.id.as_str());
        project_cards = project_cards.child(
            v_flex()
                .flex_1()
                .p_3()
                .gap_1()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(if active { env_color(proj.env).into() } else { border })
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().font_semibold().truncate().child(proj.name.clone()))
                        .child(pill(proj.env.label(), env_color(proj.env))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(proj.description.clone()),
                )
                .child(
                    Button::new(SharedString::from(format!("proj-{}", proj.id)))
                        .xsmall()
                        .ghost()
                        .label(if active { "已聚焦此项目" } else { "聚焦项目资产" })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.active_project_id = Some(pid.clone());
                            cx.notify();
                        })),
                ),
        );
    }

    let count = app.cached_hits.len();
    let list = uniform_list(
        "desktop-launcher-list",
        count,
        cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
            let theme = cx.theme();
            let muted = theme.muted_foreground;
            let border = theme.border;
            range
                .map(|i| {
                    let hit = &this.cached_hits[i];
                    let title = hit.entry.title.clone();
                    let sub = hit.entry.subtitle.clone();
                    let kind = hit.entry.kind;
                    let badge = kind.badge();
                    let env = hit.entry.env;
                    let title_click = title.clone();

                    h_flex()
                        .id(("desk-hit", i))
                        .w_full()
                        .h(px(48.0))
                        .px_3()
                        .gap_3()
                        .items_center()
                        .border_b_1()
                        .border_color(border)
                        .child(pill(badge, env_color(env)))
                        .child(
                            v_flex()
                                .flex_1()
                                .overflow_hidden()
                                .child(div().text_sm().truncate().child(title))
                                .child(div().text_xs().text_color(muted).truncate().child(sub)),
                        )
                        .child(
                            Button::new(("desk-open", i))
                                .small()
                                .ghost()
                                .label("打开")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.activate_catalog_hit(&title_click, kind, cx);
                                })),
                        )
                })
                .collect::<Vec<_>>()
        }),
    )
    .size_full();

    v_flex()
        .size_full()
        .p_5()
        .gap_4()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_lg().font_semibold().child("总启动台 · 统一项目与跨模块聚合"))
                .child(pill(
                    format!(
                        "检索 {:.2} ms · 命中 {} / {}",
                        app.last_search_dur.as_secs_f64() * 1000.0,
                        count,
                        m.catalog_count
                    ),
                    rgb(0x15803D),
                )),
        )
        .child(project_cards)
        .child(Input::new(&app.search_input).cleanable(true))
        .child(div().text_xs().text_color(muted).child(app.status_banner.clone()))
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

pub fn render_knowledge_slot(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let secondary = theme.secondary;
    let installed = app
        .installed_modules
        .iter()
        .find(|m| m.id == "mod-knowledge");

    v_flex()
        .size_full()
        .p_6()
        .gap_4()
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(div().text_xl().font_semibold().child("知识聚合 (mod-knowledge 挂载槽)"))
                .child(pill(
                    if installed.is_some() {
                        "已安装"
                    } else {
                        "里程碑 1B 待挂载 Sidecar"
                    },
                    rgb(0x2563EB),
                )),
        )
        .child(
            v_flex()
                .p_4()
                .gap_2()
                .rounded_md()
                .bg(secondary)
                .border_1()
                .border_color(border)
                .child(div().text_sm().font_semibold().child("RFC-02 能力契约已就绪"))
                .child(div().text_xs().text_color(muted).child(
                    "• 多 Space 纯 Markdown 事实源 + 本机独立 SQLite 派生索引（CJK unigram/bigram + sqlite-vec）",
                ))
                .child(div().text_xs().text_color(muted).child(
                    "• SourceExtractor 分层采集：微信公众号 data-src 本地化 / GitHub API / 博客 Readability / 浏览器剪藏",
                ))
                .child(div().text_xs().text_color(muted).child(
                    "• 5 色 Text-Quote Anchoring 划线批注 + 远程 AI RAG（复用 atelier-ai 与 ai_exclude 硬护栏）",
                ))
                .child(div().text_xs().text_color(muted).child(
                    "• 可执行 atelier:ssh / atelier:db Runbook 代码块，直接经 Action Broker 联动下游模块",
                ))
                .child(
                    h_flex().pt_2().gap_2().child(
                        Button::new("go-store-know")
                            .primary()
                            .small()
                            .label("前往模块市场查看 mod-knowledge")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_section = MainSection::ModuleStore;
                                cx.notify();
                            })),
                    ),
                ),
        )
        .into_any_element()
}

pub fn render_ssh_slot(
    app: &AtelierApp,
    m: &HostMetricsSnapshot,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let lines = Arc::new(app.engine.pty_lines_snapshot());
    let len = lines.len();

    let list = uniform_list(
        "desktop-ssh-preview",
        len,
        move |range: std::ops::Range<usize>, _window, _cx| {
            range
                .map(|i| {
                    let line = &lines[i];
                    let color = if line.contains("[ERROR]") {
                        rgb(0xF87171)
                    } else if line.contains("[WARN]") {
                        rgb(0xFBBF24)
                    } else {
                        rgb(0xE2E8F0)
                    };
                    div()
                        .id(("d-pty", i))
                        .w_full()
                        .h(px(24.0))
                        .px_3()
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(color)
                        .truncate()
                        .child(line.clone())
                })
                .collect::<Vec<_>>()
        },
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
                .child(
                    div()
                        .text_lg()
                        .font_semibold()
                        .child("SSH & 4A 跳板机终端 (mod-ssh 挂载槽 · 实时 PTY 链路预览)"),
                )
                .child(pill(
                    format!(
                        "BinaryStream {:.1} KiB · {} 行 (Highlight Sets 激活)",
                        m.pty_bytes_received as f64 / 1024.0,
                        len
                    ),
                    rgb(0x0F766E),
                )),
        )
        .child(div().text_xs().text_color(muted).child(
            "里程碑 1C 将接入真实 mod-ssh Sidecar（russh + 4A/UGate Expect 自动穿透 + 多终端广播 + 双栏 SFTP + Zmodem）；当前实时展示 RFC-01 BinaryStream 信用背压数据流。",
        ))
        .child(
            div()
                .flex_1()
                .w_full()
                .bg(rgb(0x0B1120))
                .border_1()
                .border_color(border)
                .rounded_md()
                .overflow_hidden()
                .child(list),
        )
        .into_any_element()
}
