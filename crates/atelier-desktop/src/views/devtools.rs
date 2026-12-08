//! Phase 2 — Offline Local Micro-Tools + Network-Aware HTTP API Debugger (`小工具`).
//!
//! Includes 8 offline tools (JSON / Timestamp / JWT / Base64 / UUID / Cron / URL / Regex)
//! plus a lightweight HTTP/REST probe tool honoring `NetworkProfile` proxy & `NO_PROXY` rules.

use crate::app::{AtelierApp, DevToolKind, DevToolRun, ResizeTarget};
use crate::icons::Icon;
use crate::theme::AtelierPalette;
use crate::ui::{
    BtnKind, chip_btn, icon_btn_tip, resize_divider_v, seg_container, seg_item, toolbar, v3_btn,
    v3_btn_state, v3_input, v3_textarea,
};
use atelier_host_core::{
    HttpProbeRequest, HttpProbeResponse, format_curl_command, is_sensitive_header,
    redact_header_value, send_http_probe,
};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::notification::NotificationType;
use gpui_component::{h_flex, v_flex};
use std::collections::HashMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub enum HttpProbeEvent {
    Done(Result<HttpProbeResponse, String>),
}

pub fn default_sample_for_devtool(kind: DevToolKind) -> String {
    match kind {
        DevToolKind::Json => {
            r#"{"workbench":"Atelier","platforms":["macOS","Windows"]}"#.to_string()
        }
        DevToolKind::Timestamp => chrono::Utc::now().timestamp().to_string(),
        DevToolKind::Jwt => String::new(),
        DevToolKind::Base64 => "Atelier 本地优先工作台".to_string(),
        DevToolKind::Uuid => String::new(),
        DevToolKind::Cron => "*/15 * * * *".to_string(),
        DevToolKind::Url => "https://atelier.local/search?q=中文测试&env=prod".to_string(),
        DevToolKind::Regex => {
            "2026-12-07 ERROR [gateway] upstream timed out (502)\n2026-12-07 WARN [worker] retrying job\n2026-12-07 INFO [gateway] recovered"
                .to_string()
        }
        DevToolKind::Http => String::new(),
    }
}

pub fn format_http_probe_output(resp: &HttpProbeResponse, show_sensitive_headers: bool) -> String {
    let route = if resp.bypassed_proxy {
        "内网直连"
    } else {
        "经代理/默认路由"
    };
    let mut out = String::new();
    out.push_str(&format!(
        "HTTP {} {} ({} ms · {})\n",
        resp.status, resp.status_text, resp.elapsed_ms, route
    ));
    out.push_str("--- 响应头 ---\n");
    for (k, v) in resp.headers.iter().take(32) {
        if !show_sensitive_headers && is_sensitive_header(k) {
            out.push_str(&format!("{k}: {}\n", redact_header_value(k, v)));
        } else {
            out.push_str(&format!("{k}: {v}\n"));
        }
    }
    out.push_str("\n--- 响应正文 ---\n");
    out.push_str(resp.pretty_json.as_deref().unwrap_or(&resp.body));
    out
}

pub struct DevToolsExtraState {
    pub output_view_input: Entity<InputState>,
    pub tool_inputs: HashMap<DevToolKind, String>,
    pub tool_outputs: HashMap<DevToolKind, String>,
    pub regex_pattern_input: Entity<InputState>,
    pub http_method: String,
    pub http_url_input: Entity<InputState>,
    pub http_headers_input: Entity<InputState>,
    pub http_body_input: Entity<InputState>,
    pub http_busy: bool,
    pub http_status_summary: String,
    pub show_sensitive_http_headers: bool,
    pub last_http_response: Option<HttpProbeResponse>,
    pub copy_feedback_at: Option<Instant>,
    pub http_tx: mpsc::Sender<HttpProbeEvent>,
    pub http_rx: mpsc::Receiver<HttpProbeEvent>,
    _subscriptions: Vec<Subscription>,
}

impl DevToolsExtraState {
    pub fn new(
        initial_output: String,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let output_view_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(initial_output.clone())
                .placeholder("运行结果将显示在这里，支持自由划词复制")
        });
        let regex_pattern_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(r"(?P<level>ERROR|WARN)\s+\[(?P<svc>[^\]]+)\]")
                .placeholder("输入正则表达式（支持命名分组）")
        });
        let http_url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("https://httpbin.org/get")
                .placeholder("输入 http:// 或 https:// 接口地址")
        });
        let http_headers_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value("Accept: application/json")
                .placeholder("每行一个请求头，例如 Authorization: Bearer ...")
        });
        let http_body_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("可选请求体（JSON / 文本）")
        });

        let sub_url = cx.subscribe_in(
            &http_url_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. })
                    && this.active_devtool == DevToolKind::Http
                {
                    this.devtool_send_http(window, cx);
                }
            },
        );
        let sub_regex = cx.subscribe_in(
            &regex_pattern_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::Change | InputEvent::PressEnter { .. })
                    && this.active_devtool == DevToolKind::Regex
                {
                    this.run_devtool_action(false, window, cx);
                }
            },
        );

        let mut tool_inputs = HashMap::new();
        tool_inputs.insert(DevToolKind::Json, default_sample_for_devtool(DevToolKind::Json));
        let mut tool_outputs = HashMap::new();
        tool_outputs.insert(DevToolKind::Json, initial_output);

        let (http_tx, http_rx) = mpsc::channel();
        Self {
            output_view_input,
            tool_inputs,
            tool_outputs,
            regex_pattern_input,
            http_method: "GET".into(),
            http_url_input,
            http_headers_input,
            http_body_input,
            http_busy: false,
            http_status_summary: "复用系统网络分流与自定义 CA（敏感响应头默认脱敏）".into(),
            show_sensitive_http_headers: false,
            last_http_response: None,
            copy_feedback_at: None,
            http_tx,
            http_rx,
            _subscriptions: vec![sub_url, sub_regex],
        }
    }

    pub fn is_copy_feedback_active(&self) -> bool {
        self.copy_feedback_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
    }

    pub fn build_http_request(&self, cx: &App) -> HttpProbeRequest {
        let url = self.http_url_input.read(cx).value().trim().to_owned();
        let headers = self
            .http_headers_input
            .read(cx)
            .value()
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                let (k, v) = trimmed.split_once(':')?;
                let k = k.trim();
                if k.is_empty() {
                    None
                } else {
                    Some((k.to_string(), v.trim().to_string()))
                }
            })
            .collect();
        let raw_body = self.http_body_input.read(cx).value().to_string();
        let body = if raw_body.trim().is_empty() {
            None
        } else {
            Some(raw_body)
        };
        HttpProbeRequest {
            method: self.http_method.clone(),
            url,
            headers,
            body,
            timeout_secs: 15,
        }
    }

    pub fn drain_async_events(
        &mut self,
        active_devtool: DevToolKind,
        output: &mut String,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.http_rx.try_recv() {
            changed = true;
            self.http_busy = false;
            match ev {
                HttpProbeEvent::Done(Ok(resp)) => {
                    let route = if resp.bypassed_proxy {
                        "内网直连"
                    } else {
                        "经代理/默认路由"
                    };
                    self.http_status_summary = format!(
                        "HTTP {} {} · {} ms · {}",
                        resp.status, resp.status_text, resp.elapsed_ms, route
                    );
                    let out = format_http_probe_output(&resp, self.show_sensitive_http_headers);
                    self.last_http_response = Some(resp);
                    self.tool_outputs.insert(DevToolKind::Http, out.clone());
                    if active_devtool == DevToolKind::Http {
                        *output = out.clone();
                        self.output_view_input
                            .update(cx, |i, cx| i.set_value(out, window, cx));
                    }
                }
                HttpProbeEvent::Done(Err(err)) => {
                    self.http_status_summary = "请求失败".into();
                    self.last_http_response = None;
                    let out = format!("请求失败：{err}");
                    self.tool_outputs.insert(DevToolKind::Http, out.clone());
                    if active_devtool == DevToolKind::Http {
                        *output = out.clone();
                        self.output_view_input
                            .update(cx, |i, cx| i.set_value(out, window, cx));
                    }
                }
            }
        }
        changed
    }
}

impl AtelierApp {
    pub fn devtool_send_http(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.devtools_extra.http_busy {
            return;
        }
        let req = self.devtools_extra.build_http_request(cx);
        let net = self.config.network.clone();
        self.devtools_extra.http_busy = true;
        self.devtools_extra.http_status_summary = format!("正在发送 {} {}...", req.method, req.url);
        self.set_devtool_output("等待响应...".into(), window, cx);
        cx.notify();

        let tx = self.devtools_extra.http_tx.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("http probe rt");
            let res = rt.block_on(send_http_probe(&req, &net));
            let _ = tx.send(HttpProbeEvent::Done(res));
            wake.notify_waiters();
        });
    }
}

pub fn render_devtools(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut tool_tabs = h_flex().flex_none().gap(px(2.0)).items_center();
    for &(kind, _ic, label) in DevToolKind::ALL {
        let active = app.active_devtool == kind;
        tool_tabs = tool_tabs.child(
            v3_btn(
                SharedString::from(format!("dt-{kind:?}")),
                label,
                None,
                if active {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.switch_devtool(kind, window, cx);
            })),
        );
    }

    let (primary_label, secondary_label): (&'static str, Option<&'static str>) = match app.active_devtool {
        DevToolKind::Json => ("格式化", Some("压缩")),
        DevToolKind::Timestamp => ("转换时间", Some("当前时间")),
        DevToolKind::Jwt => ("解码", None),
        DevToolKind::Base64 => ("编码", Some("解码")),
        DevToolKind::Uuid => ("生成 5 个", Some("生成 10 个")),
        DevToolKind::Cron => ("预览 8 次", Some("预览 15 次")),
        DevToolKind::Url => ("URL 编码", Some("URL 解码")),
        DevToolKind::Regex => ("执行匹配", None),
        DevToolKind::Http => (
            if app.devtools_extra.http_busy {
                "发送中"
            } else {
                "发送请求"
            },
            Some("复制 curl"),
        ),
    };
    let primary_busy = app.active_devtool == DevToolKind::Http && app.devtools_extra.http_busy;

    let top_bar = toolbar(pal)
        .child(
            h_flex()
                .id("dt-seg-scroll")
                .flex_1()
                .min_w_0()
                .items_center()
                .overflow_x_scroll()
                .child(tool_tabs),
        )
        .when_some(secondary_label, |el, sec_lbl| {
            el.child(
                v3_btn("dt-run-2", sec_lbl, None, BtnKind::Secondary, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.devtools_extra.copy_feedback_at = None;
                        if this.active_devtool == DevToolKind::Http {
                            let req = this.devtools_extra.build_http_request(cx);
                            let curl = format_curl_command(&req);
                            cx.write_to_clipboard(ClipboardItem::new_string(curl.clone()));
                            this.devtools_extra.http_status_summary =
                                "已复制脱敏 curl 命令（已隐藏请求头、查询参数与正文敏感字段）".into();
                            this.set_devtool_output(curl, window, cx);
                            this.push_toast(
                                NotificationType::Info,
                                "已复制脱敏 curl 命令",
                                window,
                                cx,
                            );
                        } else {
                            this.run_devtool_action(true, window, cx);
                        }
                    }),
                ),
            )
        })
        .child(
            v3_btn_state(
                "dt-run-1",
                primary_label,
                Some(Icon::Play),
                BtnKind::Primary,
                false,
                primary_busy,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.devtools_extra.copy_feedback_at = None;
                if this.active_devtool == DevToolKind::Http {
                    this.devtool_send_http(window, cx);
                } else {
                    this.run_devtool_action(false, window, cx);
                }
            })),
        )
        .child({
            let copy_ok = app.devtools_extra.is_copy_feedback_active();
            icon_btn_tip(
                "dt-copy-out",
                if copy_ok { Icon::Check } else { Icon::Copy },
                copy_ok,
                if copy_ok { "已复制结果" } else { "复制结果" },
                None,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(this.devtool_output.clone()));
                this.devtools_extra.copy_feedback_at = Some(Instant::now());
                this.push_toast(NotificationType::Info, "已复制结果到剪贴板", window, cx);
                cx.notify();
            }))
        });

    let left_pane: AnyElement = match app.active_devtool {
        DevToolKind::Http => {
            let mut m_seg = seg_container(pal);
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] {
                let on = app.devtools_extra.http_method == method;
                let m_str = method.to_string();
                m_seg = m_seg.child(
                    seg_item(SharedString::from(format!("hm-{method}")), method, on, pal)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.devtools_extra.http_method = m_str.clone();
                            cx.notify();
                        })),
                );
            }
            v_flex()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .h_full()
                .gap(px(8.0))
                .overflow_hidden()
                .child(
                    h_flex()
                        .id("dt-http-method-scroll")
                        .flex_none()
                        .w_full()
                        .min_w_0()
                        .items_center()
                        .overflow_x_scroll()
                        .child(m_seg),
                )
                .child(
                    div()
                        .flex_none()
                        .w_full()
                        .child(v3_input(&app.devtools_extra.http_url_input, pal.bg_2, true)),
                )
                .child(
                    div()
                        .flex_none()
                        .mt(px(4.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("请求头（每行 Key: Value）"),
                )
                .child(
                    div()
                        .flex_none()
                        .w_full()
                        .h(px(96.0))
                        .overflow_hidden()
                        .child(v3_textarea(
                            &app.devtools_extra.http_headers_input,
                            pal.bg_2,
                            true,
                        )),
                )
                .child(
                    div()
                        .flex_none()
                        .mt(px(4.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("请求体"),
                )
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .overflow_hidden()
                        .child(v3_textarea(
                            &app.devtools_extra.http_body_input,
                            pal.bg_2,
                            true,
                        )),
                )
                .into_any_element()
        }
        DevToolKind::Regex => v_flex()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .h_full()
            .gap(px(8.0))
            .overflow_hidden()
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child("正则表达式"),
            )
            .child(
                div()
                    .flex_none()
                    .w_full()
                    .child(v3_input(
                        &app.devtools_extra.regex_pattern_input,
                        pal.bg_2,
                        true,
                    )),
            )
            .child(
                div()
                    .flex_none()
                    .mt(px(4.0))
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child("待匹配文本"),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(v3_textarea(&app.devtool_input, pal.bg_2, true)),
            )
            .into_any_element(),
        _ => v_flex()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .h_full()
            .gap(px(8.0))
            .overflow_hidden()
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(match app.active_devtool {
                        DevToolKind::Cron => "Cron 表达式（5 位，例如 */15 * * * * 或 0 9 * * MON-FRI）",
                        DevToolKind::Url => "原始文本或已编码 URL 字符串",
                        _ => "输入",
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(v3_textarea(&app.devtool_input, pal.bg_2, true)),
            )
            .into_any_element(),
    };

    let show_left_pane = app.active_devtool != DevToolKind::Uuid;
    let left_grow = (app.devtools_split_ratio * 100.0).clamp(25.0, 75.0);
    let right_grow = (100.0 - left_grow).max(25.0);

    let right_header = if app.active_devtool == DevToolKind::Http {
        app.devtools_extra.http_status_summary.clone()
    } else if app.active_devtool == DevToolKind::Uuid {
        "已生成 UUID（只读 · 支持划词复制）".into()
    } else {
        "实时结果（只读 · 支持划词复制）".into()
    };

    v_flex()
        .key_context("DevToolsWorkspace")
        .on_action(cx.listener(|this, _: &DevToolRun, window, cx| {
            this.devtools_extra.copy_feedback_at = None;
            if this.active_devtool == DevToolKind::Http {
                this.devtool_send_http(window, cx);
            } else {
                this.run_devtool_action(false, window, cx);
            }
        }))
        .size_full()
        .overflow_hidden()
        .child(top_bar)
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .p(px(24.0))
                .gap(px(12.0))
                .overflow_hidden()
                .when(show_left_pane, |el| {
                    el.child(
                        div()
                            .flex_grow()
                            .flex_shrink()
                            .flex_basis(px(0.0))
                            .w(px(left_grow))
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(left_pane),
                    )
                    .child(
                        resize_divider_v(
                            "dt-resize",
                            app.is_resizing(ResizeTarget::DevToolsSplit),
                            pal,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, e: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                if e.click_count >= 2 {
                                    this.devtools_split_ratio = 0.5;
                                    cx.notify();
                                } else {
                                    this.begin_resize(
                                        ResizeTarget::DevToolsSplit,
                                        e.position,
                                        this.devtools_split_ratio,
                                        960.0,
                                        cx,
                                    );
                                }
                            }),
                        ),
                    )
                })
                .child(
                    v_flex()
                        .flex_grow()
                        .flex_shrink()
                        .flex_basis(px(0.0))
                        .w(px(if show_left_pane { right_grow } else { 100.0 }))
                        .min_w_0()
                        .min_h_0()
                        .h_full()
                        .gap(px(8.0))
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .flex_none()
                                .w_full()
                                .min_w_0()
                                .gap(px(8.0))
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(
                                            if app.devtool_output.starts_with("错误：")
                                                || app.devtool_output.starts_with("请求失败：")
                                            {
                                                pal.danger
                                            } else {
                                                pal.text_3
                                            },
                                        )
                                        .child(right_header),
                                )
                                .when(app.active_devtool == DevToolKind::Http, |el| {
                                    let shown = app.devtools_extra.show_sensitive_http_headers;
                                    el.child(
                                        chip_btn(
                                            "dt-http-toggle-sens",
                                            if shown {
                                                "隐藏敏感头"
                                            } else {
                                                "显示敏感头"
                                            },
                                            pal,
                                        )
                                        .on_click(cx.listener(
                                            |this, _, window, cx| {
                                                let next = !this
                                                    .devtools_extra
                                                    .show_sensitive_http_headers;
                                                this.devtools_extra
                                                    .show_sensitive_http_headers = next;
                                                if let Some(resp) =
                                                    this.devtools_extra.last_http_response.clone()
                                                {
                                                    let out =
                                                        format_http_probe_output(&resp, next);
                                                    this.set_devtool_output(out, window, cx);
                                                }
                                                cx.notify();
                                            },
                                        )),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id("dt-out-scroll")
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .overflow_hidden()
                                .child(
                                    v3_textarea(
                                        &app.devtools_extra.output_view_input,
                                        pal.bg_2,
                                        true,
                                    )
                                    .disabled(true),
                                ),
                        ),
                ),
        )
        .into_any_element()
}
