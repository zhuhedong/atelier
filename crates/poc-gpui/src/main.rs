//! Phase 0 PoC — GPUI (0.2.2) + gpui-component (0.5.1) GPU-Accelerated Workbench Shell.
//!
//! Driven by the exact same `atelier-host-core::HostEngine` + `mod-demo` Sidecar as `poc-cpui`,
//! testing all 6 Phase-0 evaluation probes side-by-side:
//! 1. Global launcher fuzzy search over 10,000 items (with latency telemetry)
//! 2. Draggable split-pane workspace (`h_resizable`) + pop-out independent native OS window
//! 3. 50,000 × 20 virtualized DB table (`uniform_list`) backed by lazy Sidecar IPC paging
//! 4. 1280×720 @ 30 FPS Shared Memory framebuffer -> GPU `RenderImage` (with `window.drop_image` VRAM guard!)
//! 5. High-frequency PTY log stream with credit-based flow control + keyword highlighting
//! 6. CJK / Chinese IME single-line & multi-line (`InputState::multi_line`) editing + HiDPI verification

use atelier_host_core::{HostEngine, HostMetricsSnapshot, SearchHit, WorkspaceTab};
use atelier_protocol::{CatalogKind, EnvironmentLevel};
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::resizable::{h_resizable, resizable_panel};
use gpui_component::{ActiveTheme as _, Root, Sizable as _, StyledExt as _, Theme, ThemeMode, h_flex, v_flex};
use image::{Frame, RgbaImage};
use smallvec::smallvec;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Shared editable text between Main Window and Pop-out Window to verify real-time multi-window sync.
#[derive(Clone)]
struct SharedNoteText(Arc<Mutex<String>>);

impl SharedNoteText {
    fn new(initial: impl Into<String>) -> Self {
        Self(Arc::new(Mutex::new(initial.into())))
    }
    fn get(&self) -> String {
        self.0.lock().expect("lock shared note").clone()
    }
    fn set(&self, val: String) {
        *self.0.lock().expect("lock shared note") = val;
    }
}

struct GpuiPocApp {
    engine: HostEngine,
    wake_notify: Arc<Notify>,
    shared_note: SharedNoteText,
    active_tab: WorkspaceTab,
    dark_mode: bool,

    // Inputs
    search_input: Entity<InputState>,
    ime_single_input: Entity<InputState>,
    ime_multi_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,

    // Probe 1: 10k search state
    search_query: String,
    last_query: String,
    last_catalog_len: usize,
    cached_hits: Vec<SearchHit>,
    last_search_dur: Duration,
    action_feedback: String,

    // Probe 3: Dynamic SHM -> GPU RenderImage cache (with explicit GPU drop to avoid VRAM leak!)
    cached_frame_seq: u64,
    current_render_image: Option<Arc<RenderImage>>,
    pending_drop_image: Option<Arc<RenderImage>>,

    // UI FPS rolling estimate
    last_paint: Instant,
    ui_fps: f32,
}

impl GpuiPocApp {
    fn new(
        engine: HostEngine,
        wake_notify: Arc<Notify>,
        shared_note: SharedNoteText,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("输入关键词或前缀搜索：/ 知识  @ SSH/RDP  # 数据库  > 应用")
        });
        let ime_single_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("测试中文输入法候选框跟随 · Atelier")
                .placeholder("在此输入中文测试单行 IME...")
        });
        let initial_body = shared_note.get();
        let ime_multi_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(initial_body)
                .placeholder("在此输入多行中文与代码...")
        });

        let sub_search = cx.subscribe(&search_input, |this, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.search_query = input.read(cx).value().to_string();
                cx.notify();
            }
        });

        let shared_for_sub = shared_note.clone();
        let wake_for_sub = wake_notify.clone();
        let sub_multi = cx.subscribe(&ime_multi_input, move |_this, ta, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                shared_for_sub.set(ta.read(cx).value().to_string());
                wake_for_sub.notify_waiters();
            }
        });

        // Background wake watcher: converts `HostEngine` IPC/SHM wake events into `cx.notify()`
        let watcher_notify = wake_notify.clone();
        cx.spawn(async move |this, cx| {
            loop {
                watcher_notify.notified().await;
                let alive = this.update(cx, |_, cx| cx.notify()).is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();

        Self {
            engine,
            wake_notify,
            shared_note,
            active_tab: WorkspaceTab::Launcher,
            dark_mode: true,
            search_input,
            ime_single_input,
            ime_multi_input,
            _subscriptions: vec![sub_search, sub_multi],
            search_query: String::new(),
            last_query: String::from("\u{0}"),
            last_catalog_len: 0,
            cached_hits: Vec::new(),
            last_search_dur: Duration::ZERO,
            action_feedback: "提示：输入 /nginx、@ugate、#postgres 体验 10,000 条毫秒级前缀过滤".into(),
            cached_frame_seq: 0,
            current_render_image: None,
            pending_drop_image: None,
            last_paint: Instant::now(),
            ui_fps: 0.0,
        }
    }

    fn refresh_search_if_needed(&mut self, catalog_count: usize) {
        if self.search_query != self.last_query || catalog_count != self.last_catalog_len {
            let (hits, dur) = self.engine.query_catalog(&self.search_query, 120);
            self.cached_hits = hits;
            self.last_search_dur = dur;
            self.last_query = self.search_query.clone();
            self.last_catalog_len = catalog_count;
        }
    }

    fn refresh_gpu_frame_if_needed(&mut self, window: &mut Window) {
        if let Some(old) = self.pending_drop_image.take() {
            let _ = window.drop_image(old);
        }
        if let Some(frame) = self.engine.latest_shm_frame()
            && frame.seq != self.cached_frame_seq
            && let Some(render_img) =
                rgba_to_gpui_render_image(frame.width, frame.height, &frame.rgba)
        {
            self.pending_drop_image = self.current_render_image.replace(render_img);
            self.cached_frame_seq = frame.seq;
        }
    }

    fn set_quick_query(&mut self, q: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.active_tab = WorkspaceTab::Launcher;
        self.search_query = q.to_owned();
        let q_owned = q.to_owned();
        self.search_input.update(cx, |input, cx| {
            input.set_value(q_owned, window, cx);
        });
        cx.notify();
    }

    fn open_popout_window(&self, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let wake = self.wake_notify.clone();
        let shared = self.shared_note.clone();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(740.0), px(580.0)),
                cx,
            ))),
            titlebar: Some(TitlebarOptions {
                title: Some("Atelier · GPUI 独立弹出窗口 (状态实时同步)".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let _ = cx.open_window(options, move |window, cx| {
            let view = cx.new(|cx| PopoutWindowView::new(engine, wake, shared, window, cx));
            cx.new(|cx| Root::new(view, window, cx))
        });
    }

    fn render_hud(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let surface_bg = theme.secondary;
        let border = theme.border;
        let dark = self.dark_mode;

        h_flex()
            .w_full()
            .px_4()
            .py_2()
            .gap_2()
            .items_center()
            .bg(surface_bg)
            .border_b_1()
            .border_color(border)
            .child(div().text_sm().font_semibold().child("Atelier · GPUI PoC"))
            .child(badge_pill("GPUI 0.2.2 · GPU", rgb(0x2563EB)))
            .child(badge_pill(
                format!("RSS {:.1} MB", m.host_rss_mb),
                rgb(0x334155),
            ))
            .child(badge_pill(format!("UI {:.0} fps", self.ui_fps), rgb(0x334155)))
            .child(badge_pill(format!("SHM {:.0} fps", m.shm_fps), rgb(0x0F766E)))
            .child(badge_pill(
                format!("IPC {:.2} ms", m.ipc_rtt_us as f64 / 1000.0),
                rgb(0x334155),
            ))
            .child(div().flex_1())
            .child(
                Button::new("popout-btn")
                    .primary()
                    .small()
                    .label("弹出独立窗口")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_popout_window(cx);
                    })),
            )
            .child(
                Button::new("theme-btn")
                    .outline()
                    .small()
                    .label(if dark { "浅色" } else { "深色" })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.dark_mode = !this.dark_mode;
                        let mode = if this.dark_mode {
                            ThemeMode::Dark
                        } else {
                            ThemeMode::Light
                        };
                        Theme::change(mode, Some(window), cx);
                        cx.notify();
                    })),
            )
    }

    fn render_sidebar(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.secondary;
        let muted = theme.muted_foreground;
        let border = theme.border;

        let mut nav = v_flex().gap_1();
        for &(tab, label) in WorkspaceTab::ALL {
            let active = self.active_tab == tab;
            let mut btn = Button::new(SharedString::from(format!("tab-{tab:?}")))
                .w_full()
                .small()
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.active_tab = tab;
                    cx.notify();
                }));
            btn = if active { btn.primary() } else { btn.ghost() };
            nav = nav.child(btn);
        }

        let mut quick = v_flex().gap_1();
        for (id, label, q) in [
            ("q-nginx", "/nginx 502 (知识)", "/nginx 502"),
            ("q-ugate", "@ugate prod (4A SSH)", "@ugate prod"),
            ("q-pg", "#postgres trade (DB)", "#postgres trade"),
            ("q-clear", "清空筛选", ""),
        ] {
            quick = quick.child(
                Button::new(id)
                    .w_full()
                    .small()
                    .outline()
                    .label(label)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.set_quick_query(q, window, cx);
                    })),
            );
        }

        v_flex()
            .size_full()
            .p_3()
            .gap_3()
            .bg(bg)
            .child(div().text_xs().text_color(muted).child("Phase 0 六项实测探针"))
            .child(nav)
            .child(div().h(px(1.0)).w_full().bg(border))
            .child(div().text_xs().text_color(muted).child("快捷前缀检索"))
            .child(quick)
            .child(div().flex_1())
            .child(
                v_flex()
                    .p_2()
                    .gap_1()
                    .rounded_md()
                    .border_1()
                    .border_color(border)
                    .child(div().text_xs().text_color(muted).child("Sidecar 连接状态"))
                    .child(div().text_xs().child(m.mode.label()))
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child(format!(
                                "目录: {} 条 · 缓存页: {}",
                                m.catalog_count, m.db_cached_pages
                            )),
                    )
                    .child(div().text_xs().text_color(muted).child(format!(
                        "PTY 流: {:.1} KiB ({} 行)",
                        m.pty_bytes_received as f64 / 1024.0,
                        m.pty_lines_count
                    ))),
            )
    }

    fn render_launcher_tab(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let border = theme.border;
        let count = self.cached_hits.len();

        let list = uniform_list(
            "launcher-results",
            count,
            cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                let theme = cx.theme();
                let muted = theme.muted_foreground;
                let border = theme.border;
                range
                    .map(|i| {
                        let hit = &this.cached_hits[i];
                        let env_rgb = match hit.entry.env {
                            EnvironmentLevel::Prod => rgb(0xDC2626),
                            EnvironmentLevel::Staging => rgb(0xD97706),
                            EnvironmentLevel::Dev => rgb(0x2563EB),
                        };
                        let title = hit.entry.title.clone();
                        let subtitle = hit.entry.subtitle.clone();
                        let badge = hit.entry.kind.badge();
                        let kind = hit.entry.kind;
                        let title_click = title.clone();

                        h_flex()
                            .id(("hit-row", i))
                            .w_full()
                            .h(px(48.0))
                            .px_3()
                            .gap_3()
                            .items_center()
                            .border_b_1()
                            .border_color(border)
                            .child(badge_pill(badge, env_rgb))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .overflow_hidden()
                                    .child(div().text_sm().truncate().child(title))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(muted)
                                            .truncate()
                                            .child(subtitle),
                                    ),
                            )
                            .child(
                                Button::new(("open-hit", i))
                                    .small()
                                    .ghost()
                                    .label("打开")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.action_feedback = format!(
                                            "已触发跨模块动作 -> [{kind:?}] {title_click}"
                                        );
                                        match kind {
                                            CatalogKind::Database => {
                                                this.active_tab = WorkspaceTab::DataGrid;
                                            }
                                            CatalogKind::RdpHost => {
                                                this.active_tab = WorkspaceTab::RdpCanvas;
                                            }
                                            CatalogKind::SshHost => {
                                                this.active_tab = WorkspaceTab::Terminal;
                                            }
                                            CatalogKind::Knowledge | CatalogKind::Runbook => {
                                                this.active_tab = WorkspaceTab::ImeEditor;
                                            }
                                            _ => {}
                                        }
                                        cx.notify();
                                    })),
                            )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .size_full();

        v_flex()
            .size_full()
            .p_4()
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
                            .child("总启动台 · Stage-1 毫秒级检索"),
                    )
                    .child(badge_pill(
                        format!(
                            "耗时 {:.2} ms · 命中 {} / {}",
                            self.last_search_dur.as_secs_f64() * 1000.0,
                            count,
                            m.catalog_count
                        ),
                        rgb(0x15803D),
                    )),
            )
            .child(Input::new(&self.search_input).cleanable(true))
            .child(div().text_xs().text_color(muted).child(self.action_feedback.clone()))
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

    fn render_datagrid_tab(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let border = theme.border;
        let header_bg = theme.secondary;
        let cols = self.engine.db_columns();
        let total = self.engine.db_total_rows() as usize;
        let visible_cols = [0usize, 1, 3, 4, 5, 6, 7, 9, 10, 19];
        let col_widths = [58.0, 150.0, 62.0, 62.0, 96.0, 76.0, 86.0, 66.0, 92.0, 240.0];

        let mut header_row = h_flex()
            .w_full()
            .px_2()
            .py_1()
            .gap_2()
            .bg(header_bg)
            .border_b_1()
            .border_color(border);
        for (&ci, &w) in visible_cols.iter().zip(&col_widths) {
            let name = cols.get(ci).cloned().unwrap_or_else(|| "-".into());
            header_row = header_row.child(
                div()
                    .w(px(w))
                    .text_xs()
                    .font_semibold()
                    .text_color(muted)
                    .truncate()
                    .child(name),
            );
        }

        let list = uniform_list(
            "db-virtual-grid",
            total,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let theme = cx.theme();
                let muted = theme.muted_foreground;
                let border = theme.border;
                range
                    .map(|row_idx| {
                        let row = this.engine.get_db_row(row_idx as u64);
                        let mut line = h_flex()
                            .id(("db-row", row_idx))
                            .w_full()
                            .h(px(28.0))
                            .px_2()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(border);
                        match row {
                            Some(cells) => {
                                for (&ci, &w) in visible_cols.iter().zip(&col_widths) {
                                    let val = cells.get(ci).cloned().unwrap_or_default();
                                    line = line.child(
                                        div().w(px(w)).text_xs().truncate().child(val),
                                    );
                                }
                            }
                            None => {
                                line = line.child(div().text_xs().text_color(muted).child(format!(
                                    "行 #{} 正在通过 IPC 向 mod-demo 拉取分页...",
                                    row_idx + 1
                                )));
                            }
                        }
                        line
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .size_full();

        v_flex()
            .size_full()
            .p_4()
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
                            .child("虚拟大表探针 (50,000 行 × 20 列 · Sidecar 懒分页)"),
                    )
                    .child(badge_pill(
                        format!(
                            "总行: {} · 已缓存页: {} (每页 200 行)",
                            m.db_total_rows, m.db_cached_pages
                        ),
                        rgb(0x334155),
                    )),
            )
            .child(
                v_flex()
                    .flex_1()
                    .w_full()
                    .border_1()
                    .border_color(border)
                    .rounded_md()
                    .overflow_hidden()
                    .child(header_row)
                    .child(div().flex_1().w_full().child(list)),
            )
            .into_any_element()
    }

    fn render_rdp_tab(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let border = theme.border;
        let paused = m.canvas_paused;

        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_lg()
                            .font_semibold()
                            .child("RDP 共享内存帧画布探针 (1280×720 @ 30fps)"),
                    )
                    .child(div().flex_1())
                    .child(badge_pill(
                        format!(
                            "帧序号 #{} · 接收 {:.0} fps · {}×{}",
                            m.shm_frame_seq, m.shm_fps, m.shm_dimensions.0, m.shm_dimensions.1
                        ),
                        rgb(0x0F766E),
                    ))
                    .child(
                        Button::new("pause-rdp")
                            .primary()
                            .small()
                            .label(if paused { "恢复帧流" } else { "暂停帧流" })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.engine.toggle_canvas_paused();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div().text_xs().text_color(muted).child(
                    "数据路径：mod-demo 写入双缓冲 Shared Memory -> 32B FrameReady -> GPU RenderImage（含显存旧帧 drop_image 回收）",
                ),
            )
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .border_1()
                    .border_color(border)
                    .rounded_md()
                    .bg(rgb(0x0F172A))
                    .overflow_hidden()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(if let Some(render_img) = &self.current_render_image {
                        img(render_img.clone())
                            .object_fit(ObjectFit::Contain)
                            .size_full()
                            .into_any_element()
                    } else {
                        div()
                            .text_sm()
                            .text_color(muted)
                            .child("正在等待 mod-demo 推送首帧 Shared Memory 画面...")
                            .into_any_element()
                    }),
            )
            .into_any_element()
    }

    fn render_terminal_tab(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let border = theme.border;
        let lines = Arc::new(self.engine.pty_lines_snapshot());
        let len = lines.len();

        let list = uniform_list(
            "pty-log-list",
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
                            .id(("pty-line", i))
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
            .p_4()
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
                            .child("PTY 二进制流 & 信用背压探针 (Highlight Sets 预览)"),
                    )
                    .child(badge_pill(
                        format!(
                            "累计 {:.1} KiB · {} 行",
                            m.pty_bytes_received as f64 / 1024.0,
                            len
                        ),
                        rgb(0x334155),
                    )),
            )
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

    fn render_ime_tab(&self, cx: &mut Context<Self>) -> AnyElement {
        let muted = cx.theme().muted_foreground;
        let char_count = self.ime_multi_input.read(cx).value().chars().count();

        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(
                div()
                    .text_lg()
                    .font_semibold()
                    .child("Windows / macOS 中文排版 & IME 专项实测（一票否决项）"),
            )
            .child(div().text_xs().text_color(muted).child(
                "请直接用本机中文输入法在下方单行与多行编辑器中打字，检验候选框跟随、中英混排、退格和复制粘贴。",
            ))
            .child(div().text_xs().child("1. 单行输入测试（模拟搜索栏 / 表单）："))
            .child(Input::new(&self.ime_single_input).cleanable(true))
            .child(div().text_xs().child(format!(
                "2. 多行编辑测试（模拟 Markdown / SQL / Compose Bar · 当前 {char_count} 字符）："
            )))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .child(Input::new(&self.ime_multi_input).h_full()),
            )
            .into_any_element()
    }
}

impl Render for GpuiPocApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let now = Instant::now();
        let dt = now.duration_since(self.last_paint).as_secs_f32();
        self.last_paint = now;
        if dt > 0.0001 {
            self.ui_fps = if self.ui_fps == 0.0 {
                (1.0 / dt).min(120.0)
            } else {
                self.ui_fps * 0.9 + 0.1 * (1.0 / dt).min(120.0)
            };
        }

        // Sync back edits made in Pop-out window
        let shared_now = self.shared_note.get();
        if self.ime_multi_input.read(cx).value().as_ref() != shared_now.as_str() {
            self.ime_multi_input.update(cx, |ta, cx| {
                ta.set_value(shared_now, window, cx);
            });
        }

        let metrics = self.engine.metrics();
        self.refresh_search_if_needed(metrics.catalog_count);
        self.refresh_gpu_frame_if_needed(window);

        let stage = match self.active_tab {
            WorkspaceTab::Launcher => self.render_launcher_tab(&metrics, cx),
            WorkspaceTab::DataGrid => self.render_datagrid_tab(&metrics, cx),
            WorkspaceTab::RdpCanvas => self.render_rdp_tab(&metrics, cx),
            WorkspaceTab::Terminal => self.render_terminal_tab(&metrics, cx),
            WorkspaceTab::ImeEditor => self.render_ime_tab(cx),
        };

        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_hud(&metrics, cx))
            .child(
                div().flex_1().w_full().overflow_hidden().child(
                    h_resizable("atelier-poc-split")
                        .child(
                            resizable_panel()
                                .size(px(230.0))
                                .size_range(px(180.0)..px(340.0))
                                .child(self.render_sidebar(&metrics, cx)),
                        )
                        .child(resizable_panel().child(stage)),
                ),
            )
    }
}

/// Independent Pop-out OS Window verifying real multi-window shared state + live SHM rendering.
struct PopoutWindowView {
    engine: HostEngine,
    shared_note: SharedNoteText,
    note_input: Entity<InputState>,
    _sub: Subscription,
    cached_frame_seq: u64,
    current_render_image: Option<Arc<RenderImage>>,
    pending_drop_image: Option<Arc<RenderImage>>,
}

impl PopoutWindowView {
    fn new(
        engine: HostEngine,
        wake_notify: Arc<Notify>,
        shared_note: SharedNoteText,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial = shared_note.get();
        let note_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(initial)
        });

        let shared_for_sub = shared_note.clone();
        let wake_for_sub = wake_notify.clone();
        let sub = cx.subscribe(&note_input, move |_this, ta, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                shared_for_sub.set(ta.read(cx).value().to_string());
                wake_for_sub.notify_waiters();
            }
        });

        cx.spawn(async move |this, cx| {
            loop {
                wake_notify.notified().await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            engine,
            shared_note,
            note_input,
            _sub: sub,
            cached_frame_seq: 0,
            current_render_image: None,
            pending_drop_image: None,
        }
    }
}

impl Render for PopoutWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(old) = self.pending_drop_image.take() {
            let _ = window.drop_image(old);
        }
        if let Some(frame) = self.engine.latest_shm_frame()
            && frame.seq != self.cached_frame_seq
            && let Some(img_obj) = rgba_to_gpui_render_image(frame.width, frame.height, &frame.rgba)
        {
            self.pending_drop_image = self.current_render_image.replace(img_obj);
            self.cached_frame_seq = frame.seq;
        }

        let shared_now = self.shared_note.get();
        if self.note_input.read(cx).value().as_ref() != shared_now.as_str() {
            self.note_input.update(cx, |ta, cx| {
                ta.set_value(shared_now, window, cx);
            });
        }

        let m = self.engine.metrics();
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;

        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_base()
                            .font_semibold()
                            .child("独立弹出窗口 (Pop-out 多窗同步实测)"),
                    )
                    .child(badge_pill(
                        format!("SHM #{} ({:.0} fps)", m.shm_frame_seq, m.shm_fps),
                        rgb(0x0F766E),
                    )),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child("编辑下方文本会实时同步到主窗口「中文 IME & 编辑」面板："),
            )
            .child(
                div()
                    .h(px(160.0))
                    .w_full()
                    .child(Input::new(&self.note_input).h_full()),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child("同步预览 30fps Shared Memory 实时帧流："),
            )
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .border_1()
                    .border_color(border)
                    .rounded_md()
                    .bg(rgb(0x0F172A))
                    .overflow_hidden()
                    .child(if let Some(render_img) = &self.current_render_image {
                        img(render_img.clone())
                            .object_fit(ObjectFit::Contain)
                            .size_full()
                            .into_any_element()
                    } else {
                        div()
                            .p_4()
                            .text_xs()
                            .text_color(muted)
                            .child("等待帧流...")
                            .into_any_element()
                    }),
            )
    }
}

fn badge_pill(label: impl Into<SharedString>, bg_color: Rgba) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.0))
        .rounded_sm()
        .bg(bg_color)
        .text_xs()
        .text_color(rgb(0xF8FAFC))
        .child(label.into())
}

/// Converts RGBA8 pixels from `ShmFrameBuffer` into GPUI's BGRA8 `RenderImage`.
fn rgba_to_gpui_render_image(width: u32, height: u32, rgba: &[u8]) -> Option<Arc<RenderImage>> {
    let mut bgra = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    let img_buf = RgbaImage::from_raw(width, height, bgra)?;
    let frame = Frame::new(img_buf);
    Some(Arc::new(RenderImage::new(smallvec![frame])))
}

fn main() {
    let engine = HostEngine::start();
    let wake_notify = Arc::new(Notify::new());
    let wake_for_cb = wake_notify.clone();
    engine.set_wake_callback(Arc::new(move || {
        wake_for_cb.notify_waiters();
    }));

    let shared_note = SharedNoteText::new(concat!(
        "# Nginx 502 线上排查手册 (中文 IME / 排版实测)\n\n",
        "1. 在此处切换 **微软拼音 / 搜狗 / macOS 简体拼音** 输入中文，观察：\n",
        "   - 候选词弹窗是否精准跟随光标位置\n",
        "   - 连续退格、选区复制粘贴、撤回是否自然\n",
        "   - 中英文混排与等宽代码对齐是否清晰\n\n",
        "```bash atelier:ssh name=\"查看 Nginx 错误日志\"\n",
        "tail -n 100 /var/log/nginx/error.log | grep -i 502\n",
        "```\n\n",
        "> 同步验证：点击顶栏「弹出独立窗口」，在副窗口修改这段文字，观察主窗口实时同步。\n",
    ));

    let engine_run = engine.clone();
    Application::new()
        .with_assets(gpui_component_assets::Assets)
        .run(move |cx| {
            gpui_component::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1220.0), px(780.0)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Atelier Phase 0 — GPUI 0.2.2 对比原型".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let e = engine_run.clone();
            let w = wake_notify.clone();
            let s = shared_note.clone();
            cx.open_window(options, move |window, cx| {
                let view = cx.new(|cx| GpuiPocApp::new(e, w, s, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            })
            .expect("Failed to open GPUI PoC window");
        });

    engine.shutdown();
}
