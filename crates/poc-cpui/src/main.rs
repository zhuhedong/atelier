//! Phase 0 PoC — CPUI (0.1.3, CPU Softbuffer Immediate-Mode) Workbench Shell.
//!
//! Driven by the exact same `atelier-host-core::HostEngine` + `mod-demo` Sidecar as `poc-gpui`,
//! testing all 6 Phase-0 evaluation probes side-by-side:
//! 1. Global launcher fuzzy search over 10,000 items (with latency telemetry)
//! 2. Draggable split-pane workspace + pop-out independent native OS window with live sync
//! 3. 50,000 × 20 virtualized DB table backed by lazy Sidecar IPC paging
//! 4. 1280×720 @ 30 FPS Shared Memory RGBA8 framebuffer stream (RDP probe)
//! 5. High-frequency PTY log stream with credit-based flow control + keyword highlighting
//! 6. CJK / Chinese IME single-line & multi-line editing + HiDPI verification

use atelier_host_core::{HostEngine, HostMetricsSnapshot, SearchHit, WorkspaceTab};
use atelier_protocol::{CatalogKind, EnvironmentLevel};
use cpui::{
    Align, App, Appearance, Bitmap, Color, IconName, Locale, Options, Sizing, Theme, Tone, Ui,
    Window,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

const POPOUT_WINDOW: &str = "atelier-cpui-popout";

struct CpuiPocApp {
    engine: HostEngine,
    waker_wired: bool,
    active_tab: WorkspaceTab,
    sidebar_w: f32,
    dark_mode: bool,

    // Probe 1: 10,000-item launcher search
    search_query: String,
    last_query: String,
    last_catalog_len: usize,
    cached_hits: Vec<SearchHit>,
    last_search_dur: Duration,
    selected_hit_id: Option<String>,
    action_feedback: String,

    // Probe 3: SHM RDP bitmap cache
    cached_bitmap_seq: u64,
    cached_bitmap: Option<Bitmap>,

    // Probe 5: Chinese IME & multi-line editing (also synced with Pop-out window!)
    ime_single: String,
    ime_body: String,

    // UI FPS rolling estimate
    last_paint: Instant,
    ui_fps: f32,
}

impl CpuiPocApp {
    fn new(engine: HostEngine) -> Self {
        Self {
            engine,
            waker_wired: false,
            active_tab: WorkspaceTab::Launcher,
            sidebar_w: 224.0,
            dark_mode: true,
            search_query: String::new(),
            last_query: String::from("\u{0}"),
            last_catalog_len: 0,
            cached_hits: Vec::new(),
            last_search_dur: Duration::ZERO,
            selected_hit_id: None,
            action_feedback: "提示：输入 /nginx、@ugate、#postgres 体验 10,000 条毫秒级前缀过滤".into(),
            cached_bitmap_seq: 0,
            cached_bitmap: None,
            ime_single: "测试中文输入法候选框跟随 · Atelier".into(),
            ime_body: concat!(
                "# Nginx 502 线上排查手册 (中文 IME / 排版实测)\n\n",
                "1. 在此处切换 **微软拼音 / 搜狗 / macOS 简体拼音** 输入中文，观察：\n",
                "   - 候选词弹窗是否精准跟随光标位置\n",
                "   - 连续退格、选区复制粘贴、撤回是否自然\n",
                "   - 中英文混排与等宽代码对齐是否清晰\n\n",
                "```bash atelier:ssh name=\"查看 Nginx 错误日志\"\n",
                "tail -n 100 /var/log/nginx/error.log | grep -i 502\n",
                "```\n\n",
                "> 同步验证：点击顶栏「弹出独立窗口」，在副窗口修改这段文字，观察主窗口实时同步。\n",
            )
            .into(),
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

    fn refresh_bitmap_if_needed(&mut self) {
        if let Some(frame) = self.engine.latest_shm_frame()
            && frame.seq != self.cached_bitmap_seq
            && let Some(bmp) = Bitmap::from_rgba(frame.width, frame.height, frame.rgba)
        {
            self.cached_bitmap_seq = frame.seq;
            self.cached_bitmap = Some(bmp);
        }
    }

    fn hline(ui: &mut Ui<'_>) {
        let border = ui.theme().border;
        ui.row().w_fill().h(1).bg(border).children(|_| {});
    }

    fn render_main_window(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        self.refresh_search_if_needed(m.catalog_count);
        self.refresh_bitmap_if_needed();

        ui.column().fill().children(|ui| {
            self.render_hud(ui, m);
            Self::hline(ui);

            let mut sidebar_w = self.sidebar_w;
            ui.resizable(&mut sidebar_w)
                .min(180)
                .max(320)
                .first(|ui| self.render_sidebar(ui, m))
                .second(|ui| self.render_stage(ui, m));
            self.sidebar_w = sidebar_w;
        });
    }

    fn render_hud(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        let t = ui.theme();
        ui.row()
            .w_fill()
            .px(14)
            .py(10)
            .gap(10)
            .items_center()
            .bg(t.surface)
            .children(|ui| {
                ui.heading("Atelier · CPUI PoC");
                ui.badge("CPUI 0.1.3 · CPU").tone(Tone::Accent);
                ui.badge(format_args!("RSS {:.1} MB", m.host_rss_mb));
                ui.badge(format_args!("UI {:.0} fps", self.ui_fps));
                ui.badge(format_args!("SHM {:.0} fps", m.shm_fps));
                ui.badge(format_args!("IPC {:.2} ms", m.ipc_rtt_us as f64 / 1000.0));
                ui.spacer();

                let pop_open = ui.is_window_open(Window::named(POPOUT_WINDOW));
                let pop_label = if pop_open {
                    "聚焦独立窗口"
                } else {
                    "弹出独立窗口"
                };
                if ui
                    .button(pop_label)
                    .icon(IconName::ExternalLink)
                    .small()
                    .primary()
                    .clicked()
                {
                    let opts = Options::new("Atelier · CPUI 独立弹出窗口 (状态实时同步)")
                        .size(720, 560)
                        .min_size(480, 360);
                    ui.open_window(Window::named(POPOUT_WINDOW), opts);
                }

                let theme_label = if self.dark_mode { "浅色" } else { "深色" };
                if ui.button(theme_label).small().outline().clicked() {
                    self.dark_mode = !self.dark_mode;
                    ui.set_appearance(if self.dark_mode {
                        Appearance::Dark
                    } else {
                        Appearance::Light
                    });
                }
            });
    }

    fn render_sidebar(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        let t = ui.theme();
        ui.column()
            .fill()
            .p(12)
            .gap(8)
            .bg(t.surface)
            .children(|ui| {
                ui.text("Phase 0 六项实测探针").muted().text_sm();
                for &(tab, label) in WorkspaceTab::ALL {
                    let active = self.active_tab == tab;
                    let btn = if active {
                        ui.button(label).w_fill().primary()
                    } else {
                        ui.button(label).w_fill().ghost()
                    };
                    if btn.clicked() {
                        self.active_tab = tab;
                    }
                }

                Self::hline(ui);
                ui.text("快捷前缀检索").muted().text_sm();
                for (label, q) in [
                    ("/nginx 502 (知识)", "/nginx 502"),
                    ("@ugate prod (4A SSH)", "@ugate prod"),
                    ("#postgres trade (DB)", "#postgres trade"),
                    ("清空筛选", ""),
                ] {
                    if ui.button(label).w_fill().small().outline().clicked() {
                        self.active_tab = WorkspaceTab::Launcher;
                        self.search_query = q.to_owned();
                    }
                }

                ui.spacer();
                ui.card().p(10).gap(4).children(|ui| {
                    ui.text("Sidecar 连接状态").text_sm().muted();
                    ui.text(m.mode.label()).text_sm();
                    ui.text(format_args!(
                        "目录: {} 条 · 缓存页: {}",
                        m.catalog_count, m.db_cached_pages
                    ))
                    .text_sm()
                    .muted();
                    ui.text(format_args!(
                        "PTY 流: {:.1} KiB ({} 行)",
                        m.pty_bytes_received as f64 / 1024.0,
                        m.pty_lines_count
                    ))
                    .text_sm()
                    .muted();
                });
            });
    }

    fn render_stage(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        match self.active_tab {
            WorkspaceTab::Launcher => self.render_launcher_tab(ui, m),
            WorkspaceTab::DataGrid => self.render_datagrid_tab(ui, m),
            WorkspaceTab::RdpCanvas => self.render_rdp_tab(ui, m),
            WorkspaceTab::Terminal => self.render_terminal_tab(ui, m),
            WorkspaceTab::ImeEditor => self.render_ime_tab(ui),
        }
    }

    fn render_launcher_tab(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        let t = ui.theme();
        ui.column().fill().p(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.title("总启动台 · Stage-1 毫秒级检索");
                ui.spacer();
                ui.badge(format_args!(
                    "耗时 {:.2} ms · 命中 {} / {}",
                    self.last_search_dur.as_secs_f64() * 1000.0,
                    self.cached_hits.len(),
                    m.catalog_count
                ))
                .tone(Tone::Success);
            });

            ui.text_input(&mut self.search_query)
                .placeholder("输入关键词或前缀搜索：/ 知识  @ SSH/RDP  # 数据库  > 应用")
                .clearable();

            ui.text(&self.action_feedback).text_sm().muted();

            let stripe = t.background.mix(t.foreground, 0.03);
            let selected_bg = t.background.mix(t.accent, 0.22);
            let hits = &self.cached_hits;
            let selected_id = self.selected_hit_id.as_deref();
            let mut clicked_hit: Option<(String, String, CatalogKind)> = None;

            ui.list(hits.len()).row_height(46).fill().show(|ui, i| {
                let hit = &hits[i];
                let is_sel = selected_id == Some(hit.entry.id.as_str());
                let bg = if is_sel {
                    selected_bg
                } else if i % 2 == 1 {
                    stripe
                } else {
                    t.background
                };
                ui.row()
                    .fill()
                    .px(12)
                    .gap(10)
                    .items_center()
                    .bg(bg)
                    .children(|ui| {
                        let tone = match hit.entry.env {
                            EnvironmentLevel::Prod => Tone::Danger,
                            EnvironmentLevel::Staging => Tone::Warning,
                            EnvironmentLevel::Dev => Tone::Accent,
                        };
                        ui.badge(hit.entry.kind.badge()).tone(tone);
                        ui.column().fill().gap(2).children(|ui| {
                            ui.text(&hit.entry.title).truncate();
                            ui.text(&hit.entry.subtitle).text_sm().muted().truncate();
                        });
                        if ui.button("打开").small().ghost().clicked() {
                            clicked_hit = Some((
                                hit.entry.id.clone(),
                                hit.entry.title.clone(),
                                hit.entry.kind,
                            ));
                        }
                    });
            });

            if let Some((id, title, kind)) = clicked_hit {
                self.selected_hit_id = Some(id);
                self.action_feedback = format!("已触发跨模块动作 -> [{:?}] {title}", kind);
                match kind {
                    CatalogKind::Database => self.active_tab = WorkspaceTab::DataGrid,
                    CatalogKind::RdpHost => self.active_tab = WorkspaceTab::RdpCanvas,
                    CatalogKind::SshHost => self.active_tab = WorkspaceTab::Terminal,
                    CatalogKind::Knowledge | CatalogKind::Runbook => {
                        self.active_tab = WorkspaceTab::ImeEditor;
                    }
                    _ => {}
                }
            }
        });
    }

    fn render_datagrid_tab(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        let t = ui.theme();
        let cols = self.engine.db_columns();
        let total = self.engine.db_total_rows() as usize;

        ui.column().fill().p(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.title("虚拟大表探针 (50,000 行 × 20 列 · Sidecar 懒分页)");
                ui.spacer();
                ui.badge(format_args!(
                    "总行: {} · 已缓存页: {} (每页 200 行)",
                    m.db_total_rows, m.db_cached_pages
                ));
            });

            let visible_cols = [0usize, 1, 3, 4, 5, 6, 7, 9, 10, 19];
            let col_widths = [58.0, 150.0, 62.0, 62.0, 96.0, 76.0, 86.0, 66.0, 92.0, 220.0];

            ui.row()
                .w_fill()
                .px(10)
                .py(6)
                .gap(8)
                .bg(t.surface)
                .children(|ui| {
                    for (&ci, &w) in visible_cols.iter().zip(&col_widths) {
                        let name = cols.get(ci).map(String::as_str).unwrap_or("-");
                        ui.text(name).text_sm().muted().w(w).truncate();
                    }
                });

            let stripe = t.background.mix(t.foreground, 0.035);
            let engine = &self.engine;
            ui.list(total).row_height(28).fill().show(|ui, row_idx| {
                let bg = if row_idx % 2 == 1 {
                    stripe
                } else {
                    t.background
                };
                let row = engine.get_db_row(row_idx as u64);
                ui.row()
                    .fill()
                    .px(10)
                    .gap(8)
                    .items_center()
                    .bg(bg)
                    .children(|ui| match row {
                        Some(cells) => {
                            for (&ci, &w) in visible_cols.iter().zip(&col_widths) {
                                let val = cells.get(ci).map(String::as_str).unwrap_or("");
                                if ci == 0 {
                                    ui.text(val).text_sm().muted().w(w).text_align(Align::End);
                                } else {
                                    ui.text(val).text_sm().w(w).truncate();
                                }
                            }
                        }
                        None => {
                            ui.text(format_args!(
                                "行 #{} 正在通过 IPC 向 mod-demo 拉取分页...",
                                row_idx + 1
                            ))
                            .text_sm()
                            .muted();
                        }
                    });
            });
        });
    }

    fn render_rdp_tab(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        ui.column().fill().p(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.title("RDP 共享内存帧画布探针 (1280×720 @ 30fps)");
                ui.spacer();
                ui.badge(format_args!(
                    "帧序号 #{} · 接收 {:.0} fps · {}×{}",
                    m.shm_frame_seq, m.shm_fps, m.shm_dimensions.0, m.shm_dimensions.1
                ))
                .tone(Tone::Accent);
                let label = if m.canvas_paused { "恢复帧流" } else { "暂停帧流" };
                if ui.button(label).small().primary().clicked() {
                    self.engine.toggle_canvas_paused();
                }
            });

            ui.text(
                "数据路径：mod-demo 写入双缓冲 Shared Memory -> 发送 32B FrameReady -> 主壳零拷贝读取并绘制",
            )
            .text_sm()
            .muted();

            if let Some(bmp) = &self.cached_bitmap {
                ui.image(bmp).size(Sizing::FILL, Sizing::FILL);
            } else {
                ui.text("正在等待 mod-demo 推送首帧 Shared Memory 画面...")
                    .muted();
            }
        });
    }

    fn render_terminal_tab(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        let lines = self.engine.pty_lines_snapshot();
        let t = ui.theme();
        ui.column().fill().p(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.title("PTY 二进制流 & 信用背压探针 (Highlight Sets 预览)");
                ui.spacer();
                ui.badge(format_args!(
                    "累计 {:.1} KiB · {} 行",
                    m.pty_bytes_received as f64 / 1024.0,
                    lines.len()
                ));
            });

            ui.list(lines.len()).row_height(24).fill().show(|ui, i| {
                let line = &lines[i];
                let color = if line.contains("[ERROR]") {
                    Color::hex(0xF87171)
                } else if line.contains("[WARN]") {
                    Color::hex(0xFBBF24)
                } else {
                    t.foreground
                };
                ui.row()
                    .fill()
                    .px(10)
                    .items_center()
                    .bg(Color::hex(0x0B1120))
                    .children(|ui| {
                        ui.text(line).text_sm().mono().text_color(color).truncate();
                    });
            });
        });
    }

    fn render_ime_tab(&mut self, ui: &mut Ui<'_>) {
        ui.column().fill().p(16).gap(12).children(|ui| {
            ui.title("Windows / macOS 中文排版 & IME 专项实测（一票否决项）");
            ui.text("请直接用本机中文输入法在下方单行与多行编辑器中打字，检验候选框跟随、中英混排、退格和复制粘贴。")
                .text_sm()
                .muted();

            ui.text("1. 单行输入测试（模拟搜索栏 / 表单）：").text_sm();
            ui.text_input(&mut self.ime_single)
                .placeholder("在此输入中文测试 IME 候选框定位...");

            ui.text(format_args!(
                "2. 多行编辑测试（模拟 Markdown / SQL / Compose Bar · 当前 {} 字符）：",
                self.ime_body.chars().count()
            ))
            .text_sm();
            ui.textarea(&mut self.ime_body)
                .multiline(16)
                .placeholder("在此输入多行中文与代码...");
        });
    }

    fn render_popout_window(&mut self, ui: &mut Ui<'_>, m: &HostMetricsSnapshot) {
        self.refresh_bitmap_if_needed();
        ui.column().fill().p(16).gap(10).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.heading("独立弹出窗口 (Pop-out 多窗同步实测)");
                ui.spacer();
                ui.badge(format_args!("SHM #{} ({:.0} fps)", m.shm_frame_seq, m.shm_fps));
                if ui.button("关闭此窗").small().outline().clicked() {
                    ui.close_window();
                }
            });
            ui.text("本窗口与主窗口共享同一份状态与 Sidecar 连接——编辑下方文字将在主窗口实时同步：")
                .text_sm()
                .muted();
            ui.textarea(&mut self.ime_body).multiline(6);
            Self::hline(ui);
            ui.text("同步预览 30fps Shared Memory 实时帧流：").text_sm().muted();
            if let Some(bmp) = &self.cached_bitmap {
                ui.image(bmp).size(Sizing::FILL, 260);
            }
        });
    }
}

impl App for CpuiPocApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        if !self.waker_wired {
            self.waker_wired = true;
            ui.set_themes(Theme::light(), Theme::dark());
            ui.set_appearance(Appearance::Dark);
            let waker = ui.waker();
            self.engine.set_wake_callback(Arc::new(move || {
                waker.wake();
            }));
        }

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

        let metrics = self.engine.metrics();
        if ui.window() == Window::named(POPOUT_WINDOW) {
            self.render_popout_window(ui, &metrics);
        } else {
            self.render_main_window(ui, &metrics);
        }
    }
}

fn main() -> Result<(), cpui::Error> {
    let engine = HostEngine::start();
    let app = CpuiPocApp::new(engine.clone());
    let options = Options::new("Atelier Phase 0 — CPUI 对比原型")
        .size(1220, 780)
        .min_size(860, 560)
        .locale(Locale::zh_cn());
    let res = cpui::run(options, app);
    engine.shutdown();
    res
}
