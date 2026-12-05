use crate::app::AtelierApp;
use crate::views;
use atelier_ipc::ShmFrameBuffer;
use atelier_protocol::EnvironmentLevel;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputState};
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use image::{Frame, RgbaImage};
use mod_rdp::{
    ClipboardPolicy, HostKeyModifiers, KeyAction, LiveIronRdpSession, RdpAsset, RdpAssetStore,
    RdpDialTarget, RdpDisplayMode, RdpFramebufferPublisher, RdpInputEvent, RdpKeymapConfig,
    RdpMouseButton, RdpQualityPreset, RdpdrFolderPolicy, ctrl_alt_del_sequence,
    logical_key_to_scancode, parse_rdp_file, parse_rdp_uri, prepare_native_launch,
    preview_fastpath_event_count, spawn_native_client, swizzle_rgba_to_bgra_in_place,
    translate_chord, win_key_sequence,
};
use smallvec::smallvec;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, watch};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct RdpFrameTelemetry {
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub dirty_rect_count: usize,
    pub mode_label: String,
    pub status_text: String,
    pub server_fingerprint: Option<String>,
    pub shm_path: Option<PathBuf>,
}

impl Default for RdpFrameTelemetry {
    fn default() -> Self {
        Self {
            seq: 0,
            width: 0,
            height: 0,
            dirty_rect_count: 0,
            mode_label: "未连接".into(),
            status_text: "选择左侧 RDP 主机，点击「连接 (IronRDP)」「SHM 帧流预览」或「本机 mstsc 兜底」开始测试".into(),
            server_fingerprint: None,
            shm_path: None,
        }
    }
}

pub struct RdpWorkspaceState {
    pub assets_path: PathBuf,
    pub temp_dir: PathBuf,
    pub store: RdpAssetStore,
    pub selected_host_id: Option<String>,

    // Runtime policies
    pub keymap: RdpKeymapConfig,
    pub clipboard_policy: ClipboardPolicy,
    pub folder_policy: RdpdrFolderPolicy,

    // Inputs for quick connect, 4A portal import, and RDPDR folder grant
    pub host_input: Entity<InputState>,
    pub user_input: Entity<InputState>,
    pub pass_input: Entity<InputState>,
    pub portal_import_input: Entity<InputState>,
    pub rdpdr_dir_input: Entity<InputState>,

    // Active background session control (either IronRDP live or SHM preview)
    pub stop_flag: Option<Arc<AtomicBool>>,
    pub stop_tx: Option<watch::Sender<bool>>,
    pub input_tx: Option<mpsc::UnboundedSender<RdpInputEvent>>,
    pub telemetry: Arc<Mutex<RdpFrameTelemetry>>,

    // Interactive canvas focus & bounds for exact mouse coordinate projection
    pub canvas_focus: FocusHandle,
    pub canvas_bounds: Arc<Mutex<Bounds<Pixels>>>,

    // GPUI VRAM-safe RenderImage cache (always calls `window.drop_image` on replace/disconnect!)
    cached_frame_seq: u64,
    cached_shm_path: Option<PathBuf>,
    shm_reader: Option<ShmFrameBuffer>,
    scratch_rgba: Vec<u8>,
    pub current_render_image: Option<Arc<RenderImage>>,
    pending_drop_images: Vec<Arc<RenderImage>>,

    pub feedback: String,
}

impl RdpWorkspaceState {
    pub fn new(
        data_dir: &std::path::Path,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let assets_path = data_dir.join("rdp_assets.toml");
        let temp_dir = data_dir.join("cache").join("rdp-runtime");
        let store = RdpAssetStore::load_or_starter(&assets_path)
            .unwrap_or_else(|_| RdpAssetStore::starter_assets());
        let selected_host_id = store.hosts.first().map(|h| h.id.clone());

        let (def_host, def_user) = store
            .hosts
            .first()
            .map(|h| (format!("{}:{}", h.hostname, h.port), h.display_user()))
            .unwrap_or_else(|| ("127.0.0.1:3389".into(), "Administrator".into()));

        let host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(def_host)
                .placeholder("主机地址:端口（如 192.168.1.10:3389）")
        });
        let user_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(def_user)
                .placeholder("账号（支持 DOMAIN\\user）")
        });
        let pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("RDP 登录密码（仅内存 Zeroizing 使用，绝不落盘）")
        });
        let portal_import_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("粘贴 4A 导出的 rdp://... 链接或 full address:s:... 文本")
        });
        let rdpdr_dir_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("授权单个交换文件夹路径（默认关闭，拒绝 C:\\ 整盘）")
        });

        Self {
            assets_path,
            temp_dir,
            store,
            selected_host_id,
            keymap: RdpKeymapConfig::default(),
            clipboard_policy: ClipboardPolicy::default(),
            folder_policy: RdpdrFolderPolicy::disabled(),
            host_input,
            user_input,
            pass_input,
            portal_import_input,
            rdpdr_dir_input,
            stop_flag: None,
            stop_tx: None,
            input_tx: None,
            telemetry: Arc::new(Mutex::new(RdpFrameTelemetry::default())),
            canvas_focus: cx.focus_handle(),
            canvas_bounds: Arc::new(Mutex::new(Bounds::default())),
            cached_frame_seq: 0,
            cached_shm_path: None,
            shm_reader: None,
            scratch_rgba: Vec::new(),
            current_render_image: None,
            pending_drop_images: Vec::new(),
            feedback: "就绪：可输入真实 Windows IP/账号密码用纯 Rust IronRDP 直连，或点击「SHM 预览帧流」/「本机 mstsc」测试".into(),
        }
    }

    pub fn selected_asset(&self) -> Option<&RdpAsset> {
        let id = self.selected_host_id.as_deref()?;
        self.store.hosts.iter().find(|h| h.id == id)
    }

    pub fn selected_asset_mut(&mut self) -> Option<&mut RdpAsset> {
        let id = self.selected_host_id.clone()?;
        self.store.hosts.iter_mut().find(|h| h.id == id)
    }

    pub fn select_host(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let switched = self.selected_host_id.as_deref() != Some(host_id);
        if switched {
            // Stop any running/stale session & clear previous host's canvas image immediately!
            self.stop_active_session();
        }
        self.selected_host_id = Some(host_id.to_string());
        if let Some(h) = self.selected_asset().cloned() {
            let hp = format!("{}:{}", h.hostname, h.port);
            let usr = h.display_user();
            self.host_input
                .update(cx, |inp, cx| inp.set_value(hp.clone(), window, cx));
            self.user_input
                .update(cx, |inp, cx| inp.set_value(usr.clone(), window, cx));
            self.clipboard_policy.enabled = h.enable_clipboard;
            if let Ok(mut t) = self.telemetry.lock() {
                t.mode_label = "未连接".into();
                t.status_text = format!(
                    "已切换到 {} ({hp} · 账号 {usr})，输入密码后点「IronRDP 直连」或「SHM 预览帧流」",
                    h.name
                );
            }
            self.feedback = format!("已切换 RDP 主机：{} ({hp})", h.name);
        }
    }

    pub fn stop_active_session(&mut self) {
        if let Some(flag) = self.stop_flag.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        self.input_tx = None;

        // Immediately release current GPU frame (queued for `window.drop_image`) & close SHM reader
        if let Some(old_img) = self.current_render_image.take() {
            self.pending_drop_images.push(old_img);
        }
        self.shm_reader = None;
        self.cached_shm_path = None;
        self.cached_frame_seq = 0;

        if let Ok(mut t) = self.telemetry.lock() {
            t.mode_label = "已断开".into();
            t.seq = 0;
            t.width = 0;
            t.height = 0;
            t.dirty_rect_count = 0;
            t.server_fingerprint = None;
            t.shm_path = None;
            t.status_text = "会话已断开，画布与 Shared Memory 缓冲已清空".into();
        }
    }

    /// Build an ephemeral `RdpAsset` reflecting current host/user input boxes + selected profile.
    fn build_effective_asset(&self, cx: &Context<AtelierApp>) -> RdpAsset {
        let raw_hp = self.host_input.read(cx).value().trim().to_string();
        let raw_user = self.user_input.read(cx).value().trim().to_string();

        let (hostname, port) = if let Some((h, p)) = raw_hp.rsplit_once(':')
            && let Ok(parsed_p) = p.parse::<u16>()
        {
            (h.to_string(), parsed_p)
        } else {
            (raw_hp, 3389)
        };

        let (domain, username) = if let Some((d, u)) = raw_user.split_once('\\') {
            (Some(d.to_string()), u.to_string())
        } else {
            (None, raw_user)
        };

        let mut base = self.selected_asset().cloned().unwrap_or_else(|| {
            RdpAssetStore::starter_assets()
                .hosts
                .into_iter()
                .next()
                .expect("starter rdp host")
        });
        if !hostname.is_empty() {
            base.hostname = hostname;
            base.port = port;
        }
        if !username.is_empty() {
            base.domain = domain;
            base.username = username;
        }
        base.enable_clipboard = self.clipboard_policy.enabled;
        base
    }

    /// Save current host/user input as a new entry in `rdp_assets.toml`.
    pub fn save_current_as_host(&mut self, cx: &Context<AtelierApp>) {
        let mut asset = self.build_effective_asset(cx);
        if asset.hostname.trim().is_empty() {
            self.feedback = "请输入主机地址后再保存".into();
            return;
        }
        asset.id = format!("rdp_custom_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        asset.name = format!("自定义 Windows ({}:{})", asset.hostname, asset.port);
        asset.group = "custom/windows".into();
        asset.env = "dev".into();
        let id = asset.id.clone();
        self.store.hosts.push(asset);
        let _ = self.store.save(&self.assets_path);
        self.selected_host_id = Some(id);
        self.feedback = format!("已保存 RDP 资产至 {}", self.assets_path.display());
    }

    /// Import a 4A / UGate `.rdp` file body or `rdp://` URI.
    pub fn import_portal_target(
        &mut self,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let raw = self.portal_import_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.feedback = "请先粘贴 rdp:// 链接或 .rdp 文件内容".into();
            return;
        }
        let parsed = if raw.to_ascii_lowercase().contains("rdp://") {
            parse_rdp_uri(&raw)
        } else {
            parse_rdp_file(&raw)
        };
        match parsed {
            Ok(target) => {
                let id = format!("rdp_4a_{}", &uuid::Uuid::new_v4().to_string()[..8]);
                let asset = target.into_asset(id.clone(), "prod");
                let label = format!("{} ({}:{})", asset.name, asset.hostname, asset.port);
                self.store.hosts.insert(0, asset);
                let _ = self.store.save(&self.assets_path);
                self.select_host(&id, window, cx);
                self.portal_import_input
                    .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
                self.feedback = format!(
                    "4A Portal 导入成功：{label}（安全护栏已强制关闭整盘映射 RDPDR）"
                );
            }
            Err(err) => {
                self.feedback = format!("4A .rdp / rdp:// 解析失败：{err}");
            }
        }
    }

    /// Start live SHM 24fps dirty-rect preview backed by real `mod_rdp::RdpFramebufferPublisher` + `ShmFrameBuffer`.
    pub fn start_shm_preview(&mut self, wake: Arc<Notify>, cx: &Context<AtelierApp>) {
        self.stop_active_session();
        let asset = self.build_effective_asset(cx);
        let is_prod = asset.is_prod();
        let fps = asset.quality.target_fps().max(15);
        let shm_path = self
            .temp_dir
            .join(format!("rdp_preview_{}.shm", uuid::Uuid::new_v4()));
        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = Some(stop.clone());
        self.cached_frame_seq = 0;
        self.cached_shm_path = None;
        self.shm_reader = None;

        let telemetry = self.telemetry.clone();
        let host_label = format!("{} ({}:{})", asset.name, asset.hostname, asset.port);

        std::thread::Builder::new()
            .name("atelier-rdp-shm-preview".into())
            .spawn(move || {
                let Ok(mut pub_fb) =
                    RdpFramebufferPublisher::create("rdp-canvas", &shm_path, 960, 540)
                else {
                    if let Ok(mut t) = telemetry.lock() {
                        t.status_text = "创建 Shared Memory 缓冲失败".into();
                    }
                    wake.notify_waiters();
                    return;
                };

                if stop.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(mut t) = telemetry.lock() {
                    t.mode_label = format!("SHM 零拷贝预览 ({fps} FPS)");
                    t.shm_path = Some(shm_path.clone());
                    t.status_text = format!(
                        "正在通过 Shared Memory 双缓冲推流：{host_label}（{}）",
                        if is_prod { "生产红标警戒" } else { "开发/测试桌面" }
                    );
                }

                let mut tick: u32 = 0;
                let frame_sleep = Duration::from_millis((1000 / fps) as u64);
                while !stop.load(Ordering::Relaxed) {
                    pub_fb.render_status_canvas(is_prod, tick);
                    if let Some(sig) = pub_fb.flush()
                        && !stop.load(Ordering::Relaxed)
                        && let Ok(mut t) = telemetry.lock()
                    {
                        t.seq = sig.frame_seq;
                        t.width = sig.width;
                        t.height = sig.height;
                        t.dirty_rect_count = sig.dirty_rects.len();
                    }
                    wake.notify_waiters();
                    tick = tick.wrapping_add(1);
                    std::thread::sleep(frame_sleep);
                }
            })
            .ok();

        self.feedback = format!(
            "已启动 SHM 零拷贝画布测试（{}，自动调用 window.drop_image 防止显存泄漏）",
            asset.quality.label()
        );
    }

    /// Connect to a real remote Windows RDP host using pure-Rust `LiveIronRdpSession`.
    pub fn connect_live_ironrdp(&mut self, wake: Arc<Notify>, cx: &Context<AtelierApp>) {
        self.stop_active_session();
        let asset = self.build_effective_asset(cx);
        let password = Zeroizing::new(self.pass_input.read(cx).value().to_string());
        if asset.hostname.trim().is_empty() {
            self.feedback = "请输入目标 Windows 主机 IP 或域名".into();
            return;
        }
        let shm_path = self
            .temp_dir
            .join(format!("rdp_live_{}.shm", uuid::Uuid::new_v4()));
        let stop = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<RdpInputEvent>();
        self.stop_flag = Some(stop.clone());
        self.stop_tx = Some(stop_tx);
        self.input_tx = Some(input_tx);
        self.cached_frame_seq = 0;
        self.cached_shm_path = None;
        self.shm_reader = None;

        let telemetry = self.telemetry.clone();
        let target = RdpDialTarget::direct(&asset);
        let (req_w, req_h) = match asset.display_mode {
            RdpDisplayMode::FixedScale { width, height } => (width, height),
            RdpDisplayMode::DynamicResize => (1280, 720),
        };

        if let Ok(mut t) = telemetry.lock() {
            t.mode_label = "IronRDP 握手中...".into();
            t.status_text = format!(
                "正在直连 {}:{} (TLS + CredSSP/NLA, {})...",
                target.tcp_host,
                target.tcp_port,
                asset.display_user()
            );
            t.server_fingerprint = None;
        }
        wake.notify_waiters();

        let target_bg = target.clone();
        std::thread::Builder::new()
            .name("atelier-ironrdp-session".into())
            .spawn(move || {
                let target = target_bg;
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let connect_fut = tokio::select! {
                        _ = stop_rx.changed() => return,
                        res = tokio::time::timeout(
                            Duration::from_secs(12),
                            LiveIronRdpSession::connect(&asset, &target, password, req_w, req_h),
                        ) => res,
                    };
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    match connect_fut {
                        Ok(Ok(mut session)) => {
                            let w = session.desktop_width as u32;
                            let h = session.desktop_height as u32;
                            let fp = session.server_fingerprint_sha256.clone();
                            let Ok(mut publisher) =
                                RdpFramebufferPublisher::create("rdp-live", &shm_path, w, h)
                            else {
                                if let Ok(mut t) = telemetry.lock() {
                                    t.mode_label = "连接失败".into();
                                    t.status_text = "无法初始化 SHM 帧缓冲".into();
                                }
                                wake.notify_waiters();
                                return;
                            };

                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            if let Ok(mut t) = telemetry.lock() {
                                t.mode_label = "IronRDP 已连接".into();
                                t.shm_path = Some(shm_path.clone());
                                t.width = w;
                                t.height = h;
                                t.server_fingerprint = Some(fp.clone());
                                t.status_text = format!(
                                    "已连接 {}:{} ({w}x{h}) · TOFU {fp}",
                                    target.tcp_host, target.tcp_port
                                );
                            }
                            wake.notify_waiters();

                            let mut cur_w = w;
                            let mut cur_h = h;
                            while !stop.load(Ordering::Relaxed) {
                                tokio::select! {
                                    biased;
                                    _ = stop_rx.changed() => {
                                        break;
                                    }
                                    Some(evt) = input_rx.recv() => {
                                        match session.send_input_event(evt, &mut publisher).await {
                                            Ok(Some(sig)) => {
                                                if !stop.load(Ordering::Relaxed)
                                                    && let Ok(mut t) = telemetry.lock()
                                                {
                                                    t.seq = sig.frame_seq;
                                                    t.dirty_rect_count = sig.dirty_rects.len();
                                                }
                                                wake.notify_waiters();
                                            }
                                            Ok(None) => {}
                                            Err(err) => {
                                                if !stop.load(Ordering::Relaxed)
                                                    && let Ok(mut t) = telemetry.lock()
                                                {
                                                    t.status_text = format!("键鼠发送异常：{err}");
                                                }
                                                wake.notify_waiters();
                                            }
                                        }
                                    }
                                    res = session.step_and_publish(&mut publisher) => {
                                        match res {
                                            Ok(Some(sig)) => {
                                                if !stop.load(Ordering::Relaxed)
                                                    && let Ok(mut t) = telemetry.lock()
                                                {
                                                    t.seq = sig.frame_seq;
                                                    t.width = sig.width;
                                                    t.height = sig.height;
                                                    t.dirty_rect_count = sig.dirty_rects.len();
                                                }
                                                wake.notify_waiters();
                                            }
                                            Ok(None) => {
                                                // If DeactivateAll resized the remote desktop, recreate SHM buffer
                                                let sw = session.desktop_width as u32;
                                                let sh = session.desktop_height as u32;
                                                if (sw != cur_w || sh != cur_h) && sw > 0 && sh > 0 {
                                                    let new_shm = shm_path.with_file_name(format!(
                                                        "rdp_live_{}x{}_{}.shm",
                                                        sw,
                                                        sh,
                                                        uuid::Uuid::new_v4()
                                                    ));
                                                    if let Ok(new_pub) = RdpFramebufferPublisher::create("rdp-live", &new_shm, sw, sh) {
                                                        publisher = new_pub;
                                                        cur_w = sw;
                                                        cur_h = sh;
                                                        if !stop.load(Ordering::Relaxed)
                                                            && let Ok(mut t) = telemetry.lock()
                                                        {
                                                            t.shm_path = Some(new_shm);
                                                            t.width = sw;
                                                            t.height = sh;
                                                        }
                                                        wake.notify_waiters();
                                                    }
                                                }
                                            }
                                            Err(err) => {
                                                if !stop.load(Ordering::Relaxed)
                                                    && let Ok(mut t) = telemetry.lock()
                                                {
                                                    t.mode_label = "连接中断".into();
                                                    t.shm_path = None;
                                                    t.status_text = format!("IronRDP 会话结束：{err}");
                                                }
                                                wake.notify_waiters();
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            if !stop.load(Ordering::Relaxed)
                                && let Ok(mut t) = telemetry.lock()
                            {
                                t.mode_label = "IronRDP 连接失败".into();
                                t.shm_path = None;
                                t.status_text = format!(
                                    "连接 {}:{} 失败：{err:#}（可检查网络/NLA 或点「本机 mstsc 兜底」）",
                                    target.tcp_host, target.tcp_port
                                );
                            }
                            wake.notify_waiters();
                        }
                        Err(_) => {
                            if !stop.load(Ordering::Relaxed)
                                && let Ok(mut t) = telemetry.lock()
                            {
                                t.mode_label = "连接超时".into();
                                t.shm_path = None;
                                t.status_text = format!(
                                    "连接 {}:{} 超时（12s）。确认目标 3389 可达，或点「SHM 预览帧流」测试本地渲染管线",
                                    target.tcp_host, target.tcp_port
                                );
                            }
                            wake.notify_waiters();
                        }
                    }
                });
            })
            .ok();

        self.feedback = format!(
            "已发起纯 Rust IronRDP 连接至 {}:{}",
            target.tcp_host, target.tcp_port
        );
    }

    /// Launch OS native RDP client (`mstsc.exe` on Windows / Windows App on macOS) as instant fallback.
    pub fn launch_native_fallback(&mut self, cx: &Context<AtelierApp>) {
        let asset = self.build_effective_asset(cx);
        match prepare_native_launch(
            &asset,
            &asset.hostname,
            asset.port,
            &self.folder_policy,
            &self.temp_dir,
        ) {
            Ok(plan) => match spawn_native_client(&plan) {
                Ok(pid) => {
                    self.feedback = format!(
                        "已拉起系统原生客户端 `{}` (PID {pid}) · 安全配置：{}",
                        plan.program,
                        plan.temp_rdp_path.display()
                    );
                }
                Err(err) => {
                    self.feedback = format!("拉起原生客户端失败：{err}");
                }
            },
            Err(err) => {
                self.feedback = format!("生成临时 .rdp 失败：{err}");
            }
        }
    }

    /// Grant or revoke single-directory confined `RDPDR` folder mapping.
    pub fn apply_rdpdr_folder_grant(&mut self, cx: &Context<AtelierApp>) {
        let dir = self.rdpdr_dir_input.read(cx).value().trim().to_string();
        if dir.is_empty() {
            self.folder_policy.revoke();
            self.feedback = "已关闭 RDPDR 本地目录映射（默认安全状态）".into();
            return;
        }
        match self.folder_policy.grant_single_folder(&dir, "atelier_share", true) {
            Ok(grant) => {
                self.feedback = format!(
                    "已按会话授权单一只读交换目录：{} (共享名 `{}`)",
                    grant.host_root.display(),
                    grant.share_name
                );
            }
            Err(err) => {
                self.feedback = format!("安全护栏拦截：{err}");
            }
        }
    }

    /// Send a keyboard macro (or test keymap translation when offline).
    pub fn trigger_key_macro(&mut self, label: &str, actions: Vec<KeyAction>) {
        let encoded_count = preview_fastpath_event_count(&actions);
        let sc_desc: Vec<String> = actions
            .iter()
            .map(|a| {
                format!(
                    "{}0x{:02X}{}",
                    if a.press { "↓" } else { "↑" },
                    a.scancode,
                    if a.extended { "E" } else { "" }
                )
            })
            .collect();

        if let Some(tx) = &self.input_tx
            && tx.send(RdpInputEvent::KeyActions(actions)).is_ok()
        {
            self.feedback = format!(
                "已向活跃 IronRDP 会话发送 `{label}`（{encoded_count} 个 Fast-Path 帧：[{}]）",
                sc_desc.join(" ")
            );
        } else {
            self.feedback = format!(
                "键位映射测试 `{label}`（Mac Cmd→Ctrl={}）→ {encoded_count} 个 IronRDP Fast-Path 事件：[{}]",
                if self.keymap.mac_cmd_to_ctrl { "开" } else { "关" },
                sc_desc.join(" ")
            );
        }
    }

    /// Project a window mouse point into remote RDP desktop coordinates using `ObjectFit::Contain` math.
    pub fn project_point_to_rdp(&self, pos: Point<Pixels>) -> Option<(u16, u16)> {
        let (rdp_w, rdp_h) = self
            .telemetry
            .lock()
            .ok()
            .map(|t| (t.width as f32, t.height as f32))?;
        if rdp_w <= 1.0 || rdp_h <= 1.0 {
            return None;
        }
        let bounds = self.canvas_bounds.lock().ok().map(|g| *g)?;
        let bw: f32 = bounds.size.width.into();
        let bh: f32 = bounds.size.height.into();
        if bw <= 1.0 || bh <= 1.0 {
            return None;
        }
        let scale = (bw / rdp_w).min(bh / rdp_h);
        let draw_w = rdp_w * scale;
        let draw_h = rdp_h * scale;
        let ox: f32 = bounds.origin.x.into();
        let oy: f32 = bounds.origin.y.into();
        let px: f32 = pos.x.into();
        let py: f32 = pos.y.into();
        let rx = ((px - (ox + (bw - draw_w) * 0.5)) / scale).clamp(0.0, rdp_w - 1.0) as u16;
        let ry = ((py - (oy + (bh - draw_h) * 0.5)) / scale).clamp(0.0, rdp_h - 1.0) as u16;
        Some((rx, ry))
    }

    pub fn send_live_input(&self, event: RdpInputEvent) {
        if let Some(tx) = &self.input_tx {
            let _ = tx.send(event);
        }
    }

    pub fn handle_canvas_key(&self, ks: &Keystroke, press: bool) {
        if self.input_tx.is_none() {
            return;
        }
        // If macOS ergonomic Cmd->Ctrl shortcut on key down, emit full translated chord
        if press && self.keymap.mac_cmd_to_ctrl && ks.modifiers.platform {
            let mods = HostKeyModifiers {
                cmd: true,
                ctrl: ks.modifiers.control,
                alt: ks.modifiers.alt,
                shift: ks.modifiers.shift,
            };
            if let Some(seq) = translate_chord(self.keymap, &ks.key, mods) {
                self.send_live_input(RdpInputEvent::KeyActions(seq));
                return;
            }
        }
        if let Some((sc, ext)) = logical_key_to_scancode(&ks.key) {
            let act = if press {
                KeyAction::press(sc, ext)
            } else {
                KeyAction::release(sc, ext)
            };
            self.send_live_input(RdpInputEvent::KeyActions(vec![act]));
        } else if let Some(ch_str) = &ks.key_char {
            for ch in ch_str.chars() {
                self.send_live_input(RdpInputEvent::UnicodeChar { ch, press });
            }
        }
    }

    /// Pull latest SHM frame into GPUI `RenderImage` and explicitly call `window.drop_image` on old frames!
    pub fn refresh_gpu_frame(&mut self, window: &mut Window) {
        for old in self.pending_drop_images.drain(..) {
            let _ = window.drop_image(old);
        }
        let shm_path = self
            .telemetry
            .lock()
            .ok()
            .and_then(|t| t.shm_path.clone());
        let Some(path) = shm_path else {
            self.shm_reader = None;
            self.cached_shm_path = None;
            self.cached_frame_seq = 0;
            if let Some(old) = self.current_render_image.take() {
                let _ = window.drop_image(old);
            }
            return;
        };

        if self.cached_shm_path.as_ref() != Some(&path) {
            self.shm_reader = ShmFrameBuffer::open(&path).ok();
            self.cached_shm_path = Some(path);
            self.cached_frame_seq = 0;
        }
        let Some(reader) = &self.shm_reader else {
            return;
        };

        if let Some(new_seq) = reader.read_latest_rgba(self.cached_frame_seq, &mut self.scratch_rgba)
        {
            let (w, h) = reader.dimensions();
            if let Some(img) = rgba_to_gpui_render_image(w, h, &self.scratch_rgba) {
                if let Some(old) = self.current_render_image.replace(img) {
                    self.pending_drop_images.push(old);
                }
                self.cached_frame_seq = new_seq;
            }
        }
    }
}

impl Drop for RdpWorkspaceState {
    fn drop(&mut self) {
        self.stop_active_session();
    }
}

fn rgba_to_gpui_render_image(width: u32, height: u32, rgba: &[u8]) -> Option<Arc<RenderImage>> {
    let mut bgra = rgba.to_vec();
    swizzle_rgba_to_bgra_in_place(&mut bgra);
    let img = RgbaImage::from_raw(width, height, bgra)?;
    Some(Arc::new(RenderImage::new(smallvec![Frame::new(img)])))
}

pub fn render_rdp(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let card_bg = theme.secondary;
    let border = theme.border;
    let muted = theme.muted_foreground;

    let rdp = &app.rdp;
    let selected_id = rdp.selected_host_id.clone();
    let selected_asset = rdp.selected_asset().cloned();
    let is_prod = selected_asset.as_ref().is_some_and(RdpAsset::is_prod);
    let active_quality = selected_asset
        .as_ref()
        .map(|a| a.quality)
        .unwrap_or(RdpQualityPreset::Balanced);
    let telem = rdp
        .telemetry
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();

    // Left host asset list
    let mut host_list = v_flex().w_full().gap_2();
    for (idx, host) in rdp.store.hosts.iter().enumerate() {
        let is_sel = selected_id.as_deref() == Some(host.id.as_str());
        let hid = host.id.clone();
        let env_lvl = if host.is_prod() {
            EnvironmentLevel::Prod
        } else if host.env.eq_ignore_ascii_case("staging") {
            EnvironmentLevel::Staging
        } else {
            EnvironmentLevel::Dev
        };
        let tunnel_badge = host.ssh_tunnel_host_id.is_some();
        host_list = host_list.child(
            v_flex()
                .id(("rdp-host", idx))
                .w_full()
                .p_2()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(if is_sel { rgb(0x3B82F6).into() } else { border })
                .bg(if is_sel { theme.list_active } else { theme.background })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.rdp.select_host(&hid, window, cx);
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(div().text_xs().font_semibold().truncate().child(host.name.clone()))
                        .child(views::pill(host.env.to_uppercase(), views::env_color(env_lvl))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(format!("{}@{}:{}", host.display_user(), host.hostname, host.port)),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child(views::pill(host.quality.label(), rgb(0x334155)))
                        .when(tunnel_badge, |el| el.child(views::pill("SSH 隧道", rgb(0x7C3AED)))),
                ),
        );
    }

    let left_sidebar = v_flex()
        .w(px(300.0))
        .h_full()
        .p_3()
        .gap_3()
        .bg(card_bg)
        .border_r_1()
        .border_color(border)
        .overflow_hidden()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child("RDP 远程桌面资产"))
                .child(views::pill(format!("{} 台", rdp.store.hosts.len()), rgb(0x0F766E))),
        )
        .child(div().flex_1().overflow_hidden().child(host_list))
        .child(
            v_flex()
                .w_full()
                .p_2()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(border)
                .bg(theme.background)
                .child(div().text_xs().font_semibold().child("4A / UGate Portal 导入 (.rdp / rdp://)"))
                .child(Input::new(&rdp.portal_import_input))
                .child(
                    Button::new("rdp-import-portal")
                        .xsmall()
                        .primary()
                        .label("解析并导入主机")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.rdp.import_portal_target(window, cx);
                            cx.notify();
                        })),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .p_2()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(border)
                .bg(theme.background)
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .child(div().text_xs().font_semibold().child("RDPDR 单目录共享"))
                        .child(views::pill(
                            if rdp.folder_policy.is_enabled() {
                                "只读已授权"
                            } else {
                                "默认关闭"
                            },
                            if rdp.folder_policy.is_enabled() {
                                rgb(0xD97706)
                            } else {
                                rgb(0x15803D)
                            },
                        )),
                )
                .child(Input::new(&rdp.rdpdr_dir_input))
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("rdp-grant-dir")
                                .xsmall()
                                .label("授权只读目录")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.rdp.apply_rdpdr_folder_grant(cx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("rdp-revoke-dir")
                                .xsmall()
                                .ghost()
                                .label("撤销")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.rdp.folder_policy.revoke();
                                    this.rdp
                                        .rdpdr_dir_input
                                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                                    this.rdp.feedback = "已撤销 RDPDR 目录共享".into();
                                    cx.notify();
                                })),
                        ),
                ),
        );

    // Quick connection bar + controls
    let connect_bar = h_flex()
        .w_full()
        .gap_2()
        .items_center()
        .child(div().flex_1().child(Input::new(&rdp.host_input)))
        .child(div().w(px(190.0)).child(Input::new(&rdp.user_input)))
        .child(div().w(px(180.0)).child(Input::new(&rdp.pass_input)))
        .child(
            Button::new("rdp-connect-live")
                .small()
                .primary()
                .label("IronRDP 直连")
                .on_click(cx.listener(|this, _, _, cx| {
                    let wake = this.wake_notify.clone();
                    this.rdp.connect_live_ironrdp(wake, cx);
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-shm-preview")
                .small()
                .label("SHM 预览帧流")
                .on_click(cx.listener(|this, _, _, cx| {
                    let wake = this.wake_notify.clone();
                    this.rdp.start_shm_preview(wake, cx);
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-native-mstsc")
                .small()
                .ghost()
                .label("本机 mstsc 兜底")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.launch_native_fallback(cx);
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-save-host")
                .small()
                .ghost()
                .label("存为资产")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.save_current_as_host(cx);
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-stop")
                .small()
                .ghost()
                .label("断开")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.stop_active_session();
                    this.rdp.feedback = "已断开当前 RDP 会话".into();
                    cx.notify();
                })),
        );

    // Keymap & channel toolbar
    let macro_bar = h_flex()
        .w_full()
        .gap_2()
        .items_center()
        .flex_wrap()
        .child(
            Button::new("rdp-toggle-mac")
                .xsmall()
                .label(if rdp.keymap.mac_cmd_to_ctrl {
                    "Mac Cmd→Ctrl：开"
                } else {
                    "Mac Cmd→Ctrl：关"
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.keymap.mac_cmd_to_ctrl = !this.rdp.keymap.mac_cmd_to_ctrl;
                    this.rdp.feedback = format!(
                        "已切换 Mac 习惯键位映射：{}",
                        if this.rdp.keymap.mac_cmd_to_ctrl { "开启" } else { "关闭" }
                    );
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-send-cad")
                .xsmall()
                .label("发送 Ctrl+Alt+Del")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp
                        .trigger_key_macro("Ctrl+Alt+Del", ctrl_alt_del_sequence());
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-send-win")
                .xsmall()
                .label("发送 Win 键")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.trigger_key_macro("Win", win_key_sequence());
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-test-cmdc")
                .xsmall()
                .ghost()
                .label("测 Cmd+C 映射")
                .on_click(cx.listener(|this, _, _, cx| {
                    let seq = translate_chord(
                        this.rdp.keymap,
                        "c",
                        HostKeyModifiers {
                            cmd: true,
                            ..Default::default()
                        },
                    )
                    .unwrap_or_default();
                    this.rdp.trigger_key_macro("Cmd+C", seq);
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-toggle-clip")
                .xsmall()
                .ghost()
                .label(if rdp.clipboard_policy.enabled {
                    "剪贴板 CLIPRDR：开"
                } else {
                    "剪贴板 CLIPRDR：关"
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.rdp.clipboard_policy.enabled = !this.rdp.clipboard_policy.enabled;
                    this.rdp.feedback = format!(
                        "CLIPRDR 双向剪贴板已{}",
                        if this.rdp.clipboard_policy.enabled { "开启" } else { "关闭" }
                    );
                    cx.notify();
                })),
        )
        .child(
            Button::new("rdp-cycle-quality")
                .xsmall()
                .ghost()
                .label(format!("画质：{}", active_quality.label()))
                .on_click(cx.listener(|this, _, _, cx| {
                    let next = match this
                        .rdp
                        .selected_asset()
                        .map(|a| a.quality)
                        .unwrap_or(RdpQualityPreset::Balanced)
                    {
                        RdpQualityPreset::LanSharp => RdpQualityPreset::Balanced,
                        RdpQualityPreset::Balanced => RdpQualityPreset::LowBandwidth,
                        RdpQualityPreset::LowBandwidth => RdpQualityPreset::LanSharp,
                    };
                    if let Some(a) = this.rdp.selected_asset_mut() {
                        a.quality = next;
                    }
                    let _ = this.rdp.store.save(&this.rdp.assets_path);
                    this.rdp.feedback = format!("已切换画质档位：{}", next.label());
                    cx.notify();
                })),
        )
        .child(views::pill(telem.mode_label.clone(), rgb(0x1D4ED8)))
        .when(telem.seq > 0, |el| {
            el.child(views::pill(
                format!(
                    "SHM #{} · {}x{} · {} 脏矩形",
                    telem.seq, telem.width, telem.height, telem.dirty_rect_count
                ),
                rgb(0x15803D),
            ))
        });

    let canvas_area = div()
        .flex_1()
        .w_full()
        .rounded_lg()
        .border_1()
        .border_color(if is_prod { rgb(0xDC2626).into() } else { border })
        .bg(rgb(0x0B1120))
        .overflow_hidden()
        .flex()
        .flex_col()
        .when(is_prod, |el| {
            let banner_txt = selected_asset
                .as_ref()
                .map(|a| {
                    format!(
                        "⚠ 生产环境 Windows 桌面警戒 · {} ({}:{}) · 账号 {}",
                        a.name,
                        a.hostname,
                        a.port,
                        a.display_user()
                    )
                })
                .unwrap_or_else(|| "⚠ 生产环境 Windows 桌面警戒".into());
            el.child(
                div()
                    .w_full()
                    .px_3()
                    .py_1()
                    .bg(rgb(0xB91C1C))
                    .text_xs()
                    .font_semibold()
                    .text_color(rgb(0xFFFFFF))
                    .child(banner_txt),
            )
        })
        .child({
            let bounds_ref = rdp.canvas_bounds.clone();
            div()
                .id("rdp-interactive-surface")
                .relative()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .track_focus(&rdp.canvas_focus)
                .on_mouse_move(cx.listener(|this, evt: &MouseMoveEvent, _, _| {
                    if let Some((x, y)) = this.rdp.project_point_to_rdp(evt.position) {
                        this.rdp.send_live_input(RdpInputEvent::MouseMove { x, y });
                    }
                }))
                .on_mouse_down(MouseButton::Left, cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.rdp.canvas_focus);
                    if let Some((x, y)) = this.rdp.project_point_to_rdp(evt.position) {
                        this.rdp.send_live_input(RdpInputEvent::MouseMove { x, y });
                        this.rdp.send_live_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Left,
                            press: true,
                        });
                    }
                }))
                .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, _| {
                    this.rdp.send_live_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Left,
                        press: false,
                    });
                }))
                .on_mouse_down(MouseButton::Right, cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.rdp.canvas_focus);
                    if let Some((x, y)) = this.rdp.project_point_to_rdp(evt.position) {
                        this.rdp.send_live_input(RdpInputEvent::MouseMove { x, y });
                        this.rdp.send_live_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Right,
                            press: true,
                        });
                    }
                }))
                .on_mouse_up(MouseButton::Right, cx.listener(|this, _, _, _| {
                    this.rdp.send_live_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Right,
                        press: false,
                    });
                }))
                .on_mouse_down(MouseButton::Middle, cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.rdp.canvas_focus);
                    if let Some((x, y)) = this.rdp.project_point_to_rdp(evt.position) {
                        this.rdp.send_live_input(RdpInputEvent::MouseMove { x, y });
                        this.rdp.send_live_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Middle,
                            press: true,
                        });
                    }
                }))
                .on_mouse_up(MouseButton::Middle, cx.listener(|this, _, _, _| {
                    this.rdp.send_live_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Middle,
                        press: false,
                    });
                }))
                .on_scroll_wheel(cx.listener(|this, evt: &ScrollWheelEvent, _, _| {
                    let delta = evt.delta.pixel_delta(px(16.0));
                    let dy: f32 = delta.y.into();
                    if dy.abs() > 0.1 {
                        let units = if dy > 0.0 { 1 } else { -1 };
                        this.rdp.send_live_input(RdpInputEvent::MouseWheel {
                            vertical: true,
                            delta: units,
                        });
                    }
                }))
                .on_key_down(cx.listener(|this, evt: &KeyDownEvent, _, _| {
                    this.rdp.handle_canvas_key(&evt.keystroke, true);
                }))
                .on_key_up(cx.listener(|this, evt: &KeyUpEvent, _, _| {
                    this.rdp.handle_canvas_key(&evt.keystroke, false);
                }))
                .child(
                    canvas(
                        move |bounds, _, _| {
                            if let Ok(mut b) = bounds_ref.lock() {
                                *b = bounds;
                            }
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .inset_0(),
                )
                .child(if let Some(render_img) = &rdp.current_render_image {
                    img(render_img.clone())
                        .object_fit(ObjectFit::Contain)
                        .size_full()
                        .into_any_element()
                } else {
                    v_flex()
                        .size_full()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .p_6()
                        .child(
                            div()
                                .text_base()
                                .font_semibold()
                                .text_color(rgb(0xE2E8F0))
                                .child("CanvasFrameSurface · 等待 RDP 帧流"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(0x94A3B8))
                                .child(telem.status_text.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(0x64748B))
                                .child("提示：填入目标主机与密码点「IronRDP 直连」（连接后直接点击画布即可键鼠操作），或点「本机 mstsc 兜底」"),
                        )
                        .into_any_element()
                })
        });

    let main_pane = v_flex()
        .flex_1()
        .h_full()
        .p_4()
        .gap_3()
        .overflow_hidden()
        .child(connect_bar)
        .child(macro_bar)
        .child(canvas_area)
        .child(
            h_flex()
                .w_full()
                .px_3()
                .py_2()
                .rounded_md()
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(format!("{} · {}", telem.status_text, rdp.feedback)),
                )
                .when_some(telem.server_fingerprint.clone(), |el, fp| {
                    el.child(views::pill(fp, rgb(0x0F766E)))
                }),
        );

    h_flex()
        .size_full()
        .overflow_hidden()
        .child(left_sidebar)
        .child(main_pane)
        .into_any_element()
}
