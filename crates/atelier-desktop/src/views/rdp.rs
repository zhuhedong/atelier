use crate::app::AtelierApp;
use crate::views;
use atelier_ipc::ShmFrameBuffer;
use atelier_protocol::EnvironmentLevel;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputState};
use gpui_component::{ActiveTheme as _, Root, Sizable as _, StyledExt as _, h_flex, v_flex};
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
            mode_label: "连接中...".into(),
            status_text: "正在初始化独立 RDP 会话窗口...".into(),
            server_fingerprint: None,
            shm_path: None,
        }
    }
}

/// Shared handle allowing the main Atelier window to monitor or terminate any open RDP window.
#[derive(Clone)]
pub struct ActiveRdpSessionHandle {
    pub id: String,
    pub title: String,
    pub host_port: String,
    pub username: String,
    pub is_prod: bool,
    pub telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    pub stop_flag: Arc<AtomicBool>,
    pub stop_tx: watch::Sender<bool>,
    pub window_wake: Arc<Notify>,
    pub window_closed: Arc<AtomicBool>,
}

impl ActiveRdpSessionHandle {
    pub fn terminate(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        let _ = self.stop_tx.send(true);
        if let Ok(mut t) = self.telemetry.lock() {
            t.mode_label = "已断开".into();
            t.shm_path = None;
            t.seq = 0;
            t.status_text = "会话已主动断开".into();
        }
        self.window_wake.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpLaunchResolution {
    Hd1280x720,
    Wxga1440x900,
    Fhd1920x1080,
}

impl RdpLaunchResolution {
    pub const ALL: &'static [(Self, &'static str, u16, u16)] = &[
        (Self::Hd1280x720, "1280×720", 1280, 720),
        (Self::Wxga1440x900, "1440×900", 1440, 900),
        (Self::Fhd1920x1080, "1920×1080", 1920, 1080),
    ];

    pub fn dims(self) -> (u16, u16) {
        match self {
            Self::Hd1280x720 => (1280, 720),
            Self::Wxga1440x900 => (1440, 900),
            Self::Fhd1920x1080 => (1920, 1080),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hd1280x720 => "1280×720",
            Self::Wxga1440x900 => "1440×900",
            Self::Fhd1920x1080 => "1920×1080",
        }
    }
}

/// Main-window RDP Asset & Session Manager state (actual desktops open in dedicated native windows!).
pub struct RdpWorkspaceState {
    pub assets_path: PathBuf,
    pub temp_dir: PathBuf,
    pub store: RdpAssetStore,
    pub selected_host_id: Option<String>,
    pub launch_res: RdpLaunchResolution,

    // Default policies inherited by newly opened RDP session windows
    pub keymap: RdpKeymapConfig,
    pub clipboard_policy: ClipboardPolicy,
    pub folder_policy: RdpdrFolderPolicy,

    // Inputs
    pub host_input: Entity<InputState>,
    pub user_input: Entity<InputState>,
    pub pass_input: Entity<InputState>,
    pub portal_import_input: Entity<InputState>,
    pub rdpdr_dir_input: Entity<InputState>,

    // Live registry of independent RDP session windows
    pub active_sessions: Vec<ActiveRdpSessionHandle>,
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
                .placeholder("RDP 登录密码（仅内存 Zeroizing 透传，绝不落盘）")
        });
        let portal_import_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("粘贴 4A 导出的 rdp://... 链接或 full address:s:... 文本")
        });
        let rdpdr_dir_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("授权单个交换文件夹路径（默认关闭，拒绝 C:\\ 整盘）")
        });

        Self {
            assets_path,
            temp_dir,
            store,
            selected_host_id,
            launch_res: RdpLaunchResolution::Hd1280x720,
            keymap: RdpKeymapConfig::default(),
            clipboard_policy: ClipboardPolicy::default(),
            folder_policy: RdpdrFolderPolicy::disabled(),
            host_input,
            user_input,
            pass_input,
            portal_import_input,
            rdpdr_dir_input,
            active_sessions: Vec::new(),
            feedback: "就绪：每次连接都会弹出全新的独立远程桌面窗口（支持同时多开与拖到副屏全屏）"
                .into(),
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

    pub fn prune_closed_sessions(&mut self) {
        self.active_sessions
            .retain(|s| !s.window_closed.load(Ordering::Relaxed));
    }

    pub fn select_host(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.selected_host_id = Some(host_id.to_string());
        if let Some(h) = self.selected_asset().cloned() {
            let hp = format!("{}:{}", h.hostname, h.port);
            let usr = h.display_user();
            self.host_input
                .update(cx, |inp, cx| inp.set_value(hp.clone(), window, cx));
            self.user_input
                .update(cx, |inp, cx| inp.set_value(usr.clone(), window, cx));
            self.clipboard_policy.enabled = h.enable_clipboard;
            self.feedback = format!(
                "已选中主机：{} ({hp} · {usr}) — 不会影响已打开的独立 RDP 窗口",
                h.name
            );
        }
    }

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

    pub fn import_portal_target(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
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

    /// Open a BRAND-NEW dedicated native OS window running a live pure-Rust `IronRDP` session.
    pub fn open_live_ironrdp_window(&mut self, host_wake: Arc<Notify>, cx: &mut Context<AtelierApp>) {
        let asset = self.build_effective_asset(cx);
        if asset.hostname.trim().is_empty() {
            self.feedback = "请输入目标 Windows 主机 IP 或域名".into();
            return;
        }
        let password = Zeroizing::new(self.pass_input.read(cx).value().to_string());
        let (req_w, req_h) = match asset.display_mode {
            RdpDisplayMode::FixedScale { width, height } => (width, height),
            RdpDisplayMode::DynamicResize => self.launch_res.dims(),
        };

        let handle = open_dedicated_rdp_window(
            asset.clone(),
            RdpWindowMode::LiveIronRdp {
                password,
                req_w,
                req_h,
            },
            self.keymap,
            self.clipboard_policy.clone(),
            self.temp_dir.clone(),
            host_wake,
            cx,
        );
        self.active_sessions.push(handle);
        self.feedback = format!(
            "已在新独立窗口发起 IronRDP 连接：{}:{} ({}×{})",
            asset.hostname, asset.port, req_w, req_h
        );
    }

    /// Open a BRAND-NEW dedicated native OS window running the SHM 24fps zero-copy preview pipeline.
    pub fn open_shm_preview_window(&mut self, host_wake: Arc<Notify>, cx: &mut Context<AtelierApp>) {
        let asset = self.build_effective_asset(cx);
        let handle = open_dedicated_rdp_window(
            asset.clone(),
            RdpWindowMode::ShmPreview,
            self.keymap,
            self.clipboard_policy.clone(),
            self.temp_dir.clone(),
            host_wake,
            cx,
        );
        self.active_sessions.push(handle);
        self.feedback = format!(
            "已在新独立窗口打开 SHM 零拷贝帧流预览：{}",
            asset.name
        );
    }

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

    pub fn apply_rdpdr_folder_grant(&mut self, cx: &Context<AtelierApp>) {
        let dir = self.rdpdr_dir_input.read(cx).value().trim().to_string();
        if dir.is_empty() {
            self.folder_policy.revoke();
            self.feedback = "已关闭 RDPDR 本地目录映射（默认安全状态）".into();
            return;
        }
        match self
            .folder_policy
            .grant_single_folder(&dir, "atelier_share", true)
        {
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
}

impl Drop for RdpWorkspaceState {
    fn drop(&mut self) {
        for sess in &self.active_sessions {
            sess.terminate();
        }
    }
}

enum RdpWindowMode {
    LiveIronRdp {
        password: Zeroizing<String>,
        req_w: u16,
        req_h: u16,
    },
    ShmPreview,
}

fn open_dedicated_rdp_window(
    asset: RdpAsset,
    mode: RdpWindowMode,
    keymap: RdpKeymapConfig,
    clipboard_policy: ClipboardPolicy,
    temp_dir: PathBuf,
    host_wake: Arc<Notify>,
    cx: &mut Context<AtelierApp>,
) -> ActiveRdpSessionHandle {
    let session_id = uuid::Uuid::new_v4().to_string();
    let host_port = format!("{}:{}", asset.hostname, asset.port);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (stop_tx, stop_rx) = watch::channel(false);
    let window_closed = Arc::new(AtomicBool::new(false));
    let telemetry = Arc::new(Mutex::new(RdpFrameTelemetry::default()));
    let window_wake = Arc::new(Notify::new());

    let handle = ActiveRdpSessionHandle {
        id: session_id.clone(),
        title: asset.name.clone(),
        host_port: host_port.clone(),
        username: asset.display_user(),
        is_prod: asset.is_prod(),
        telemetry: telemetry.clone(),
        stop_flag: stop_flag.clone(),
        stop_tx: stop_tx.clone(),
        window_wake: window_wake.clone(),
        window_closed: window_closed.clone(),
    };

    let (win_w, win_h) = match &mode {
        RdpWindowMode::LiveIronRdp { req_w, req_h, .. } => {
            ((*req_w as f32 + 16.0).min(1680.0), (*req_h as f32 + 76.0).min(1000.0))
        }
        RdpWindowMode::ShmPreview => (1080.0, 680.0),
    };

    let win_title = if asset.is_prod() {
        format!(
            "[PROD] Atelier RDP — {} ({}) · {}",
            asset.name,
            host_port,
            asset.display_user()
        )
    } else {
        format!(
            "Atelier RDP — {} ({}) · {}",
            asset.name,
            host_port,
            asset.display_user()
        )
    };

    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(win_w), px(win_h)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some(win_title.into()),
            ..Default::default()
        }),
        ..Default::default()
    };

    let input_tx = match mode {
        RdpWindowMode::LiveIronRdp {
            password,
            req_w,
            req_h,
        } => {
            let (tx, rx) = mpsc::unbounded_channel::<RdpInputEvent>();
            spawn_live_ironrdp_thread(
                asset.clone(),
                password,
                req_w,
                req_h,
                temp_dir,
                stop_flag.clone(),
                stop_rx,
                rx,
                telemetry.clone(),
                window_wake.clone(),
                host_wake.clone(),
            );
            Some(tx)
        }
        RdpWindowMode::ShmPreview => {
            spawn_shm_preview_thread(
                asset.clone(),
                temp_dir,
                stop_flag.clone(),
                telemetry.clone(),
                window_wake.clone(),
                host_wake.clone(),
            );
            None
        }
    };

    let _ = cx.open_window(options, move |window, cx| {
        let view = cx.new(|cx| {
            RdpSessionWindowView::new(
                asset,
                keymap,
                clipboard_policy,
                telemetry,
                stop_flag,
                stop_tx,
                window_closed,
                input_tx,
                window_wake,
                host_wake,
                window,
                cx,
            )
        });
        cx.new(|cx| Root::new(view, window, cx))
    });

    handle
}

#[allow(clippy::too_many_arguments)]
fn spawn_live_ironrdp_thread(
    asset: RdpAsset,
    password: Zeroizing<String>,
    req_w: u16,
    req_h: u16,
    temp_dir: PathBuf,
    stop: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
    mut input_rx: mpsc::UnboundedReceiver<RdpInputEvent>,
    telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    window_wake: Arc<Notify>,
    host_wake: Arc<Notify>,
) {
    let target = RdpDialTarget::direct(&asset);
    let shm_path = temp_dir.join(format!("rdp_live_{}.shm", uuid::Uuid::new_v4()));

    if let Ok(mut t) = telemetry.lock() {
        t.mode_label = "IronRDP 握手中...".into();
        t.status_text = format!(
            "正在连接 {}:{} (TLS + CredSSP/NLA · {})...",
            target.tcp_host,
            target.tcp_port,
            asset.display_user()
        );
    }
    window_wake.notify_waiters();
    host_wake.notify_waiters();

    std::thread::Builder::new()
        .name("atelier-ironrdp-window".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let connect_fut = tokio::select! {
                    biased;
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
                            window_wake.notify_waiters();
                            host_wake.notify_waiters();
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
                                "已连接 {}:{} ({w}×{h}) · 点击画面即可实时键鼠控制",
                                target.tcp_host, target.tcp_port
                            );
                        }
                        window_wake.notify_waiters();
                        host_wake.notify_waiters();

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
                                            window_wake.notify_waiters();
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            if !stop.load(Ordering::Relaxed)
                                                && let Ok(mut t) = telemetry.lock()
                                            {
                                                t.status_text = format!("键鼠发送异常：{err}");
                                            }
                                            window_wake.notify_waiters();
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
                                            window_wake.notify_waiters();
                                        }
                                        Ok(None) => {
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
                                                    window_wake.notify_waiters();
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
                                            window_wake.notify_waiters();
                                            host_wake.notify_waiters();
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
                            t.mode_label = "连接失败".into();
                            t.shm_path = None;
                            t.status_text = format!(
                                "连接 {}:{} 失败：{err:#}",
                                target.tcp_host, target.tcp_port
                            );
                        }
                        window_wake.notify_waiters();
                        host_wake.notify_waiters();
                    }
                    Err(_) => {
                        if !stop.load(Ordering::Relaxed)
                            && let Ok(mut t) = telemetry.lock()
                        {
                            t.mode_label = "连接超时".into();
                            t.shm_path = None;
                            t.status_text = format!(
                                "连接 {}:{} 超时（12s）",
                                target.tcp_host, target.tcp_port
                            );
                        }
                        window_wake.notify_waiters();
                        host_wake.notify_waiters();
                    }
                }
            });
        })
        .ok();
}

fn spawn_shm_preview_thread(
    asset: RdpAsset,
    temp_dir: PathBuf,
    stop: Arc<AtomicBool>,
    telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    window_wake: Arc<Notify>,
    host_wake: Arc<Notify>,
) {
    let is_prod = asset.is_prod();
    let fps = asset.quality.target_fps().max(15);
    let shm_path = temp_dir.join(format!("rdp_preview_{}.shm", uuid::Uuid::new_v4()));
    let host_label = format!("{} ({}:{})", asset.name, asset.hostname, asset.port);

    std::thread::Builder::new()
        .name("atelier-rdp-preview-window".into())
        .spawn(move || {
            let Ok(mut pub_fb) =
                RdpFramebufferPublisher::create("rdp-preview", &shm_path, 960, 540)
            else {
                if let Ok(mut t) = telemetry.lock() {
                    t.mode_label = "启动失败".into();
                    t.status_text = "创建 Shared Memory 缓冲失败".into();
                }
                window_wake.notify_waiters();
                return;
            };
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(mut t) = telemetry.lock() {
                t.mode_label = format!("SHM 预览 ({fps} FPS)");
                t.shm_path = Some(shm_path.clone());
                t.width = 960;
                t.height = 540;
                t.status_text = format!("独立窗口 SHM 双缓冲预览：{host_label}");
            }
            window_wake.notify_waiters();
            host_wake.notify_waiters();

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
                window_wake.notify_waiters();
                tick = tick.wrapping_add(1);
                std::thread::sleep(frame_sleep);
            }
        })
        .ok();
}

/// Dedicated, completely independent OS window rendering a live remote Windows desktop!
pub struct RdpSessionWindowView {
    asset: RdpAsset,
    keymap: RdpKeymapConfig,
    clipboard_policy: ClipboardPolicy,
    telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    stop_flag: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    window_closed: Arc<AtomicBool>,
    input_tx: Option<mpsc::UnboundedSender<RdpInputEvent>>,
    host_wake: Arc<Notify>,

    canvas_focus: FocusHandle,
    canvas_bounds: Arc<Mutex<Bounds<Pixels>>>,
    cached_frame_seq: u64,
    cached_shm_path: Option<PathBuf>,
    shm_reader: Option<ShmFrameBuffer>,
    scratch_rgba: Vec<u8>,
    current_render_image: Option<Arc<RenderImage>>,
    pending_drop_images: Vec<Arc<RenderImage>>,
    toolbar_hint: String,
}

impl RdpSessionWindowView {
    #[allow(clippy::too_many_arguments)]
    fn new(
        asset: RdpAsset,
        keymap: RdpKeymapConfig,
        clipboard_policy: ClipboardPolicy,
        telemetry: Arc<Mutex<RdpFrameTelemetry>>,
        stop_flag: Arc<AtomicBool>,
        stop_tx: watch::Sender<bool>,
        window_closed: Arc<AtomicBool>,
        input_tx: Option<mpsc::UnboundedSender<RdpInputEvent>>,
        window_wake: Arc<Notify>,
        host_wake: Arc<Notify>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let canvas_focus = cx.focus_handle();
        window.focus(&canvas_focus);

        let wake_watch = window_wake.clone();
        cx.spawn(async move |this, cx| {
            loop {
                wake_watch.notified().await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            asset,
            keymap,
            clipboard_policy,
            telemetry,
            stop_flag,
            stop_tx,
            window_closed,
            input_tx,
            host_wake,
            canvas_focus,
            canvas_bounds: Arc::new(Mutex::new(Bounds::default())),
            cached_frame_seq: 0,
            cached_shm_path: None,
            shm_reader: None,
            scratch_rgba: Vec::new(),
            current_render_image: None,
            pending_drop_images: Vec::new(),
            toolbar_hint: "点击桌面画面即可实时键鼠操控".into(),
        }
    }

    fn stop_session(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        let _ = self.stop_tx.send(true);
        self.input_tx = None;
        if let Some(old) = self.current_render_image.take() {
            self.pending_drop_images.push(old);
        }
        self.shm_reader = None;
        self.cached_shm_path = None;
        self.cached_frame_seq = 0;
        if let Ok(mut t) = self.telemetry.lock() {
            t.mode_label = "已断开".into();
            t.shm_path = None;
            t.seq = 0;
            t.status_text = "会话已断开".into();
        }
        self.host_wake.notify_waiters();
    }

    fn refresh_gpu_frame(&mut self, window: &mut Window) {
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

    fn project_point_to_rdp(&self, pos: Point<Pixels>) -> Option<(u16, u16)> {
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

    fn send_input(&self, evt: RdpInputEvent) {
        if let Some(tx) = &self.input_tx {
            let _ = tx.send(evt);
        }
    }

    fn handle_key(&self, ks: &Keystroke, press: bool) {
        if self.input_tx.is_none() {
            return;
        }
        if press && self.keymap.mac_cmd_to_ctrl && ks.modifiers.platform {
            let mods = HostKeyModifiers {
                cmd: true,
                ctrl: ks.modifiers.control,
                alt: ks.modifiers.alt,
                shift: ks.modifiers.shift,
            };
            if let Some(seq) = translate_chord(self.keymap, &ks.key, mods) {
                self.send_input(RdpInputEvent::KeyActions(seq));
                return;
            }
        }
        if let Some((sc, ext)) = logical_key_to_scancode(&ks.key) {
            let act = if press {
                KeyAction::press(sc, ext)
            } else {
                KeyAction::release(sc, ext)
            };
            self.send_input(RdpInputEvent::KeyActions(vec![act]));
        } else if let Some(ch_str) = &ks.key_char {
            for ch in ch_str.chars() {
                self.send_input(RdpInputEvent::UnicodeChar { ch, press });
            }
        }
    }

    fn send_macro(&mut self, label: &str, actions: Vec<KeyAction>) {
        let count = preview_fastpath_event_count(&actions);
        if let Some(tx) = &self.input_tx
            && tx.send(RdpInputEvent::KeyActions(actions)).is_ok()
        {
            self.toolbar_hint = format!("已发送 `{label}`（{count} 个 Fast-Path 事件）");
        } else {
            self.toolbar_hint = format!("键位测试 `{label}` → {count} 个 Fast-Path 事件");
        }
    }
}

impl Drop for RdpSessionWindowView {
    fn drop(&mut self) {
        self.window_closed.store(true, Ordering::Relaxed);
        self.stop_session();
    }
}

impl Render for RdpSessionWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_gpu_frame(window);
        let theme = cx.theme();
        let border = theme.border;
        let muted = theme.muted_foreground;
        let is_prod = self.asset.is_prod();
        let telem = self
            .telemetry
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default();
        let bounds_ref = self.canvas_bounds.clone();

        // Compact 36px session control bar dedicated to this remote desktop window
        let top_bar = h_flex()
            .w_full()
            .px_3()
            .py_1()
            .gap_2()
            .items_center()
            .justify_between()
            .bg(rgb(0x0F172A))
            .border_b_1()
            .border_color(if is_prod { rgb(0xDC2626).into() } else { border })
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(views::pill(
                        if is_prod { "PROD" } else { "RDP" },
                        if is_prod { rgb(0xDC2626) } else { rgb(0x2563EB) },
                    ))
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(rgb(0xF8FAFC))
                            .child(format!(
                                "{}:{} ({})",
                                self.asset.hostname,
                                self.asset.port,
                                self.asset.display_user()
                            )),
                    )
                    .child(views::pill(telem.mode_label.clone(), rgb(0x1D4ED8)))
                    .when(telem.seq > 0, |el| {
                        el.child(views::pill(
                            format!("{}×{} · #{}", telem.width, telem.height, telem.seq),
                            rgb(0x15803D),
                        ))
                    })
                    .when_some(telem.server_fingerprint.clone(), |el, fp| {
                        let short = if fp.len() > 22 {
                            format!("{}…", &fp[..22])
                        } else {
                            fp
                        };
                        el.child(views::pill(short, rgb(0x0F766E)))
                    }),
            )
            .child(
                h_flex()
                    .gap_1()
                    .items_center()
                    .child(
                        Button::new("win-rdp-mac")
                            .xsmall()
                            .ghost()
                            .label(if self.keymap.mac_cmd_to_ctrl {
                                "Cmd→Ctrl:开"
                            } else {
                                "Cmd→Ctrl:关"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.keymap.mac_cmd_to_ctrl = !this.keymap.mac_cmd_to_ctrl;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("win-rdp-clip")
                            .xsmall()
                            .ghost()
                            .label(if self.clipboard_policy.enabled {
                                "剪贴板:开"
                            } else {
                                "剪贴板:关"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clipboard_policy.enabled = !this.clipboard_policy.enabled;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("win-rdp-cad")
                            .xsmall()
                            .label("Ctrl+Alt+Del")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.send_macro("Ctrl+Alt+Del", ctrl_alt_del_sequence());
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("win-rdp-win")
                            .xsmall()
                            .label("Win")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.send_macro("Win", win_key_sequence());
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("win-rdp-close")
                            .xsmall()
                            .danger()
                            .label("断开并关闭")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.window_closed.store(true, Ordering::Relaxed);
                                this.stop_session();
                                window.remove_window();
                                cx.notify();
                            })),
                    ),
            );

        let desktop_surface = div()
            .id("rdp-window-canvas")
            .relative()
            .flex_1()
            .w_full()
            .bg(rgb(0x020617))
            .overflow_hidden()
            .track_focus(&self.canvas_focus)
            .on_mouse_move(cx.listener(|this, evt: &MouseMoveEvent, _, _| {
                if let Some((x, y)) = this.project_point_to_rdp(evt.position) {
                    this.send_input(RdpInputEvent::MouseMove { x, y });
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.canvas_focus);
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position) {
                        this.send_input(RdpInputEvent::MouseMove { x, y });
                        this.send_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Left,
                            press: true,
                        });
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.send_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Left,
                        press: false,
                    });
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.canvas_focus);
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position) {
                        this.send_input(RdpInputEvent::MouseMove { x, y });
                        this.send_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Right,
                            press: true,
                        });
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Right,
                cx.listener(|this, _, _, _| {
                    this.send_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Right,
                        press: false,
                    });
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.canvas_focus);
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position) {
                        this.send_input(RdpInputEvent::MouseMove { x, y });
                        this.send_input(RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Middle,
                            press: true,
                        });
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Middle,
                cx.listener(|this, _, _, _| {
                    this.send_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Middle,
                        press: false,
                    });
                }),
            )
            .on_scroll_wheel(cx.listener(|this, evt: &ScrollWheelEvent, _, _| {
                let delta = evt.delta.pixel_delta(px(16.0));
                let dy: f32 = delta.y.into();
                if dy.abs() > 0.1 {
                    this.send_input(RdpInputEvent::MouseWheel {
                        vertical: true,
                        delta: if dy > 0.0 { 1 } else { -1 },
                    });
                }
            }))
            .on_key_down(cx.listener(|this, evt: &KeyDownEvent, _, _| {
                this.handle_key(&evt.keystroke, true);
            }))
            .on_key_up(cx.listener(|this, evt: &KeyUpEvent, _, _| {
                this.handle_key(&evt.keystroke, false);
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
            .child(if let Some(render_img) = &self.current_render_image {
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
                            .text_color(rgb(0xF8FAFC))
                            .child(telem.mode_label.clone()),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0x94A3B8))
                            .child(telem.status_text.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child(self.toolbar_hint.clone()),
                    )
                    .into_any_element()
            });

        v_flex()
            .size_full()
            .bg(rgb(0x020617))
            .child(top_bar)
            .when(is_prod, |el| {
                el.child(
                    div()
                        .w_full()
                        .px_3()
                        .py(px(2.0))
                        .bg(rgb(0xB91C1C))
                        .text_xs()
                        .font_semibold()
                        .text_color(rgb(0xFFFFFF))
                        .child(format!(
                            "⚠ 生产环境 Windows 桌面警戒 · {} ({}:{}) · {}",
                            self.asset.name,
                            self.asset.hostname,
                            self.asset.port,
                            self.asset.display_user()
                        )),
                )
            })
            .child(desktop_surface)
    }
}

fn rgba_to_gpui_render_image(width: u32, height: u32, rgba: &[u8]) -> Option<Arc<RenderImage>> {
    let mut bgra = rgba.to_vec();
    swizzle_rgba_to_bgra_in_place(&mut bgra);
    let img = RgbaImage::from_raw(width, height, bgra)?;
    Some(Arc::new(RenderImage::new(smallvec![Frame::new(img)])))
}

/// Main window's RDP Asset & Multi-Session Console (launches every remote desktop in its own OS window).
pub fn render_rdp(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let card_bg = theme.secondary;
    let border = theme.border;
    let muted = theme.muted_foreground;

    let rdp = &app.rdp;
    let selected_id = rdp.selected_host_id.clone();
    let selected_asset = rdp.selected_asset().cloned();
    let active_quality = selected_asset
        .as_ref()
        .map(|a| a.quality)
        .unwrap_or(RdpQualityPreset::Balanced);

    // Left sidebar: saved RDP hosts + 4A import + RDPDR policy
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
                        .child(format!(
                            "{}@{}:{}",
                            host.display_user(),
                            host.hostname,
                            host.port
                        )),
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
        .w(px(320.0))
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

    // Resolution selector pills
    let mut res_row = h_flex().gap_1().items_center();
    for (res_opt, label, _, _) in RdpLaunchResolution::ALL {
        let active = rdp.launch_res == *res_opt;
        let opt = *res_opt;
        let mut btn = Button::new(SharedString::from(format!("rdp-res-{label}")))
            .xsmall()
            .label(*label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.rdp.launch_res = opt;
                this.rdp.feedback = format!("新建 RDP 独立窗口分辨率已设为 {}", opt.label());
                cx.notify();
            }));
        btn = if active { btn.primary() } else { btn.ghost() };
        res_row = res_row.child(btn);
    }

    // Launch configuration card
    let launch_card = v_flex()
        .w_full()
        .p_4()
        .gap_3()
        .rounded_lg()
        .bg(card_bg)
        .border_1()
        .border_color(border)
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    v_flex()
                        .gap_1()
                        .child(div().text_base().font_semibold().child("新建独立远程桌面窗口"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(muted)
                                .child("每个远程桌面都会以完全独立的原生系统窗口打开，互不干扰，支持多开、最大化与副屏拖放"),
                        ),
                )
                .child(views::pill("纯 Rust IronRDP · 独立窗口模式", rgb(0x1D4ED8))),
        )
        .child(
            h_flex()
                .w_full()
                .gap_2()
                .child(div().flex_1().child(Input::new(&rdp.host_input)))
                .child(div().w(px(210.0)).child(Input::new(&rdp.user_input)))
                .child(div().w(px(220.0)).child(Input::new(&rdp.pass_input))),
        )
        .child(
            h_flex()
                .w_full()
                .gap_3()
                .items_center()
                .flex_wrap()
                .child(div().text_xs().text_color(muted).child("窗口分辨率:"))
                .child(res_row)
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
                .child(
                    Button::new("rdp-toggle-mac")
                        .xsmall()
                        .ghost()
                        .label(if rdp.keymap.mac_cmd_to_ctrl {
                            "Mac Cmd→Ctrl：开"
                        } else {
                            "Mac Cmd→Ctrl：关"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rdp.keymap.mac_cmd_to_ctrl = !this.rdp.keymap.mac_cmd_to_ctrl;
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
                            cx.notify();
                        })),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .gap_2()
                .items_center()
                .child(
                    Button::new("rdp-open-live-win")
                        .primary()
                        .label("在新窗口连接 (IronRDP)")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let wake = this.wake_notify.clone();
                            this.rdp.open_live_ironrdp_window(wake, cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("rdp-open-preview-win")
                        .label("新窗口 SHM 帧流测试")
                        .on_click(cx.listener(|this, _, _, cx| {
                            let wake = this.wake_notify.clone();
                            this.rdp.open_shm_preview_window(wake, cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("rdp-native-mstsc")
                        .ghost()
                        .label("本机 mstsc 兜底")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rdp.launch_native_fallback(cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("rdp-save-host")
                        .ghost()
                        .label("保存当前主机")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rdp.save_current_as_host(cx);
                            cx.notify();
                        })),
                ),
        );

    // Active dedicated windows list
    let mut sessions_list = v_flex().w_full().gap_2();
    if rdp.active_sessions.is_empty() {
        sessions_list = sessions_list.child(
            v_flex()
                .w_full()
                .p_6()
                .items_center()
                .justify_center()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(border)
                .bg(theme.background)
                .child(div().text_sm().font_semibold().child("当前没有打开的远程桌面窗口"))
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .child("点击上方「在新窗口连接 (IronRDP)」后会弹出独立的 Windows 远程桌面窗口，可同时连接多台主机"),
                ),
        );
    } else {
        for (idx, sess) in rdp.active_sessions.iter().enumerate() {
            let telem = sess.telemetry.lock().map(|t| t.clone()).unwrap_or_default();
            let sid = sess.id.clone();
            sessions_list = sessions_list.child(
                h_flex()
                    .id(("rdp-active-sess", idx))
                    .w_full()
                    .p_3()
                    .gap_3()
                    .items_center()
                    .justify_between()
                    .rounded_md()
                    .border_1()
                    .border_color(if sess.is_prod { rgb(0xDC2626).into() } else { border })
                    .bg(theme.background)
                    .child(
                        v_flex()
                            .flex_1()
                            .gap_1()
                            .overflow_hidden()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(views::pill(
                                        if sess.is_prod { "PROD" } else { "WIN" },
                                        if sess.is_prod { rgb(0xDC2626) } else { rgb(0x2563EB) },
                                    ))
                                    .child(div().text_sm().font_semibold().child(sess.title.clone()))
                                    .child(views::pill(telem.mode_label.clone(), rgb(0x1D4ED8)))
                                    .when(telem.seq > 0, |el| {
                                        el.child(views::pill(
                                            format!("{}×{} · #{}", telem.width, telem.height, telem.seq),
                                            rgb(0x15803D),
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(muted)
                                    .truncate()
                                    .child(format!(
                                        "{} ({}) · {}",
                                        sess.host_port, sess.username, telem.status_text
                                    )),
                            ),
                    )
                    .child(
                        Button::new(("rdp-kill-sess", idx))
                            .xsmall()
                            .danger()
                            .label("断开连接")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(s) = this
                                    .rdp
                                    .active_sessions
                                    .iter()
                                    .find(|s| s.id == sid)
                                {
                                    s.terminate();
                                }
                                this.rdp.feedback = "已通知该独立 RDP 窗口断开连接".into();
                                cx.notify();
                            })),
                    ),
            );
        }
    }

    let sessions_card = v_flex()
        .flex_1()
        .w_full()
        .p_4()
        .gap_3()
        .rounded_lg()
        .bg(card_bg)
        .border_1()
        .border_color(border)
        .overflow_hidden()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child("运行中的独立 RDP 桌面窗口"))
                .child(views::pill(
                    format!("{} 个活跃窗口", rdp.active_sessions.len()),
                    rgb(0x0F766E),
                )),
        )
        .child(div().flex_1().overflow_hidden().child(sessions_list));

    let main_pane = v_flex()
        .flex_1()
        .h_full()
        .p_4()
        .gap_3()
        .overflow_hidden()
        .child(launch_card)
        .child(sessions_card)
        .child(
            h_flex()
                .w_full()
                .px_3()
                .py_2()
                .rounded_md()
                .bg(card_bg)
                .border_1()
                .border_color(border)
                .child(div().text_xs().text_color(muted).truncate().child(rdp.feedback.clone())),
        );

    h_flex()
        .size_full()
        .overflow_hidden()
        .child(left_sidebar)
        .child(main_pane)
        .into_any_element()
}
