use crate::app::{
    AtelierApp, CloseOverlay, MainSection, RdpCanvasShiftTab, RdpCanvasTab, RecentActivityItem,
    RecentActivityTarget,
};
use crate::icons::{Icon, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, mono_font_family, palette};
use crate::ui::{
    BtnKind, DropdownItem, RowLeading, browse_icon_btn, env_badge, icon_btn_tip,
    pick_directory_for, pick_file_for, seg_container, seg_item, sidebar_filter_box, sidebar_group,
    sidebar_project_filter_row, sidebar_row2, status_bar, status_dot, tip, toolbar, v3_btn,
    v3_input, v3_select, v3_textarea, with_context_menu,
};
use atelier_host_core::project_matches;
use atelier_ipc::ShmFrameBuffer;
use atelier_protocol::PermissionScope;
use atelier_vault::{SecretScope, SecretValue, VaultManager};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::menu::PopupMenuItem;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{Root, h_flex, v_flex};
use image::{Frame, RgbaImage};
use mod_rdp::{
    ClipboardPolicy, HostKeyModifiers, IncomingRdpPdu, KeyAction, LiveIronRdpSession, RdpAsset,
    RdpAssetStore, RdpCertMismatchError, RdpDialTarget, RdpDisplayMode, RdpFramebufferPublisher,
    RdpInputEvent, RdpKeymapConfig, RdpMouseButton, RdpQualityPreset, RdpSecurityMode,
    RdpSessionOptions, RdpdrFolderPolicy, ResizeDebouncer, cleanup_stale_rdp_files,
    ctrl_alt_del_sequence, format_friendly_rdp_error, format_socket_addr, parse_host_port,
    parse_rdp_file, parse_rdp_uri, prepare_native_launch, preview_fastpath_event_count,
    spawn_native_client, swizzle_rgba_to_bgra_in_place, win_key_sequence,
};
use mod_ssh::{AuthMethod, LiveSshSession, SshAssetStore, SshAuthSecret, TunnelBroker};
use smallvec::smallvec;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Notify, mpsc, watch};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RdpConnState {
    #[default]
    Connecting,
    Connected,
    Failed,
    Disconnected,
}

#[derive(Debug, Clone)]
pub struct RdpFrameTelemetry {
    pub state: RdpConnState,
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub dirty_rect_count: usize,
    pub mode_label: String,
    pub status_text: String,
    pub server_fingerprint: Option<String>,
    pub security_mode: Option<RdpSecurityMode>,
    pub cert_mismatch: Option<RdpCertMismatchError>,
    pub shm_path: Option<PathBuf>,
    pub active_share_name: Option<String>,
    pub active_tunnel_bind: Option<String>,
}

impl Default for RdpFrameTelemetry {
    fn default() -> Self {
        Self {
            state: RdpConnState::Connecting,
            seq: 0,
            width: 0,
            height: 0,
            dirty_rect_count: 0,
            mode_label: "连接中".into(),
            status_text: "正在初始化远程桌面窗口".into(),
            server_fingerprint: None,
            security_mode: None,
            cert_mismatch: None,
            shm_path: None,
            active_share_name: None,
            active_tunnel_bind: None,
        }
    }
}

/// Shared handle allowing the main Atelier window to monitor, focus, or terminate any open RDP window.
#[derive(Clone)]
pub struct ActiveRdpSessionHandle {
    pub id: String,
    pub title: String,
    pub host_port: String,
    pub username: String,
    pub is_prod: bool,
    pub telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    pub stop_flag: Arc<AtomicBool>,
    pub stop_tx: Arc<Mutex<watch::Sender<bool>>>,
    pub window_wake: Arc<Notify>,
    pub window_closed: Arc<AtomicBool>,
    pub window_handle: Option<AnyWindowHandle>,
}

impl ActiveRdpSessionHandle {
    pub fn is_connected(&self) -> bool {
        if self.stop_flag.load(Ordering::Relaxed) || self.window_closed.load(Ordering::Relaxed) {
            return false;
        }
        self.telemetry
            .lock()
            .map(|t| t.state == RdpConnState::Connected)
            .unwrap_or(false)
    }

    pub fn terminate(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(tx) = self.stop_tx.lock() {
            let _ = tx.send(true);
        }
        if let Ok(mut t) = self.telemetry.lock() {
            t.state = RdpConnState::Disconnected;
            t.mode_label = "已断开".into();
            t.shm_path = None;
            t.seq = 0;
            t.status_text = "会话已主动断开".into();
        }
        self.window_wake.notify_one();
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

    pub fn from_dims(w: u16, h: u16) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(_, _, pw, ph)| *pw == w && *ph == h)
            .map(|(opt, _, _, _)| *opt)
    }
}

/// Resolved SSH tunnel parameters (when routing RDP 3389 through `mod-ssh::TunnelBroker`).
struct ResolvedSshTunnel {
    ssh_host: mod_ssh::HostAsset,
    ssh_gateway: Option<mod_ssh::GatewayProfile>,
    ssh_auth: SshAuthSecret,
}

impl ResolvedSshTunnel {
    fn clone_for_reconnect(&self) -> Self {
        Self {
            ssh_host: self.ssh_host.clone(),
            ssh_gateway: self.ssh_gateway.clone(),
            ssh_auth: clone_ssh_auth(&self.ssh_auth),
        }
    }
}

fn clone_ssh_auth(auth: &SshAuthSecret) -> SshAuthSecret {
    match auth {
        SshAuthSecret::Password(p) => SshAuthSecret::Password(p.clone()),
        SshAuthSecret::PrivateKey { pem, passphrase } => SshAuthSecret::PrivateKey {
            pem: pem.clone(),
            passphrase: passphrase.clone(),
        },
        SshAuthSecret::SshAgent => SshAuthSecret::SshAgent,
        SshAuthSecret::KeyboardInteractive { password } => SshAuthSecret::KeyboardInteractive {
            password: password.clone(),
        },
    }
}

/// Remove stale `rdp_live_*.shm` / `rdp_preview_*.shm` files left behind (notably on Windows
/// where mmap-backed files can only be unlinked after all handles drop).
fn cleanup_stale_shm_files(temp_dir: &Path, max_age: Duration) -> usize {
    let Ok(rd) = std::fs::read_dir(temp_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.starts_with("rdp_live_") || name.starts_with("rdp_preview_"))
            || !name.ends_with(".shm")
        {
            continue;
        }
        let is_stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= max_age);
        if is_stale && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn parse_domain_user(raw: &str) -> Result<(Option<String>, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入登录用户名（域账号支持 域名\\用户名）".into());
    }
    if let Some((d, u)) = trimmed.split_once('\\') {
        let dom = d.trim();
        let usr = u.trim();
        if usr.is_empty() {
            return Err("请输入登录用户名（域名\\后面不能为空）".into());
        }
        let domain = if dom.is_empty() {
            None
        } else {
            Some(dom.to_string())
        };
        Ok((domain, usr.to_string()))
    } else {
        Ok((None, trimmed.to_string()))
    }
}

/// Pure, cross-host-isolated asset resolver.
/// If `(hostname, port)` does NOT match `selected`, builds a brand-new `dev` asset with
/// `auth_secret_id = None` and `server_cert_fingerprint_sha256 = None` so Vault secrets,
/// `env=prod`, and TOFU pins NEVER leak across hosts!
#[allow(clippy::too_many_arguments)]
fn resolve_effective_asset(
    selected: Option<&RdpAsset>,
    raw_host_port: &str,
    raw_user: &str,
    clipboard_enabled: bool,
    ssh_tunnel_id: Option<String>,
    launch_res: RdpLaunchResolution,
    custom_fixed_res: Option<(u16, u16)>,
    dynamic_resize: bool,
) -> Result<RdpAsset, String> {
    let (hostname, port) = parse_host_port(raw_host_port, 3389).map_err(|e| format!("{e}"))?;
    let (domain, username) = parse_domain_user(raw_user)?;

    let display_mode = if dynamic_resize {
        RdpDisplayMode::DynamicResize
    } else {
        let (w, h) = custom_fixed_res.unwrap_or_else(|| launch_res.dims());
        RdpDisplayMode::FixedScale {
            width: w,
            height: h,
        }
    };

    let matches_selected = selected.is_some_and(|s| {
        s.hostname.eq_ignore_ascii_case(&hostname) && s.port == port
    });

    if matches_selected && let Some(s) = selected {
        let mut base = s.clone();
        base.hostname = hostname;
        base.port = port;
        base.domain = domain;
        base.username = username;
        base.enable_clipboard = clipboard_enabled;
        base.ssh_tunnel_host_id = ssh_tunnel_id;
        base.display_mode = display_mode;
        Ok(base)
    } else {
        let addr_label = format_socket_addr(&hostname, port);
        Ok(RdpAsset {
            id: "rdp_adhoc".into(),
            name: addr_label,
            group: "custom/windows".into(),
            env: "dev".into(),
            project_id: None,
            tags: vec!["windows".into()],
            hostname,
            port,
            domain,
            username,
            auth_secret_id: None,
            ssh_tunnel_host_id: ssh_tunnel_id,
            server_cert_fingerprint_sha256: None,
            quality: RdpQualityPreset::Balanced,
            display_mode,
            enable_clipboard: clipboard_enabled,
            shared_folder: None,
            prefer_native_client: false,
            gateway_hostname: None,
        })
    }
}

fn short_fingerprint(fp: &str) -> String {
    if fp.len() > 24 {
        format!("{}…{}", &fp[..16], &fp[fp.len() - 6..])
    } else {
        fp.to_string()
    }
}

/// Project a pointer coordinate in canvas coordinates onto remote RDP framebuffer coordinates.
/// When `clamp_outside` is `false`, returns `None` for clicks/scrolls on black letterbox bars so
/// clicking outside the rendered desktop never triggers unwanted corner clicks (Start / Close).
#[allow(clippy::too_many_arguments)]
fn project_canvas_point_to_rdp(
    px: f32,
    py: f32,
    ox: f32,
    oy: f32,
    bw: f32,
    bh: f32,
    rdp_w: f32,
    rdp_h: f32,
    clamp_outside: bool,
) -> Option<(u16, u16)> {
    if rdp_w <= 1.0 || rdp_h <= 1.0 || bw <= 1.0 || bh <= 1.0 {
        return None;
    }
    let scale = (bw / rdp_w).min(bh / rdp_h);
    let draw_w = rdp_w * scale;
    let draw_h = rdp_h * scale;
    let left = ox + (bw - draw_w) * 0.5;
    let top = oy + (bh - draw_h) * 0.5;

    if !clamp_outside && (px < left || px > left + draw_w || py < top || py > top + draw_h) {
        return None;
    }

    let rx = ((px - left) / scale).clamp(0.0, rdp_w - 1.0) as u16;
    let ry = ((py - top) / scale).clamp(0.0, rdp_h - 1.0) as u16;
    Some((rx, ry))
}

/// Accumulates smooth trackpad pixel deltas and translates standard mouse wheel notches into
/// authentic Windows `WHEEL_DELTA` (±120 per detent) units without high-frequency packet flooding.
#[derive(Debug, Default)]
struct RdpWheelAccumulator {
    accum_x: f32,
    accum_y: f32,
}

impl RdpWheelAccumulator {
    const PIXEL_TO_WHEEL_UNIT: f32 = 3.0; // 40px == 120 Windows WHEEL_DELTA (1 notch)
    const FLUSH_THRESHOLD: f32 = 30.0; // 1/4 notch minimum before sending a packet
    const MAX_PER_PACKET: f32 = 240.0; // Safe within MS-RDPBCGR 9-bit signed [-255, 255]

    fn push_lines(&mut self, dx: f32, dy: f32) -> (Option<i16>, Option<i16>) {
        self.accum_x = 0.0;
        self.accum_y = 0.0;
        let out_x = if dx.abs() > 0.01 {
            Some((dx * 120.0).round().clamp(-Self::MAX_PER_PACKET, Self::MAX_PER_PACKET) as i16)
        } else {
            None
        };
        let out_y = if dy.abs() > 0.01 {
            Some((dy * 120.0).round().clamp(-Self::MAX_PER_PACKET, Self::MAX_PER_PACKET) as i16)
        } else {
            None
        };
        (out_x, out_y)
    }

    fn push_pixels(&mut self, dx: f32, dy: f32) -> (Option<i16>, Option<i16>) {
        self.accum_x += dx * Self::PIXEL_TO_WHEEL_UNIT;
        self.accum_y += dy * Self::PIXEL_TO_WHEEL_UNIT;

        let out_x = if self.accum_x.abs() >= Self::FLUSH_THRESHOLD {
            let v = self
                .accum_x
                .clamp(-Self::MAX_PER_PACKET, Self::MAX_PER_PACKET)
                .round() as i16;
            self.accum_x -= v as f32;
            (v != 0).then_some(v)
        } else {
            None
        };

        let out_y = if self.accum_y.abs() >= Self::FLUSH_THRESHOLD {
            let v = self
                .accum_y
                .clamp(-Self::MAX_PER_PACKET, Self::MAX_PER_PACKET)
                .round() as i16;
            self.accum_y -= v as f32;
            (v != 0).then_some(v)
        } else {
            None
        };

        (out_x, out_y)
    }
}

/// Main-window RDP Asset & Session Manager state (actual desktops open in dedicated native windows!).
pub struct RdpWorkspaceState {
    pub assets_path: PathBuf,
    pub ssh_assets_path: PathBuf,
    pub temp_dir: PathBuf,
    pub store: RdpAssetStore,
    pub ssh_store: SshAssetStore,
    pub selected_host_id: Option<String>,
    pub selected_ssh_tunnel_id: Option<String>,
    pub launch_res: RdpLaunchResolution,
    pub custom_fixed_res: Option<(u16, u16)>,
    pub dynamic_resize_enabled: bool,

    // Default policies inherited by newly opened RDP session windows
    pub keymap: RdpKeymapConfig,
    pub clipboard_policy: ClipboardPolicy,
    pub folder_policy: RdpdrFolderPolicy,

    // Inputs & drawers
    pub filter_input: Entity<InputState>,
    pub host_input: Entity<InputState>,
    pub user_input: Entity<InputState>,
    pub pass_input: Entity<InputState>,
    pub portal_import_input: Entity<InputState>,
    pub rdpdr_dir_input: Entity<InputState>,

    // New / Edit host drawer state
    pub host_drawer_open: bool,
    pub editing_host_id: Option<String>,
    pub edit_name_input: Entity<InputState>,
    pub edit_host_input: Entity<InputState>,
    pub edit_user_input: Entity<InputState>,
    pub edit_env: String,
    pub edit_project_id: Option<String>,
    pub edit_ssh_tunnel_id: Option<String>,
    pub host_drawer_error: Option<String>,

    pub share_drawer_open: bool,
    pub share_drawer_error: Option<String>,
    pub import_drawer_open: bool,
    pub import_drawer_error: Option<String>,
    pub confirm_delete_host_id: Option<String>,
    pub pending_prod_share_confirm: bool,

    // Live registry of independent RDP session windows & TOFU pin updates from child windows
    pub active_sessions: Vec<ActiveRdpSessionHandle>,
    pub pinned_fp_updates: Arc<Mutex<Vec<(String, String)>>>,
    pub feedback: String,
    _subscriptions: Vec<Subscription>,
}

impl RdpWorkspaceState {
    pub fn new(
        data_dir: &Path,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let assets_path = data_dir.join("rdp_assets.toml");
        let ssh_assets_path = data_dir.join("ssh_assets.toml");
        let temp_dir = data_dir.join("cache").join("rdp-runtime");
        let _ = cleanup_stale_rdp_files(&temp_dir, Duration::from_secs(5 * 60));
        let _ = cleanup_stale_shm_files(&temp_dir, Duration::from_secs(10 * 60));

        let store = RdpAssetStore::load_or_starter(&assets_path)
            .unwrap_or_else(|_| RdpAssetStore::starter_assets());
        let ssh_store = SshAssetStore::load_or_starter(&ssh_assets_path)
            .unwrap_or_else(|_| SshAssetStore::starter_assets());
        let first_host = store.hosts.first().cloned();
        let selected_host_id = first_host.as_ref().map(|h| h.id.clone());
        let selected_ssh_tunnel_id = first_host.as_ref().and_then(|h| h.ssh_tunnel_host_id.clone());

        let (def_host, def_user, init_dyn, init_res, init_custom_res, init_clip) = match &first_host
        {
            Some(h) => {
                let (dyn_en, res, custom) = match h.display_mode {
                    RdpDisplayMode::DynamicResize => (true, RdpLaunchResolution::Hd1280x720, None),
                    RdpDisplayMode::FixedScale { width, height } => {
                        match RdpLaunchResolution::from_dims(width, height) {
                            Some(preset) => (false, preset, None),
                            None => (false, RdpLaunchResolution::Hd1280x720, Some((width, height))),
                        }
                    }
                };
                (
                    format_socket_addr(&h.hostname, h.port),
                    h.display_user(),
                    dyn_en,
                    res,
                    custom,
                    h.enable_clipboard,
                )
            }
            None => (
                String::new(),
                "Administrator".into(),
                true,
                RdpLaunchResolution::Hd1280x720,
                None,
                true,
            ),
        };

        let filter_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("筛选主机"));
        let host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(def_host)
                .placeholder("主机地址:端口（支持 IPv6，如 [::1]:3389）")
        });
        let user_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(def_user)
                .placeholder("账号，支持 DOMAIN\\user")
        });
        let pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("密码（留空自动从保险库读取）")
        });
        let portal_import_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("粘贴 rdp:// 链接或 .rdp 文件内容")
        });
        let rdpdr_dir_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入要共享的单个本地文件夹路径")
        });
        let edit_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("主机名称，如 财务办公机 Windows 11")
        });
        let edit_host_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("地址:端口，如 192.168.1.20:3389")
        });
        let edit_user_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("账号，支持 DOMAIN\\user")
        });

        let sub_pass_enter = cx.subscribe_in(
            &pass_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    let vault = this.vault.clone();
                    let wake = this.wake_notify.clone();
                    this.rdp
                        .open_live_ironrdp_window(&vault, wake, false, window, cx);
                    this.sync_vault_state();
                    cx.notify();
                }
            },
        );
        let sub_share_enter = cx.subscribe_in(
            &rdpdr_dir_input,
            window,
            |this, _, event: &InputEvent, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.rdp.apply_rdpdr_folder_grant(cx);
                    cx.notify();
                }
            },
        );
        let sub_edit_name = cx.subscribe_in(
            &edit_name_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.rdp.save_host_drawer(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_edit_host = cx.subscribe_in(
            &edit_host_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.rdp.save_host_drawer(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_edit_user = cx.subscribe_in(
            &edit_user_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.rdp.save_host_drawer(window, cx);
                    cx.notify();
                }
            },
        );

        let clipboard_policy = ClipboardPolicy {
            enabled: init_clip,
            ..Default::default()
        };

        Self {
            assets_path,
            ssh_assets_path,
            temp_dir,
            store,
            ssh_store,
            selected_host_id,
            selected_ssh_tunnel_id,
            launch_res: init_res,
            custom_fixed_res: init_custom_res,
            dynamic_resize_enabled: init_dyn,
            keymap: RdpKeymapConfig::default(),
            clipboard_policy,
            folder_policy: RdpdrFolderPolicy::disabled(),
            filter_input,
            host_input,
            user_input,
            pass_input,
            portal_import_input,
            rdpdr_dir_input,
            host_drawer_open: false,
            editing_host_id: None,
            edit_name_input,
            edit_host_input,
            edit_user_input,
            edit_env: "dev".into(),
            edit_project_id: None,
            edit_ssh_tunnel_id: None,
            host_drawer_error: None,
            share_drawer_open: false,
            share_drawer_error: None,
            import_drawer_open: false,
            import_drawer_error: None,
            confirm_delete_host_id: None,
            pending_prod_share_confirm: false,
            active_sessions: Vec::new(),
            pinned_fp_updates: Arc::new(Mutex::new(Vec::new())),
            feedback: "就绪".into(),
            _subscriptions: vec![
                sub_pass_enter,
                sub_share_enter,
                sub_edit_name,
                sub_edit_host,
                sub_edit_user,
            ],
        }
    }

    pub fn has_open_drawer(&self) -> bool {
        self.share_drawer_open || self.import_drawer_open || self.host_drawer_open
    }

    pub fn close_drawers(&mut self) {
        self.share_drawer_open = false;
        self.import_drawer_open = false;
        self.host_drawer_open = false;
        self.share_drawer_error = None;
        self.import_drawer_error = None;
        self.host_drawer_error = None;
    }

    pub fn clear_sensitive_inputs(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.pass_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
    }

    pub fn selected_asset(&self) -> Option<&RdpAsset> {
        let id = self.selected_host_id.as_deref()?;
        self.store.hosts.iter().find(|h| h.id == id)
    }

    pub fn selected_asset_mut(&mut self) -> Option<&mut RdpAsset> {
        let id = self.selected_host_id.clone()?;
        self.store.hosts.iter_mut().find(|h| h.id == id)
    }

    pub fn connected_session_count(&self) -> usize {
        self.active_sessions
            .iter()
            .filter(|s| s.is_connected())
            .count()
    }

    pub fn prune_closed_sessions(&mut self) {
        self.active_sessions
            .retain(|s| !s.window_closed.load(Ordering::Relaxed));
        if let Ok(mut updates) = self.pinned_fp_updates.lock()
            && !updates.is_empty()
        {
            for (host_id, fp) in updates.drain(..) {
                if let Some(h) = self.store.hosts.iter_mut().find(|h| h.id == host_id) {
                    h.server_cert_fingerprint_sha256 = Some(fp);
                }
            }
        }
    }

    pub fn select_host(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(h) = self.store.hosts.iter().find(|h| h.id == host_id).cloned() else {
            return;
        };
        let switching_host = self.selected_host_id.as_deref() != Some(host_id);
        self.selected_host_id = Some(host_id.to_string());
        self.confirm_delete_host_id = None;
        self.pending_prod_share_confirm = false;

        // Always clear plaintext password buffer on host switch (prevents cross-host credential leak!).
        self.clear_sensitive_inputs(window, cx);

        // Per-host session isolation: revoke any active local folder share when switching hosts!
        if switching_host && self.folder_policy.is_enabled() {
            self.folder_policy.revoke();
            self.rdpdr_dir_input
                .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
            self.share_drawer_error = None;
        }

        let hp = format_socket_addr(&h.hostname, h.port);
        let usr = h.display_user();
        self.host_input
            .update(cx, |inp, cx| inp.set_value(hp.clone(), window, cx));
        self.user_input
            .update(cx, |inp, cx| inp.set_value(usr.clone(), window, cx));
        self.clipboard_policy.enabled = h.enable_clipboard;
        self.selected_ssh_tunnel_id = h.ssh_tunnel_host_id.clone();

        match h.display_mode {
            RdpDisplayMode::DynamicResize => {
                self.dynamic_resize_enabled = true;
                self.custom_fixed_res = None;
            }
            RdpDisplayMode::FixedScale { width, height } => {
                self.dynamic_resize_enabled = false;
                if let Some(preset) = RdpLaunchResolution::from_dims(width, height) {
                    self.launch_res = preset;
                    self.custom_fixed_res = None;
                } else {
                    self.custom_fixed_res = Some((width, height));
                }
            }
        }

        self.feedback = format!("已选中 {}（{hp} · {usr}）", h.name);
    }

    pub fn open_share_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.import_drawer_open = false;
        self.host_drawer_open = false;
        self.share_drawer_open = true;
        self.share_drawer_error = None;
        self.rdpdr_dir_input
            .update(cx, |inp, cx| inp.focus(window, cx));
    }

    pub fn open_import_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.share_drawer_open = false;
        self.host_drawer_open = false;
        self.import_drawer_open = true;
        self.import_drawer_error = None;
        self.portal_import_input
            .update(cx, |inp, cx| inp.focus(window, cx));
    }

    pub fn open_new_host_drawer(
        &mut self,
        default_project_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.close_drawers();
        if let Ok(fresh) = SshAssetStore::load_or_starter(&self.ssh_assets_path) {
            self.ssh_store = fresh;
        }
        self.host_drawer_open = true;
        self.editing_host_id = None;
        self.edit_env = "dev".into();
        self.edit_project_id = default_project_id;
        self.edit_ssh_tunnel_id = None;
        self.edit_name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.edit_host_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.edit_user_input
            .update(cx, |i, cx| i.set_value("Administrator", window, cx));
        self.edit_name_input.update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn open_edit_host_drawer(
        &mut self,
        default_project_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(h) = self.selected_asset().cloned() else {
            self.open_new_host_drawer(default_project_id, window, cx);
            return;
        };
        self.close_drawers();
        if let Ok(fresh) = SshAssetStore::load_or_starter(&self.ssh_assets_path) {
            self.ssh_store = fresh;
        }
        self.host_drawer_open = true;
        self.editing_host_id = Some(h.id.clone());
        self.edit_env = if h.is_prod() {
            "prod".into()
        } else if matches!(
            h.env.to_ascii_lowercase().as_str(),
            "stage" | "staging" | "uat"
        ) {
            "staging".into()
        } else {
            "dev".into()
        };
        self.edit_project_id = h.project_id.clone();
        self.edit_ssh_tunnel_id = h.ssh_tunnel_host_id.clone();
        self.edit_name_input
            .update(cx, |i, cx| i.set_value(h.name.clone(), window, cx));
        self.edit_host_input.update(cx, |i, cx| {
            i.set_value(format_socket_addr(&h.hostname, h.port), window, cx)
        });
        self.edit_user_input
            .update(cx, |i, cx| i.set_value(h.display_user(), window, cx));
        self.edit_name_input.update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn save_host_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let name_raw = self.edit_name_input.read(cx).value().trim().to_string();
        let host_raw = self.edit_host_input.read(cx).value().trim().to_string();
        let user_raw = self.edit_user_input.read(cx).value().trim().to_string();

        let (hostname, port) = match parse_host_port(&host_raw, 3389) {
            Ok(hp) => hp,
            Err(err) => {
                self.host_drawer_error = Some(format!("{err}"));
                return;
            }
        };
        let (domain, username) = match parse_domain_user(&user_raw) {
            Ok(du) => du,
            Err(err) => {
                self.host_drawer_error = Some(err);
                return;
            }
        };
        let name = if name_raw.is_empty() {
            format_socket_addr(&hostname, port)
        } else {
            name_raw
        };

        if let Some(edit_id) = self.editing_host_id.clone()
            && let Some(existing) = self.store.hosts.iter_mut().find(|h| h.id == edit_id)
        {
            let addr_changed =
                !existing.hostname.eq_ignore_ascii_case(&hostname) || existing.port != port;
            existing.name = name.clone();
            existing.hostname = hostname;
            existing.port = port;
            existing.domain = domain;
            existing.username = username;
            existing.env = self.edit_env.clone();
            existing.project_id = self.edit_project_id.clone();
            existing.ssh_tunnel_host_id = self.edit_ssh_tunnel_id.clone();
            if addr_changed {
                // Host endpoint changed -> clear stale TOFU pin so the new endpoint is verified fresh.
                existing.server_cert_fingerprint_sha256 = None;
            }
            let _ = self.store.save(&self.assets_path);
            self.host_drawer_open = false;
            self.host_drawer_error = None;
            self.select_host(&edit_id, window, cx);
            self.feedback = format!("已更新主机「{name}」");
            return;
        }

        let new_id = format!("rdp_custom_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let group = if self.edit_env == "prod" {
            "production/windows"
        } else {
            "custom/windows"
        };
        let asset = RdpAsset {
            id: new_id.clone(),
            name: name.clone(),
            group: group.into(),
            env: self.edit_env.clone(),
            project_id: self.edit_project_id.clone(),
            tags: vec!["windows".into(), self.edit_env.clone()],
            hostname,
            port,
            domain,
            username,
            auth_secret_id: None,
            ssh_tunnel_host_id: self.edit_ssh_tunnel_id.clone(),
            server_cert_fingerprint_sha256: None,
            quality: RdpQualityPreset::Balanced,
            display_mode: RdpDisplayMode::DynamicResize,
            enable_clipboard: true,
            shared_folder: None,
            prefer_native_client: false,
            gateway_hostname: None,
        };
        self.store.hosts.push(asset);
        let _ = self.store.save(&self.assets_path);
        self.host_drawer_open = false;
        self.host_drawer_error = None;
        self.select_host(&new_id, window, cx);
        self.feedback = format!("已新增远程主机「{name}」");
    }

    fn build_effective_asset(&self, cx: &Context<AtelierApp>) -> Result<RdpAsset, String> {
        let raw_hp = self.host_input.read(cx).value().to_string();
        let raw_user = self.user_input.read(cx).value().to_string();
        resolve_effective_asset(
            self.selected_asset(),
            &raw_hp,
            &raw_user,
            self.clipboard_policy.enabled,
            self.selected_ssh_tunnel_id.clone(),
            self.launch_res,
            self.custom_fixed_res,
            self.dynamic_resize_enabled,
        )
    }

    pub fn save_current_as_host(
        &mut self,
        default_project_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let mut asset = match self.build_effective_asset(cx) {
            Ok(a) => a,
            Err(err) => {
                self.feedback = err;
                return;
            }
        };

        // If an existing host already matches this hostname:port, update it in place.
        if let Some(existing) = self
            .store
            .hosts
            .iter_mut()
            .find(|h| h.hostname.eq_ignore_ascii_case(&asset.hostname) && h.port == asset.port)
        {
            existing.domain = asset.domain;
            existing.username = asset.username;
            existing.enable_clipboard = asset.enable_clipboard;
            existing.ssh_tunnel_host_id = asset.ssh_tunnel_host_id;
            existing.display_mode = asset.display_mode;
            let id = existing.id.clone();
            let name = existing.name.clone();
            let _ = self.store.save(&self.assets_path);
            self.select_host(&id, window, cx);
            self.feedback = format!("已更新主机「{name}」");
            return;
        }

        // Brand-new host: guaranteed clean `auth_secret_id = None` and `env = "dev"`.
        asset.id = format!("rdp_custom_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        asset.name = format!(
            "Windows 主机 ({})",
            format_socket_addr(&asset.hostname, asset.port)
        );
        asset.group = "custom/windows".into();
        asset.env = "dev".into();
        asset.project_id = default_project_id;
        asset.auth_secret_id = None;
        asset.server_cert_fingerprint_sha256 = None;
        let id = asset.id.clone();
        let name = asset.name.clone();
        self.store.hosts.push(asset);
        let _ = self.store.save(&self.assets_path);
        self.select_host(&id, window, cx);
        self.feedback = format!("已新增主机「{name}」");
    }

    pub fn delete_host(
        &mut self,
        host_id: &str,
        vault: &Arc<Mutex<VaultManager>>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.confirm_delete_host_id = None;
        self.pending_prod_share_confirm = false;
        let removed_secret_id = self
            .store
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .and_then(|h| h.auth_secret_id.clone());

        let before = self.store.hosts.len();
        self.store.hosts.retain(|h| h.id != host_id);
        if self.store.hosts.len() == before {
            return;
        }
        let _ = self.store.save(&self.assets_path);

        // Clean up orphaned Vault secret if no remaining host references it.
        if let Some(sid) = removed_secret_id {
            let still_referenced = self
                .store
                .hosts
                .iter()
                .any(|h| h.auth_secret_id.as_deref() == Some(sid.as_str()));
            if !still_referenced
                && let Ok(mut v) = vault.lock()
            {
                let _ = v.check_idle_lock();
                if !v.is_locked() {
                    let _ = v.delete_secret(&sid);
                }
            }
        }

        self.clear_sensitive_inputs(window, cx);
        if self.selected_host_id.as_deref() == Some(host_id) {
            self.folder_policy.revoke();
            self.rdpdr_dir_input
                .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
            if let Some(first_id) = self.store.hosts.first().map(|h| h.id.clone()) {
                self.select_host(&first_id, window, cx);
            } else {
                self.selected_host_id = None;
                self.host_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.user_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            }
        }
        self.feedback = "已删除该远程主机及相关凭据".into();
    }

    pub fn reset_selected_host_fingerprint(&mut self) {
        if let Some(a) = self.selected_asset_mut() {
            a.server_cert_fingerprint_sha256 = None;
            let name = a.name.clone();
            let _ = self.store.save(&self.assets_path);
            self.feedback = format!("已重置「{name}」的证书指纹记录，下次连接将重新校验");
        }
    }

    /// Save the password input securely into `atelier-vault` (`SecretScope::Rdp`, zero plaintext on disk).
    /// Strictly scopes the Vault entry to the typed `(hostname, port)` — NEVER overwrites another host's secret!
    pub fn save_password_to_vault(
        &mut self,
        vault: &Arc<Mutex<VaultManager>>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let pw = self
            .pass_input
            .read(cx)
            .value()
            .replace(['\r', '\n'], "");
        if pw.is_empty() {
            self.feedback = "请先输入要保存到保险库的登录密码".into();
            self.pass_input.update(cx, |inp, cx| inp.focus(window, cx));
            return;
        }
        let effective = match self.build_effective_asset(cx) {
            Ok(a) => a,
            Err(err) => {
                self.feedback = err;
                return;
            }
        };

        // Match ONLY the host with the exact same (hostname, port) so typing a new IP NEVER
        // overwrites the previously selected prod host's Vault secret!
        let matched_idx = self.store.hosts.iter().position(|h| {
            h.hostname.eq_ignore_ascii_case(&effective.hostname) && h.port == effective.port
        });

        let (existing_id, host_label) = match matched_idx {
            Some(idx) => {
                let h = &self.store.hosts[idx];
                (
                    h.auth_secret_id.clone(),
                    format!("{} ({})", h.name, format_socket_addr(&h.hostname, h.port)),
                )
            }
            None => (
                None,
                format_socket_addr(&effective.hostname, effective.port),
            ),
        };
        let label = format!("远程桌面 · {host_label}");

        let res = {
            let Ok(mut v) = vault.lock() else {
                self.feedback = "保险库暂不可用".into();
                return;
            };
            let _ = v.check_idle_lock();
            if v.is_locked() && v.is_os_keyring_enabled() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            v.put_secret(existing_id, label, SecretScope::Rdp, SecretValue::new(pw))
        };

        match res {
            Ok(meta) => {
                let target_id = if let Some(idx) = matched_idx {
                    let a = &mut self.store.hosts[idx];
                    a.domain = effective.domain;
                    a.username = effective.username;
                    a.auth_secret_id = Some(meta.id);
                    a.id.clone()
                } else {
                    let new_id = format!("rdp_custom_{}", &uuid::Uuid::new_v4().to_string()[..8]);
                    let mut created = effective;
                    created.id = new_id.clone();
                    created.name = format!(
                        "Windows 主机 ({})",
                        format_socket_addr(&created.hostname, created.port)
                    );
                    created.env = "dev".into();
                    created.auth_secret_id = Some(meta.id);
                    self.store.hosts.push(created);
                    new_id
                };
                let _ = self.store.save(&self.assets_path);
                self.selected_host_id = Some(target_id);
                self.clear_sensitive_inputs(window, cx);
                self.feedback = "密码已加密存入保险库，下次留空即可直接连接".into();
            }
            Err(err) => {
                self.feedback = format!("写入保险库失败（请先到「设置 → 保险库」解锁）：{err}");
            }
        }
    }

    pub fn import_portal_target(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) -> bool {
        let raw = self.portal_import_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            let msg = "请先粘贴 rdp:// 链接或 .rdp 文件内容".to_string();
            self.import_drawer_error = Some(msg.clone());
            self.feedback = msg;
            return false;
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
                let label = format!(
                    "{} ({})",
                    asset.name,
                    format_socket_addr(&asset.hostname, asset.port)
                );
                self.store.hosts.insert(0, asset);
                let _ = self.store.save(&self.assets_path);
                self.select_host(&id, window, cx);
                self.clear_sensitive_inputs(window, cx);
                self.portal_import_input
                    .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
                self.import_drawer_error = None;
                self.feedback = format!("已导入 {label}，已自动剥离整盘映射");
                true
            }
            Err(err) => {
                let msg = format!("解析失败：{err}");
                self.import_drawer_error = Some(msg.clone());
                self.feedback = msg;
                false
            }
        }
    }

    /// Open a BRAND-NEW dedicated native OS window running a live pure-Rust `IronRDP` session.
    #[allow(clippy::too_many_arguments)]
    pub fn open_live_ironrdp_window(
        &mut self,
        vault: &Arc<Mutex<VaultManager>>,
        host_wake: Arc<Notify>,
        bypass_prod_share_confirm: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let asset = match self.build_effective_asset(cx) {
            Ok(a) => a,
            Err(err) => {
                self.feedback = err.clone();
                if err.contains("用户") {
                    self.user_input.update(cx, |inp, cx| inp.focus(window, cx));
                } else {
                    self.host_input.update(cx, |inp, cx| inp.focus(window, cx));
                }
                return;
            }
        };

        // Focus existing live session window for this host instead of spawning duplicate windows.
        let target_key = format_socket_addr(&asset.hostname, asset.port);
        if let Some(existing_id) = self
            .active_sessions
            .iter()
            .find(|s| s.host_port == target_key && !s.window_closed.load(Ordering::Relaxed))
            .map(|s| s.id.clone())
        {
            self.focus_session_window(&existing_id, cx);
            self.feedback = format!("已切换到已打开的远程桌面窗口：{}", asset.name);
            return;
        }

        // Safety gate: require explicit confirmation before exposing a local shared folder to a prod host!
        if asset.is_prod() && self.folder_policy.is_enabled() && !bypass_prod_share_confirm {
            self.pending_prod_share_confirm = true;
            self.feedback = "当前正在连接生产主机且已开启共享目录，请先在上方确认是否继续共享".into();
            return;
        }
        self.pending_prod_share_confirm = false;

        // 1. Resolve RDP password: typed input first (and clear plaintext input immediately!),
        //    else auto-fetch from `atelier-vault` (`vault:rdp`), else explicitly prompt user.
        let typed_pw = self
            .pass_input
            .read(cx)
            .value()
            .replace(['\r', '\n'], "");
        if !typed_pw.is_empty() {
            self.clear_sensitive_inputs(window, cx);
        }

        let password = if !typed_pw.is_empty() {
            Zeroizing::new(typed_pw)
        } else if let Some(sec_id) = asset.auth_secret_id.as_deref() {
            let fetched = vault.lock().ok().and_then(|mut v| {
                let _ = v.check_idle_lock();
                if v.is_locked() && v.is_os_keyring_enabled() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                v.get_secret_for_module(sec_id, &[PermissionScope::VaultRdp])
                    .ok()
                    .map(|sv| Zeroizing::new(sv.expose().to_owned()))
            });
            match fetched {
                Some(pw) => pw,
                None => {
                    self.feedback =
                        "保险库已锁定或未找到该主机密码，请先到「设置 → 保险库」解锁或直接输入密码"
                            .into();
                    self.pass_input.update(cx, |inp, cx| inp.focus(window, cx));
                    return;
                }
            }
        } else {
            self.feedback = "请输入登录密码，或先点击「存入保险库」保存后再连接".into();
            self.pass_input.update(cx, |inp, cx| inp.focus(window, cx));
            return;
        };

        // 2. Resolve optional `mod-ssh` tunnel (reload fresh `ssh_assets.toml` first so cache is never stale!)
        let ssh_tunnel = if let Some(ssh_id) = asset.ssh_tunnel_host_id.as_deref() {
            if let Ok(fresh) = SshAssetStore::load_or_starter(&self.ssh_assets_path) {
                self.ssh_store = fresh;
            }
            let Some(ssh_host) = self.ssh_store.hosts.iter().find(|h| h.id == ssh_id).cloned()
            else {
                self.feedback = "未找到关联的 SSH 跳板机，请重新选择隧道主机或切换为直连".into();
                return;
            };
            let ssh_gateway = ssh_host
                .gateway_id
                .as_deref()
                .and_then(|gid| self.ssh_store.find_gateway(gid))
                .cloned();
            let ssh_profile = ssh_host
                .auth_profile_id
                .as_deref()
                .and_then(|aid| self.ssh_store.find_auth(aid))
                .cloned();

            let fetch_ssh_vault_secret = |sid: &str| -> Result<Zeroizing<String>, String> {
                let Ok(mut v) = vault.lock() else {
                    return Err("保险库暂不可用，无法读取 SSH 跳板机凭据".into());
                };
                let _ = v.check_idle_lock();
                if v.is_locked() && v.is_os_keyring_enabled() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                if v.is_locked() {
                    return Err(format!(
                        "SSH 跳板机「{}」的凭据位于保险库，请先到「设置 → 保险库」解锁",
                        ssh_host.name
                    ));
                }
                v.get_secret_for_module(sid, &[PermissionScope::VaultSsh])
                    .map(|sv| Zeroizing::new(sv.expose().to_owned()))
                    .map_err(|_| {
                        format!(
                            "未在保险库中找到 SSH 跳板机「{}」的凭据，请先在 SSH 模块检查认证配置",
                            ssh_host.name
                        )
                    })
            };

            let ssh_auth = match ssh_profile.as_ref().map(|p| p.method) {
                Some(AuthMethod::SshAgent) => SshAuthSecret::SshAgent,
                Some(AuthMethod::VaultKey) => {
                    let Some(sid) = ssh_profile.as_ref().and_then(|p| p.secret_id.as_deref()) else {
                        self.feedback = format!(
                            "SSH 跳板机「{}」未绑定私钥凭据，请先在 SSH 模块配置",
                            ssh_host.name
                        );
                        return;
                    };
                    match fetch_ssh_vault_secret(sid) {
                        Ok(pem) => SshAuthSecret::PrivateKey {
                            pem,
                            passphrase: None,
                        },
                        Err(msg) => {
                            self.feedback = msg;
                            return;
                        }
                    }
                }
                Some(AuthMethod::VaultPassword) => {
                    let Some(sid) = ssh_profile.as_ref().and_then(|p| p.secret_id.as_deref()) else {
                        self.feedback = format!(
                            "SSH 跳板机「{}」未绑定密码凭据，请先在 SSH 模块配置",
                            ssh_host.name
                        );
                        return;
                    };
                    match fetch_ssh_vault_secret(sid) {
                        Ok(pw) => SshAuthSecret::Password(pw),
                        Err(msg) => {
                            self.feedback = msg;
                            return;
                        }
                    }
                }
                Some(AuthMethod::KeyboardInteractive) => {
                    let pw = match ssh_profile.as_ref().and_then(|p| p.secret_id.as_deref()) {
                        Some(sid) => match fetch_ssh_vault_secret(sid) {
                            Ok(p) => Some(p),
                            Err(msg) => {
                                self.feedback = msg;
                                return;
                            }
                        },
                        None => None,
                    };
                    SshAuthSecret::KeyboardInteractive { password: pw }
                }
                None => {
                    if let Some(ref key_path) = ssh_host.identity_file {
                        match std::fs::read_to_string(key_path) {
                            Ok(pem) => SshAuthSecret::PrivateKey {
                                pem: Zeroizing::new(pem),
                                passphrase: None,
                            },
                            Err(_) => {
                                self.feedback = format!(
                                    "无法读取 SSH 跳板机「{}」的本地密钥文件",
                                    ssh_host.name
                                );
                                return;
                            }
                        }
                    } else {
                        SshAuthSecret::SshAgent
                    }
                }
            };

            Some(ResolvedSshTunnel {
                ssh_host,
                ssh_gateway,
                ssh_auth,
            })
        } else {
            None
        };

        let (req_w, req_h) = match asset.display_mode {
            RdpDisplayMode::FixedScale { width, height } => (width, height),
            RdpDisplayMode::DynamicResize => self.launch_res.dims(),
        };

        let session_opts = RdpSessionOptions {
            desktop_width: req_w,
            desktop_height: req_h,
            keymap: self.keymap,
            clipboard_policy: self.clipboard_policy.clone(),
            folder_policy: self.folder_policy.clone(),
            temp_dir: self.temp_dir.clone(),
        };

        let handle = open_dedicated_rdp_window(
            asset.clone(),
            Box::new(LiveIronRdpLaunch {
                password,
                options: session_opts,
                ssh_tunnel,
            }),
            self.keymap,
            self.clipboard_policy.clone(),
            self.dynamic_resize_enabled,
            self.temp_dir.clone(),
            self.assets_path.clone(),
            self.pinned_fp_updates.clone(),
            host_wake,
            cx,
        );
        self.active_sessions.push(handle);
        self.feedback = format!(
            "已在新窗口发起连接：{}（{}×{} · 剪贴板 {} · 共享目录 {}）",
            format_socket_addr(&asset.hostname, asset.port),
            req_w,
            req_h,
            if self.clipboard_policy.enabled { "开" } else { "关" },
            self.folder_policy
                .active_grant()
                .map(|g| g.share_name.as_str())
                .unwrap_or("关")
        );
    }

    pub fn launch_native_fallback(&mut self, cx: &Context<AtelierApp>) {
        let asset = match self.build_effective_asset(cx) {
            Ok(a) => a,
            Err(err) => {
                self.feedback = err;
                return;
            }
        };
        if asset.ssh_tunnel_host_id.is_some() {
            self.feedback = "当前主机已配置 SSH 跳板隧道，系统客户端无法复用内置 SSH 隧道。请点击「打开远程桌面」连接，或先切换为「直连」模式".into();
            return;
        }
        match prepare_native_launch(
            &asset,
            &asset.hostname,
            asset.port,
            &self.folder_policy,
            &self.temp_dir,
        ) {
            Ok(plan) => match spawn_native_client(&plan) {
                Ok(_) => {
                    if plan.folder_share_stripped_for_safety {
                        self.feedback = "已拉起系统远程桌面客户端（系统客户端不支持只读共享目录，为防止远端改写本机文件，本次已自动关闭目录共享）".into();
                    } else {
                        self.feedback = "已拉起系统远程桌面客户端".into();
                    }
                }
                Err(err) => {
                    self.feedback = format!("拉起系统远程桌面客户端失败：{err}");
                }
            },
            Err(err) => {
                self.feedback = format!("准备系统客户端配置失败：{err}");
            }
        }
    }

    pub fn apply_rdpdr_folder_grant(&mut self, cx: &Context<AtelierApp>) {
        let dir = self.rdpdr_dir_input.read(cx).value().trim().to_string();
        if dir.is_empty() {
            self.folder_policy.revoke();
            self.share_drawer_error = None;
            self.pending_prod_share_confirm = false;
            self.feedback = "已关闭共享文件夹".into();
            return;
        }
        match self
            .folder_policy
            .grant_single_folder(&dir, "atelier_share", true)
        {
            Ok(grant) => {
                self.share_drawer_error = None;
                self.feedback = format!(
                    "已为当前主机授权单一只读交换目录（连接后可在远端访问 \\\\tsclient\\{}）",
                    grant.share_name
                );
            }
            Err(err) => {
                let msg = format!("{err}");
                self.share_drawer_error = Some(msg.clone());
                self.feedback = msg;
            }
        }
    }

    pub fn terminate_and_close_session(&mut self, session_id: &str, cx: &mut Context<AtelierApp>) {
        if let Some(pos) = self.active_sessions.iter().position(|s| s.id == session_id) {
            let sess = self.active_sessions.remove(pos);
            sess.window_closed.store(true, Ordering::Relaxed);
            sess.terminate();
            if let Some(wh) = sess.window_handle {
                let _ = cx.update_window(wh, |_, w, _| w.remove_window());
            }
            self.feedback = format!("已断开并关闭「{}」会话窗口", sess.title);
        }
    }

    pub fn focus_session_window(&mut self, session_id: &str, cx: &mut Context<AtelierApp>) {
        if let Some(sess) = self.active_sessions.iter().find(|s| s.id == session_id)
            && let Some(wh) = sess.window_handle
        {
            let _ = cx.update_window(wh, |_, w, _| w.activate_window());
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

struct LiveIronRdpLaunch {
    password: Zeroizing<String>,
    options: RdpSessionOptions,
    ssh_tunnel: Option<ResolvedSshTunnel>,
}

struct RdpReconnectContext {
    password: Zeroizing<String>,
    options: RdpSessionOptions,
    ssh_tunnel: Option<ResolvedSshTunnel>,
    temp_dir: PathBuf,
    assets_path: PathBuf,
    pinned_fp_updates: Arc<Mutex<Vec<(String, String)>>>,
}

#[allow(clippy::too_many_arguments)]
fn open_dedicated_rdp_window(
    asset: RdpAsset,
    launch: Box<LiveIronRdpLaunch>,
    keymap: RdpKeymapConfig,
    clipboard_policy: ClipboardPolicy,
    dynamic_resize_enabled: bool,
    temp_dir: PathBuf,
    assets_path: PathBuf,
    pinned_fp_updates: Arc<Mutex<Vec<(String, String)>>>,
    host_wake: Arc<Notify>,
    cx: &mut Context<AtelierApp>,
) -> ActiveRdpSessionHandle {
    let session_id = uuid::Uuid::new_v4().to_string();
    let title = asset.name.clone();
    let host_port = format_socket_addr(&asset.hostname, asset.port);
    let username = asset.display_user();
    let is_prod = asset.is_prod();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (stop_tx_raw, stop_rx) = watch::channel(false);
    let stop_tx = Arc::new(Mutex::new(stop_tx_raw));
    let window_closed = Arc::new(AtomicBool::new(false));
    let telemetry = Arc::new(Mutex::new(RdpFrameTelemetry::default()));
    let window_wake = Arc::new(Notify::new());

    let init_w = launch.options.desktop_width;
    let init_h = launch.options.desktop_height;

    let win_w = (init_w as f32).min(1680.0);
    let win_h = (init_h as f32 + 72.0 + if asset.is_prod() { 36.0 } else { 0.0 }).min(1000.0);

    let win_title = if asset.is_prod() {
        format!(
            "[生产] Atelier 远程桌面 — {} ({}) · {}",
            asset.name,
            host_port,
            asset.display_user()
        )
    } else {
        format!(
            "Atelier 远程桌面 — {} ({}) · {}",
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

    let reconnect_ctx = RdpReconnectContext {
        password: launch.password.clone(),
        options: launch.options.clone(),
        ssh_tunnel: launch.ssh_tunnel.as_ref().map(|t| t.clone_for_reconnect()),
        temp_dir: temp_dir.clone(),
        assets_path,
        pinned_fp_updates,
    };

    let (input_tx, input_rx) = mpsc::unbounded_channel::<RdpInputEvent>();
    spawn_live_ironrdp_thread(
        asset.clone(),
        launch.password,
        launch.options,
        launch.ssh_tunnel,
        temp_dir,
        stop_flag.clone(),
        stop_rx,
        input_rx,
        telemetry.clone(),
        window_wake.clone(),
        host_wake.clone(),
    );

    let view_telemetry = telemetry.clone();
    let view_stop_flag = stop_flag.clone();
    let view_stop_tx = stop_tx.clone();
    let view_window_closed = window_closed.clone();
    let view_window_wake = window_wake.clone();
    let view_host_wake = host_wake.clone();

    let win_handle = cx
        .open_window(options, move |window, cx| {
            let view = cx.new(|cx| {
                RdpSessionWindowView::new(
                    asset.clone(),
                    init_w,
                    init_h,
                    keymap,
                    clipboard_policy,
                    dynamic_resize_enabled,
                    view_telemetry,
                    view_stop_flag,
                    view_stop_tx,
                    view_window_closed,
                    Some(input_tx),
                    view_window_wake,
                    view_host_wake,
                    reconnect_ctx,
                    window,
                    cx,
                )
            });
            cx.new(|cx| Root::new(view, window, cx))
        })
        .ok()
        .map(Into::into);

    ActiveRdpSessionHandle {
        id: session_id,
        title,
        host_port,
        username,
        is_prod,
        telemetry,
        stop_flag,
        stop_tx,
        window_wake,
        window_closed,
        window_handle: win_handle,
    }
}

enum RdpLoopEvent {
    Stop,
    Input(RdpInputEvent),
    ClipTick,
    ServerPdu(anyhow::Result<IncomingRdpPdu>),
}

#[allow(clippy::too_many_arguments)]
fn spawn_live_ironrdp_thread(
    asset: RdpAsset,
    password: Zeroizing<String>,
    options: RdpSessionOptions,
    ssh_tunnel: Option<ResolvedSshTunnel>,
    temp_dir: PathBuf,
    stop: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
    mut input_rx: mpsc::UnboundedReceiver<RdpInputEvent>,
    telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    window_wake: Arc<Notify>,
    host_wake: Arc<Notify>,
) {
    let shm_path = temp_dir.join(format!("rdp_live_{}.shm", uuid::Uuid::new_v4()));
    let addr_label = format_socket_addr(&asset.hostname, asset.port);

    if let Ok(mut t) = telemetry.lock() {
        t.state = RdpConnState::Connecting;
        t.cert_mismatch = None;
        t.security_mode = None;
        t.shm_path = None;
        t.seq = 0;
        t.mode_label = if ssh_tunnel.is_some() {
            "建立 SSH 隧道中".into()
        } else {
            "正在握手".into()
        };
        t.status_text = format!("正在连接 {addr_label}（{}）", asset.display_user());
    }
    window_wake.notify_one();
    host_wake.notify_one();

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
                let tunnel_broker = TunnelBroker::default();
                let mut _ssh_keepalive: Option<LiveSshSession> = None;
                let mut created_shm_files: Vec<PathBuf> = Vec::new();

                let target = if let Some(tun) = ssh_tunnel {
                    let ssh_res = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => return,
                        res = LiveSshSession::connect_host(
                            &tun.ssh_host,
                            tun.ssh_gateway.as_ref(),
                            tun.ssh_auth,
                            None,
                        ) => res,
                    };
                    let ssh_sess = match ssh_res {
                        Ok(s) => s,
                        Err(err) => {
                            if let Ok(mut t) = telemetry.lock() {
                                t.state = RdpConnState::Failed;
                                t.mode_label = "SSH 隧道失败".into();
                                t.status_text = format!("建立 SSH 跳板隧道失败：{err:#}");
                            }
                            window_wake.notify_one();
                            host_wake.notify_one();
                            return;
                        }
                    };
                    let active_tun = match tunnel_broker
                        .open_tunnel(
                            "mod-rdp",
                            ssh_sess.handle(),
                            asset.hostname.clone(),
                            asset.port,
                        )
                        .await
                    {
                        Ok(info) => info,
                        Err(err) => {
                            if let Ok(mut t) = telemetry.lock() {
                                t.state = RdpConnState::Failed;
                                t.mode_label = "端口转发失败".into();
                                t.status_text = format!("开启本地端口转发失败：{err:#}");
                            }
                            window_wake.notify_one();
                            host_wake.notify_one();
                            return;
                        }
                    };
                    let local_port = active_tun
                        .local_bind
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse::<u16>().ok())
                        .unwrap_or(asset.port);
                    if let Ok(mut t) = telemetry.lock() {
                        t.mode_label = "隧道就绪 · 正在握手".into();
                        t.active_tunnel_bind = Some(active_tun.local_bind.clone());
                    }
                    window_wake.notify_one();
                    _ssh_keepalive = Some(ssh_sess);
                    RdpDialTarget::via_ssh_tunnel(&asset, local_port)
                } else {
                    RdpDialTarget::direct(&asset)
                };

                let connect_fut = tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        let _ = tunnel_broker.reclaim_for_module("mod-rdp").await;
                        return;
                    }
                    res = tokio::time::timeout(
                        Duration::from_secs(25),
                        LiveIronRdpSession::connect_with_options(&asset, &target, password, options),
                    ) => res,
                };
                if stop.load(Ordering::Relaxed) {
                    let _ = tunnel_broker.reclaim_for_module("mod-rdp").await;
                    return;
                }
                match connect_fut {
                    Ok(Ok(mut session)) => {
                        let w = session.desktop_width as u32;
                        let h = session.desktop_height as u32;
                        let fp = session.server_fingerprint_sha256.clone();
                        let sec_mode = session.security_mode;
                        let share = session.rdpdr_active_share.clone();
                        let Ok(mut publisher) =
                            RdpFramebufferPublisher::create("rdp-live", &shm_path, w, h)
                        else {
                            if let Ok(mut t) = telemetry.lock() {
                                t.state = RdpConnState::Failed;
                                t.mode_label = "连接失败".into();
                                t.status_text = "无法初始化本地画面缓冲".into();
                            }
                            window_wake.notify_one();
                            host_wake.notify_one();
                            return;
                        };
                        created_shm_files.push(shm_path.clone());

                        if stop.load(Ordering::Relaxed) {
                            let _ = tunnel_broker.reclaim_for_module("mod-rdp").await;
                            return;
                        }
                        if let Ok(mut t) = telemetry.lock() {
                            t.state = RdpConnState::Connected;
                            t.mode_label = "已连接".into();
                            t.shm_path = Some(shm_path.clone());
                            t.width = w;
                            t.height = h;
                            t.server_fingerprint = Some(fp.clone());
                            t.security_mode = Some(sec_mode);
                            t.active_share_name = share;
                            t.status_text = if sec_mode.is_downgraded() {
                                format!(
                                    "已连接 {addr_label} ({w}×{h}) · 注意：当前为纯 TLS 连接（未启用 NLA）"
                                )
                            } else {
                                format!("已连接 {addr_label} ({w}×{h}) · {}", sec_mode.label())
                            };
                        }
                        window_wake.notify_one();
                        host_wake.notify_one();

                        let mut cur_w = w;
                        let mut cur_h = h;
                        // Calm background clipboard polling (1200ms); `Cmd+V` / `Ctrl+V` and window
                        // activation trigger immediate text+image sync without idle CPU waste.
                        let mut clip_tick = tokio::time::interval(Duration::from_millis(1200));
                        clip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        let mut clip_tick_count: u32 = 0;

                        while !stop.load(Ordering::Relaxed) {
                            // Every arm inside `tokio::select!` is strictly cancel-safe:
                            // `read_next_pdu()` ONLY reads into `Framed`'s internal buffer, while
                            // ALL writes, `DeactivateAll` reactivation, and flushes run AFTER select!
                            let loop_evt = tokio::select! {
                                biased;
                                _ = stop_rx.changed() => RdpLoopEvent::Stop,
                                Some(evt) = input_rx.recv() => RdpLoopEvent::Input(evt),
                                _ = clip_tick.tick() => RdpLoopEvent::ClipTick,
                                pdu = session.read_next_pdu() => RdpLoopEvent::ServerPdu(pdu),
                            };

                            match loop_evt {
                                RdpLoopEvent::Stop => break,
                                RdpLoopEvent::Input(evt) => {
                                    match session.send_input_event(evt, &mut publisher).await {
                                        Ok(Some(sig)) => {
                                            if !stop.load(Ordering::Relaxed)
                                                && let Ok(mut t) = telemetry.lock()
                                            {
                                                t.seq = sig.frame_seq;
                                                t.dirty_rect_count = sig.dirty_rects.len();
                                            }
                                            window_wake.notify_one();
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            if !stop.load(Ordering::Relaxed)
                                                && let Ok(mut t) = telemetry.lock()
                                            {
                                                t.status_text = format!("输入控制异常：{err:#}");
                                            }
                                            window_wake.notify_one();
                                        }
                                    }
                                }
                                RdpLoopEvent::ClipTick => {
                                    clip_tick_count = clip_tick_count.wrapping_add(1);
                                    let include_images = cfg!(target_os = "windows")
                                        || clip_tick_count.is_multiple_of(4);
                                    let _ = session
                                        .poll_clipboard_and_flush_with_options(include_images)
                                        .await;
                                }
                                RdpLoopEvent::ServerPdu(Ok(pdu)) => {
                                    match session.process_pdu_and_publish(pdu, &mut publisher).await
                                    {
                                        Ok(maybe_sig) => {
                                            if let Some(sig) = maybe_sig {
                                                if !stop.load(Ordering::Relaxed)
                                                    && let Ok(mut t) = telemetry.lock()
                                                {
                                                    t.seq = sig.frame_seq;
                                                    t.width = sig.width;
                                                    t.height = sig.height;
                                                    t.dirty_rect_count = sig.dirty_rects.len();
                                                }
                                                window_wake.notify_one();
                                            }
                                            let sw = session.desktop_width as u32;
                                            let sh = session.desktop_height as u32;
                                            if (sw != cur_w || sh != cur_h) && sw > 0 && sh > 0 {
                                                let new_shm = shm_path.with_file_name(format!(
                                                    "rdp_live_{}x{}_{}.shm",
                                                    sw,
                                                    sh,
                                                    uuid::Uuid::new_v4()
                                                ));
                                                if let Ok(new_pub) = RdpFramebufferPublisher::create(
                                                    "rdp-live", &new_shm, sw, sh,
                                                ) {
                                                    created_shm_files.push(new_shm.clone());
                                                    publisher = new_pub;
                                                    cur_w = sw;
                                                    cur_h = sh;
                                                    if !stop.load(Ordering::Relaxed)
                                                        && let Ok(mut t) = telemetry.lock()
                                                    {
                                                        t.shm_path = Some(new_shm);
                                                        t.width = sw;
                                                        t.height = sh;
                                                        t.status_text = format!(
                                                            "已连接 {addr_label} ({sw}×{sh}) · 分辨率已平滑切换"
                                                        );
                                                    }
                                                    window_wake.notify_one();
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            if !stop.load(Ordering::Relaxed)
                                                && let Ok(mut t) = telemetry.lock()
                                            {
                                                let friendly =
                                                    format_friendly_rdp_error(&format!("{err:#}"));
                                                t.state = RdpConnState::Disconnected;
                                                t.mode_label = "连接中断".into();
                                                t.shm_path = None;
                                                t.status_text = format!("远程会话结束：{friendly}");
                                            }
                                            window_wake.notify_one();
                                            host_wake.notify_one();
                                            break;
                                        }
                                    }
                                }
                                RdpLoopEvent::ServerPdu(Err(err)) => {
                                    if !stop.load(Ordering::Relaxed)
                                        && let Ok(mut t) = telemetry.lock()
                                    {
                                        let friendly =
                                            format_friendly_rdp_error(&format!("{err:#}"));
                                        t.state = RdpConnState::Disconnected;
                                        t.mode_label = "连接中断".into();
                                        t.shm_path = None;
                                        t.status_text = format!("远程会话结束：{friendly}");
                                    }
                                    window_wake.notify_one();
                                    host_wake.notify_one();
                                    break;
                                }
                            }
                        }
                        // Drop publisher before removing SHM files (critical on Windows!).
                        drop(publisher);
                    }
                    Ok(Err(err)) => {
                        if !stop.load(Ordering::Relaxed)
                            && let Ok(mut t) = telemetry.lock()
                        {
                            t.state = RdpConnState::Failed;
                            if let Some(mismatch) = err.downcast_ref::<RdpCertMismatchError>() {
                                t.cert_mismatch = Some(mismatch.clone());
                                t.mode_label = "服务器证书指纹不匹配".into();
                                t.shm_path = None;
                                t.status_text = mismatch.to_string();
                            } else {
                                let raw = format!("{err:#}");
                                let friendly = format_friendly_rdp_error(&raw);
                                let lower = raw.to_ascii_lowercase();
                                let is_auth_err = lower.contains("0xc000006d")
                                    || lower.contains("status_logon_failure")
                                    || lower.contains("0xc0000234")
                                    || lower.contains("0xc000015b");
                                t.mode_label = if is_auth_err {
                                    "账号或密码错误".into()
                                } else {
                                    "连接失败".into()
                                };
                                t.shm_path = None;
                                t.status_text = friendly;
                            }
                        }
                        window_wake.notify_one();
                        host_wake.notify_one();
                    }
                    Err(_) => {
                        if !stop.load(Ordering::Relaxed)
                            && let Ok(mut t) = telemetry.lock()
                        {
                            t.state = RdpConnState::Failed;
                            t.mode_label = "连接超时".into();
                            t.shm_path = None;
                            t.status_text = format!("连接 {addr_label} 超时（25 秒）");
                        }
                        window_wake.notify_one();
                        host_wake.notify_one();
                    }
                }
                let _ = tunnel_broker.reclaim_for_module("mod-rdp").await;
                for p in created_shm_files {
                    let _ = std::fs::remove_file(p);
                }
            });
        })
        .ok();
}

/// Native OS IME bridge (`EntityInputHandler`) for the independent RDP canvas window so macOS/Windows
/// CJK input methods compose and deliver Unicode text straight to the remote Windows cursor.
struct RdpImeBridge {
    preedit: String,
    window_view: WeakEntity<RdpSessionWindowView>,
}

impl EntityInputHandler for RdpImeBridge {
    fn text_for_range(
        &mut self,
        _range_utf16: std::ops::Range<usize>,
        _adjusted_range: &mut Option<std::ops::Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        Some(self.preedit.clone())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let len = self.preedit.encode_utf16().count();
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<std::ops::Range<usize>> {
        let len = self.preedit.encode_utf16().count();
        (len > 0).then_some(0..len)
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.preedit.is_empty() {
            self.preedit.clear();
            let _ = self.window_view.update(cx, |_, cx| cx.notify());
        }
    }

    fn replace_text_in_range(
        &mut self,
        _range_utf16: Option<std::ops::Range<usize>>,
        new_text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preedit.clear();
        if !new_text.is_empty() {
            let committed = new_text.to_string();
            let _ = self.window_view.update(cx, |view, cx| {
                view.send_input(RdpInputEvent::TypeUnicodeString(committed));
                cx.notify();
            });
        } else {
            let _ = self.window_view.update(cx, |_, cx| cx.notify());
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range_utf16: Option<std::ops::Range<usize>>,
        new_text: &str,
        _new_selected_range_utf16: Option<std::ops::Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preedit = new_text.to_string();
        let _ = self.window_view.update(cx, |_, cx| cx.notify());
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: std::ops::Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(Bounds {
            origin: point(
                element_bounds.origin.x + px(24.0),
                element_bounds.bottom() - px(44.0),
            ),
            size: size(px(120.0), px(24.0)),
        })
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.preedit.encode_utf16().count())
    }
}

/// Dedicated, completely independent OS window rendering a live remote Windows desktop!
pub struct RdpSessionWindowView {
    asset: RdpAsset,
    keymap: RdpKeymapConfig,
    clipboard_policy: ClipboardPolicy,
    dynamic_resize_enabled: bool,
    hidpi_sharp: bool,
    telemetry: Arc<Mutex<RdpFrameTelemetry>>,
    stop_flag: Arc<AtomicBool>,
    stop_tx: Arc<Mutex<watch::Sender<bool>>>,
    window_closed: Arc<AtomicBool>,
    input_tx: Option<mpsc::UnboundedSender<RdpInputEvent>>,
    window_wake: Arc<Notify>,
    host_wake: Arc<Notify>,
    reconnect_ctx: RdpReconnectContext,

    // Floating Chinese / Unicode direct-type bar, split menus & immersive mode
    unicode_bar_open: bool,
    unicode_input: Entity<InputState>,
    ime_bridge: Entity<RdpImeBridge>,
    keys_menu_open: bool,
    display_menu_open: bool,
    toolbar_collapsed: bool,
    confirm_disconnect: bool,
    tofu_banner_dismissed: bool,

    // Wheel accumulator for crisp Windows WHEEL_DELTA (±120) scaling
    wheel_accum: RdpWheelAccumulator,

    // Dynamic resolution debouncer (`MS-RDPEDISP`, 500ms drag-stop debounce + anti-oscillation)
    resize_debouncer: ResizeDebouncer,
    initial_canvas_captured: bool,
    last_observed_viewport: (u16, u16),
    last_sent_resize: Option<(u16, u16)>,
    last_resize_sent_at: Option<Instant>,
    resize_timer_armed: Arc<AtomicBool>,

    canvas_focus: FocusHandle,
    canvas_bounds: Arc<Mutex<Bounds<Pixels>>>,
    cached_frame_seq: u64,
    cached_shm_path: Option<PathBuf>,
    shm_reader: Option<ShmFrameBuffer>,
    scratch_rgba: Vec<u8>,
    current_render_image: Option<Arc<RenderImage>>,
    pending_drop_images: Vec<Arc<RenderImage>>,
    toolbar_hint: Option<(String, Instant)>,
    _subscriptions: Vec<Subscription>,
}

impl RdpSessionWindowView {
    #[allow(clippy::too_many_arguments)]
    fn new(
        asset: RdpAsset,
        init_w: u16,
        init_h: u16,
        keymap: RdpKeymapConfig,
        clipboard_policy: ClipboardPolicy,
        dynamic_resize_enabled: bool,
        telemetry: Arc<Mutex<RdpFrameTelemetry>>,
        stop_flag: Arc<AtomicBool>,
        stop_tx: Arc<Mutex<watch::Sender<bool>>>,
        window_closed: Arc<AtomicBool>,
        input_tx: Option<mpsc::UnboundedSender<RdpInputEvent>>,
        window_wake: Arc<Notify>,
        host_wake: Arc<Notify>,
        reconnect_ctx: RdpReconnectContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let canvas_focus = cx.focus_handle();
        window.focus(&canvas_focus);

        let unicode_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("在此输入中文或长文本，按回车发送到远端光标（Esc 关闭）")
        });
        let weak_self = cx.entity().downgrade();
        let ime_bridge = cx.new(|_| RdpImeBridge {
            preedit: String::new(),
            window_view: weak_self,
        });

        let sub_enter = cx.subscribe_in(
            &unicode_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.send_unicode_bar_text(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_blur = cx.on_blur(&canvas_focus, window, |this, _, _| {
            this.send_input(RdpInputEvent::ReleaseAllKeys);
        });
        let sub_activate = cx.observe_window_activation(window, |this, window, _| {
            if !window.is_window_active() {
                this.send_input(RdpInputEvent::ReleaseAllKeys);
            } else if this.clipboard_policy.enabled {
                // Immediately sync local OS clipboard (text + images) when returning to RDP window!
                this.send_input(RdpInputEvent::PollClipboardNow);
            }
        });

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
            dynamic_resize_enabled,
            hidpi_sharp: false,
            telemetry,
            stop_flag,
            stop_tx,
            window_closed,
            input_tx,
            window_wake,
            host_wake,
            reconnect_ctx,
            unicode_bar_open: false,
            unicode_input,
            ime_bridge,
            keys_menu_open: false,
            display_menu_open: false,
            toolbar_collapsed: false,
            confirm_disconnect: false,
            tofu_banner_dismissed: false,
            wheel_accum: RdpWheelAccumulator::default(),
            resize_debouncer: ResizeDebouncer::new(init_w, init_h, 500),
            initial_canvas_captured: false,
            last_observed_viewport: (init_w, init_h),
            last_sent_resize: None,
            last_resize_sent_at: None,
            resize_timer_armed: Arc::new(AtomicBool::new(false)),
            canvas_focus,
            canvas_bounds: Arc::new(Mutex::new(Bounds::default())),
            cached_frame_seq: 0,
            cached_shm_path: None,
            shm_reader: None,
            scratch_rgba: Vec::new(),
            current_render_image: None,
            pending_drop_images: Vec::new(),
            toolbar_hint: None,
            _subscriptions: vec![sub_enter, sub_blur, sub_activate],
        }
    }

    fn set_timed_hint(&mut self, msg: impl Into<String>) {
        self.toolbar_hint = Some((msg.into(), Instant::now()));
    }

    fn active_timed_hint(&self, state: RdpConnState) -> Option<&str> {
        if state != RdpConnState::Connected {
            return None;
        }
        let (msg, at) = self.toolbar_hint.as_ref()?;
        if at.elapsed() < Duration::from_secs(4) {
            Some(msg.as_str())
        } else {
            None
        }
    }

    fn stop_session(&mut self, window: Option<&mut Window>) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(tx) = self.stop_tx.lock() {
            let _ = tx.send(true);
        }
        self.input_tx = None;
        if let Some(old) = self.current_render_image.take() {
            if let Some(w) = window {
                let _ = w.drop_image(old);
                for pending in self.pending_drop_images.drain(..) {
                    let _ = w.drop_image(pending);
                }
            } else {
                self.pending_drop_images.push(old);
            }
        }
        self.shm_reader = None;
        self.cached_shm_path = None;
        self.cached_frame_seq = 0;
        if let Ok(mut t) = self.telemetry.lock() {
            t.state = RdpConnState::Disconnected;
            t.mode_label = "已断开".into();
            t.shm_path = None;
            t.seq = 0;
            t.status_text = "会话已断开".into();
        }
        self.host_wake.notify_one();
    }

    fn pin_fingerprint_to_store(&mut self, fp: String) {
        self.asset.server_cert_fingerprint_sha256 = Some(fp.clone());
        self.tofu_banner_dismissed = true;
        if self.asset.id != "rdp_adhoc"
            && let Ok(mut store) = RdpAssetStore::load_or_starter(&self.reconnect_ctx.assets_path)
            && let Some(h) = store.hosts.iter_mut().find(|h| h.id == self.asset.id)
        {
            h.server_cert_fingerprint_sha256 = Some(fp.clone());
            let _ = store.save(&self.reconnect_ctx.assets_path);
        }
        if let Ok(mut q) = self.reconnect_ctx.pinned_fp_updates.lock() {
            q.push((self.asset.id.clone(), fp));
        }
        self.host_wake.notify_one();
    }

    fn reconnect_in_place(&mut self, window: &mut Window) {
        // Stop any lingering thread and release old GPU textures & SHM mmap handles cleanly.
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(tx) = self.stop_tx.lock() {
            let _ = tx.send(true);
        }
        if let Some(old) = self.current_render_image.take() {
            let _ = window.drop_image(old);
        }
        for old in self.pending_drop_images.drain(..) {
            let _ = window.drop_image(old);
        }
        self.shm_reader = None;
        self.cached_shm_path = None;
        self.cached_frame_seq = 0;
        self.toolbar_hint = None;

        // Reset cancellation primitives for the new attempt and update the shared `stop_tx`
        // so the main window's `ActiveRdpSessionHandle::terminate()` cancels the new thread immediately!
        self.stop_flag.store(false, Ordering::Relaxed);
        let (new_stop_tx, new_stop_rx) = watch::channel(false);
        if let Ok(mut tx_slot) = self.stop_tx.lock() {
            *tx_slot = new_stop_tx;
        }

        let mut opts = self.reconnect_ctx.options.clone();
        opts.keymap = self.keymap;
        opts.clipboard_policy = self.clipboard_policy.clone();
        if let Some((w, h)) = self.compute_window_target_resolution(window) {
            opts.desktop_width = w;
            opts.desktop_height = h;
        }

        let (tx, rx) = mpsc::unbounded_channel::<RdpInputEvent>();
        self.input_tx = Some(tx);
        self.initial_canvas_captured = false;
        self.last_sent_resize = None;

        spawn_live_ironrdp_thread(
            self.asset.clone(),
            self.reconnect_ctx.password.clone(),
            opts,
            self.reconnect_ctx
                .ssh_tunnel
                .as_ref()
                .map(|t| t.clone_for_reconnect()),
            self.reconnect_ctx.temp_dir.clone(),
            self.stop_flag.clone(),
            new_stop_rx,
            rx,
            self.telemetry.clone(),
            self.window_wake.clone(),
            self.host_wake.clone(),
        );
        window.focus(&self.canvas_focus);
    }

    fn launch_native_from_window(&mut self) {
        if self.asset.ssh_tunnel_host_id.is_some() {
            self.set_timed_hint("该主机使用 SSH 隧道，系统客户端无法直接复用内置隧道");
            if let Ok(mut t) = self.telemetry.lock() {
                t.status_text =
                    "该主机配置了 SSH 跳板隧道，系统客户端无法复用内置隧道，请在主窗口改为直连后再试"
                        .into();
            }
            return;
        }
        match prepare_native_launch(
            &self.asset,
            &self.asset.hostname,
            self.asset.port,
            &self.reconnect_ctx.options.folder_policy,
            &self.reconnect_ctx.temp_dir,
        ) {
            Ok(plan) => match spawn_native_client(&plan) {
                Ok(_) => {
                    let msg = if plan.folder_share_stripped_for_safety {
                        "已拉起系统客户端（已自动关闭只读共享目录以防越权写入）"
                    } else {
                        "已拉起系统远程桌面客户端"
                    };
                    self.set_timed_hint(msg);
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.status_text = msg.into();
                    }
                }
                Err(err) => {
                    if let Ok(mut t) = self.telemetry.lock() {
                        t.status_text = format!("拉起系统客户端失败：{err}");
                    }
                }
            },
            Err(err) => {
                if let Ok(mut t) = self.telemetry.lock() {
                    t.status_text = format!("准备系统客户端配置失败：{err}");
                }
            }
        }
    }

    fn compute_window_target_resolution(&self, window: &Window) -> Option<(u16, u16)> {
        let vp = window.viewport_size();
        let vw: f32 = vp.width.into();
        let vh: f32 = vp.height.into();
        // Note: `unicode_bar_open` is rendered as a floating overlay, so toggling it NEVER changes
        // desktop viewport height and NEVER triggers a full-screen dynamic resize flash!
        let chrome_h = 44.0 + 28.0 + if self.asset.is_prod() { 36.0 } else { 0.0 };
        let content_h = vh - chrome_h;
        if vw < 320.0 || content_h < 240.0 {
            return None;
        }
        let scale = if self.hidpi_sharp {
            window.scale_factor().clamp(1.0, 2.0)
        } else {
            1.0
        };
        let raw_w = (vw * scale).round().clamp(640.0, 3840.0) as u16;
        let raw_h = (content_h * scale).round().clamp(480.0, 2160.0) as u16;
        // Align width to multiple of 4 and height to even for rock-solid Windows RDP compatibility.
        let target_w = (raw_w & !3).clamp(640, 3840);
        let target_h = (raw_h & !1).clamp(480, 2160);
        Some((target_w, target_h))
    }

    fn arm_resize_debounce_timer(&self, delay_ms: u64, cx: &mut Context<Self>) {
        if self.resize_timer_armed.swap(true, Ordering::AcqRel) {
            return;
        }
        let armed = self.resize_timer_armed.clone();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(delay_ms))
                .await;
            armed.store(false, Ordering::Release);
            let _ = this.update(cx, |_, cx| cx.notify());
        })
        .detach();
    }

    fn fit_window_now(&mut self, window: &Window) {
        if self.input_tx.is_none() {
            return;
        }
        let Some((w, h)) = self.compute_window_target_resolution(window) else {
            return;
        };
        self.last_observed_viewport = (w, h);
        self.initial_canvas_captured = true;
        self.resize_debouncer.mark_applied(w, h);
        self.last_sent_resize = Some((w, h));
        self.last_resize_sent_at = Some(Instant::now());
        self.send_input(RdpInputEvent::RequestResize {
            width: w,
            height: h,
        });
        self.set_timed_hint(format!("已请求远端适配分辨率 {w}×{h}"));
    }

    fn check_dynamic_resize(&mut self, window: &Window, cx: &mut Context<Self>) {
        if !self.dynamic_resize_enabled || self.input_tx.is_none() {
            return;
        }
        let (connected_seq, remote_w, remote_h) = self
            .telemetry
            .lock()
            .ok()
            .map(|t| (t.seq, t.width as u16, t.height as u16))
            .unwrap_or((0, 0, 0));
        if connected_seq == 0 {
            return;
        }
        let Some((target_w, target_h)) = self.compute_window_target_resolution(window) else {
            return;
        };
        if !self.initial_canvas_captured {
            self.last_observed_viewport = (target_w, target_h);
            self.resize_debouncer.mark_applied(target_w, target_h);
            self.initial_canvas_captured = true;
            return;
        }
        let now = Instant::now();
        let dw = target_w.abs_diff(self.last_observed_viewport.0);
        let dh = target_h.abs_diff(self.last_observed_viewport.1);
        if dw >= 12 || dh >= 12 {
            self.last_observed_viewport = (target_w, target_h);
            self.resize_debouncer.request_resize(target_w, target_h, now);
            self.arm_resize_debounce_timer(530, cx);
        }
        if let Some((w, h)) = self.resize_debouncer.poll_ready(now) {
            if let Some(prev_at) = self.last_resize_sent_at {
                let elapsed = now.saturating_duration_since(prev_at);
                if elapsed < Duration::from_millis(900) {
                    self.resize_debouncer.request_resize(w, h, now);
                    let wait_ms = (950u64).saturating_sub(elapsed.as_millis() as u64).max(150);
                    self.arm_resize_debounce_timer(wait_ms, cx);
                    return;
                }
            }
            if self.last_sent_resize == Some((w, h)) {
                return;
            }
            if remote_w.abs_diff(w) <= 8 && remote_h.abs_diff(h) <= 8 {
                self.last_sent_resize = Some((w, h));
                return;
            }
            self.last_sent_resize = Some((w, h));
            self.last_resize_sent_at = Some(now);
            self.send_input(RdpInputEvent::RequestResize {
                width: w,
                height: h,
            });
            self.set_timed_hint(format!("已请求远端调整分辨率为 {w}×{h}"));
        } else if let Some(rem_ms) = self.resize_debouncer.remaining_ms(now) {
            self.arm_resize_debounce_timer(rem_ms.max(40) + 30, cx);
        }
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
            if self.shm_reader.is_none()
                && let Some(old) = self.current_render_image.take()
            {
                let _ = window.drop_image(old);
            }
        }
        let Some(reader) = &self.shm_reader else {
            return;
        };

        if let Some(new_seq) =
            reader.read_latest_rgba(self.cached_frame_seq, &mut self.scratch_rgba)
        {
            let (w, h) = reader.dimensions();
            // Move `scratch_rgba` directly into the BGRA `RgbaImage` (in-place swizzle, eliminating
            // the redundant 8.3MB per-frame `rgba.to_vec()` clone!).
            let buf = std::mem::take(&mut self.scratch_rgba);
            if let Some(img) = rgba_vec_to_gpui_render_image(w, h, buf) {
                if let Some(old) = self.current_render_image.replace(img) {
                    self.pending_drop_images.push(old);
                }
                self.cached_frame_seq = new_seq;
            }
        }
    }

    fn project_point_to_rdp(&self, pos: Point<Pixels>, clamp_outside: bool) -> Option<(u16, u16)> {
        let (rdp_w, rdp_h) = self
            .telemetry
            .lock()
            .ok()
            .map(|t| (t.width as f32, t.height as f32))?;
        let bounds = self.canvas_bounds.lock().ok().map(|g| *g)?;
        project_canvas_point_to_rdp(
            pos.x.into(),
            pos.y.into(),
            bounds.origin.x.into(),
            bounds.origin.y.into(),
            bounds.size.width.into(),
            bounds.size.height.into(),
            rdp_w,
            rdp_h,
            clamp_outside,
        )
    }

    fn send_input(&self, evt: RdpInputEvent) {
        if let Some(tx) = &self.input_tx {
            let _ = tx.send(evt);
        }
    }

    fn to_host_mods(m: &Modifiers) -> HostKeyModifiers {
        HostKeyModifiers {
            cmd: m.platform,
            ctrl: m.control,
            alt: m.alt,
            shift: m.shift,
        }
    }

    fn handle_key(&self, ks: &Keystroke, press: bool) {
        if self.input_tx.is_none() {
            return;
        }
        self.send_input(RdpInputEvent::SyncKey {
            key: ks.key.clone(),
            key_char: ks.key_char.clone(),
            modifiers: Self::to_host_mods(&ks.modifiers),
            press,
        });
    }

    fn send_unicode_bar_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.unicode_input.read(cx).value().to_string();
        if text.is_empty() {
            return;
        }
        self.send_input(RdpInputEvent::TypeUnicodeString(text.clone()));
        self.unicode_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        self.unicode_bar_open = false;
        window.focus(&self.canvas_focus);
        self.set_timed_hint(format!("已直输 {} 个字符到远端光标", text.chars().count()));
    }

    fn send_macro(&mut self, label: &str, actions: Vec<KeyAction>) {
        let count = preview_fastpath_event_count(&actions);
        if let Some(tx) = &self.input_tx
            && tx.send(RdpInputEvent::KeyActions(actions)).is_ok()
        {
            self.set_timed_hint(format!("已发送 {label}"));
        } else {
            self.set_timed_hint(format!("键位序列 {label}（{count} 步）"));
        }
    }
}

impl Drop for RdpSessionWindowView {
    fn drop(&mut self) {
        self.window_closed.store(true, Ordering::Relaxed);
        self.stop_session(None);
    }
}

impl Render for RdpSessionWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.refresh_gpu_frame(window);
        self.check_dynamic_resize(window, cx);

        let pal = palette(cx);
        let is_prod = self.asset.is_prod();
        let telem = self
            .telemetry
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default();
        let bounds_ref = self.canvas_bounds.clone();
        let is_connected = telem.state == RdpConnState::Connected;
        let is_downgraded = telem
            .security_mode
            .is_some_and(|m| m.is_downgraded());
        let addr_label = format_socket_addr(&self.asset.hostname, self.asset.port);
        let meta_text = if telem.seq > 0 {
            format!("{} × {}", telem.width, telem.height)
        } else {
            addr_label.clone()
        };

        // Consolidated v3 toolbar (3 compact right-side controls so `<700px` windows NEVER clip "断开")
        let top_bar = toolbar(&pal)
            .bg(pal.bg_1)
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .gap(px(8.0))
                    .items_center()
                    .child(status_dot(is_connected, &pal))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child(self.asset.name.clone()),
                    )
                    .when_some(env_badge(&self.asset.env, &pal), |el, b| el.child(b))
                    .when(is_downgraded, |el| {
                        el.child(
                            h_flex()
                                .flex_none()
                                .h(px(20.0))
                                .px(px(6.0))
                                .gap(px(4.0))
                                .items_center()
                                .rounded(dim::RAD_KBD)
                                .bg(pal.ansi_yellow.opacity(0.14))
                                .border_1()
                                .border_color(pal.ansi_yellow.opacity(0.4))
                                .child(icon_14(Icon::TriangleAlert, pal.ansi_yellow))
                                .child(
                                    div()
                                        .whitespace_nowrap()
                                        .text_size(px(11.0))
                                        .text_color(pal.ansi_yellow)
                                        .child("纯 TLS"),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(meta_text),
                    ),
            )
            .child(
                v3_btn(
                    "win-rdp-ime",
                    "中文",
                    None,
                    if self.unicode_bar_open {
                        BtnKind::Active
                    } else {
                        BtnKind::Ghost
                    },
                    false,
                    &pal,
                )
                .tooltip(tip("支持画布直接中文输入；也可点此批量粘贴/发送长文本"))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.keys_menu_open = false;
                    this.display_menu_open = false;
                    this.confirm_disconnect = false;
                    this.unicode_bar_open = !this.unicode_bar_open;
                    if this.unicode_bar_open {
                        this.unicode_input
                            .update(cx, |inp, cx| inp.focus(window, cx));
                    } else {
                        window.focus(&this.canvas_focus);
                    }
                    cx.notify();
                })),
            )
            .child(
                v3_btn(
                    "win-rdp-keys-menu",
                    "发送按键",
                    Some(Icon::ChevronDown),
                    if self.keys_menu_open {
                        BtnKind::Active
                    } else {
                        BtnKind::Ghost
                    },
                    false,
                    &pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.display_menu_open = false;
                    this.confirm_disconnect = false;
                    this.keys_menu_open = !this.keys_menu_open;
                    cx.notify();
                })),
            )
            .child(
                v3_btn(
                    "win-rdp-disp-menu",
                    "显示与剪贴板",
                    Some(Icon::ChevronDown),
                    if self.display_menu_open {
                        BtnKind::Active
                    } else {
                        BtnKind::Ghost
                    },
                    false,
                    &pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.keys_menu_open = false;
                    this.confirm_disconnect = false;
                    this.display_menu_open = !this.display_menu_open;
                    cx.notify();
                })),
            )
            .child(
                icon_btn_tip(
                    "win-rdp-immerse",
                    Icon::Maximize,
                    self.toolbar_collapsed,
                    "沉浸模式（隐藏工具栏）",
                    None,
                    &pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.keys_menu_open = false;
                    this.display_menu_open = false;
                    this.confirm_disconnect = false;
                    this.toolbar_collapsed = !this.toolbar_collapsed;
                    window.focus(&this.canvas_focus);
                    cx.notify();
                })),
            )
            .when(self.confirm_disconnect && is_prod && is_connected, |el| {
                el.child(
                    v3_btn("win-rdp-close-cancel", "取消", None, BtnKind::Ghost, false, &pal)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_disconnect = false;
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        })),
                )
            })
            .child(
                v3_btn(
                    "win-rdp-close",
                    if self.confirm_disconnect && is_prod && is_connected {
                        "确认断开"
                    } else {
                        "断开"
                    },
                    None,
                    BtnKind::Danger,
                    false,
                    &pal,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    if is_prod && is_connected && !this.confirm_disconnect {
                        this.confirm_disconnect = true;
                        this.keys_menu_open = false;
                        this.display_menu_open = false;
                        cx.notify();
                        return;
                    }
                    this.window_closed.store(true, Ordering::Relaxed);
                    this.stop_session(Some(window));
                    window.remove_window();
                    cx.notify();
                })),
            );

        // First-connect TOFU fingerprint pinning banner (non-layout-shifting floating strip inside canvas)
        let show_tofu_pin_banner = is_connected
            && self.asset.server_cert_fingerprint_sha256.is_none()
            && !self.tofu_banner_dismissed
            && telem.server_fingerprint.is_some();

        let tofu_banner = if show_tofu_pin_banner
            && let Some(fp) = telem.server_fingerprint.clone()
        {
            let fp_pin = fp.clone();
            Some(
                h_flex()
                    .id("win-rdp-tofu-banner")
                    .absolute()
                    .top(px(10.0))
                    .left(px(16.0))
                    .right(px(16.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_CARD)
                    .bg(pal.bg_2)
                    .border_1()
                    .border_color(pal.line_2)
                    .shadow_md()
                    .occlude()
                    .child(icon_14(Icon::Fingerprint, pal.accent))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(12.0))
                            .text_color(pal.text_1)
                            .child(format!(
                                "首次连接证书指纹（尚未固定）：{}",
                                short_fingerprint(&fp)
                            )),
                    )
                    .child(
                        v3_btn(
                            "win-rdp-pin-fp",
                            "信任并固定",
                            Some(Icon::ShieldCheck),
                            BtnKind::Primary,
                            false,
                            &pal,
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.pin_fingerprint_to_store(fp_pin.clone());
                            this.set_timed_hint("已固定此主机服务器证书指纹");
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        })),
                    )
                    .child(
                        icon_btn_tip("win-rdp-dismiss-fp", Icon::X, false, "稍后提醒", None, &pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.tofu_banner_dismissed = true;
                                window.focus(&this.canvas_focus);
                                cx.notify();
                            })),
                    ),
            )
        } else {
            None
        };

        // Floating Chinese / Unicode input overlay (never shifts canvas height or triggers resize!)
        let unicode_overlay = if self.unicode_bar_open {
            Some(
                h_flex()
                    .id("win-rdp-unicode-overlay")
                    .absolute()
                    .bottom(px(14.0))
                    .left(px(16.0))
                    .right(px(16.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_CARD)
                    .bg(pal.bg_2)
                    .border_1()
                    .border_color(pal.line_2)
                    .shadow_lg()
                    .occlude()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(v3_input(&self.unicode_input, pal.bg_1, false)),
                    )
                    .child(
                        v3_btn(
                            "win-rdp-send-unicode",
                            "发送",
                            None,
                            BtnKind::Primary,
                            false,
                            &pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.send_unicode_bar_text(window, cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        icon_btn_tip(
                            "win-rdp-close-unicode",
                            Icon::X,
                            false,
                            "关闭文本输入栏",
                            Some("Esc"),
                            &pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.unicode_bar_open = false;
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        })),
                    ),
            )
        } else {
            None
        };

        // Split menus: "发送按键 ▾" (keyboard macros & Cmd→Ctrl) and "显示与剪贴板 ▾" (display & clipboard)
        let hover_bg_menu = pal.raise;
        let menu_row = move |id: &'static str,
                             label: &'static str,
                             checked: Option<bool>,
                             pal: &AtelierPalette| {
            h_flex()
                .id(id)
                .w_full()
                .h(px(30.0))
                .px(px(10.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg_menu))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(12.0))
                        .text_color(pal.text_1)
                        .child(label),
                )
                .when_some(checked, |el, on| {
                    el.child(if on {
                        icon_14(Icon::Check, pal.accent).into_any_element()
                    } else {
                        div()
                            .text_size(px(11.0))
                            .text_color(pal.text_3)
                            .child("关")
                            .into_any_element()
                    })
                })
        };

        let keys_menu_overlay = if self.keys_menu_open {
            Some(
                div()
                    .id("win-rdp-keys-backdrop")
                    .absolute()
                    .top(dim::TOOL_H)
                    .left_0()
                    .right_0()
                    .bottom_0()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.keys_menu_open = false;
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        }),
                    )
                    .child(
                        v_flex()
                            .id("win-rdp-keys-popover")
                            .absolute()
                            .top(px(6.0))
                            .right(px(176.0))
                            .w(px(224.0))
                            .p(px(6.0))
                            .gap(px(2.0))
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(pal.line_2)
                            .shadow_lg()
                            .occlude()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                menu_row("win-menu-cad", "发送 Ctrl+Alt+Del", None, &pal).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        this.keys_menu_open = false;
                                        this.send_macro("Ctrl+Alt+Del", ctrl_alt_del_sequence());
                                        window.focus(&this.canvas_focus);
                                        cx.notify();
                                    }),
                                ),
                            )
                            .child(
                                menu_row("win-menu-win", "发送 Win 键（开始菜单）", None, &pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.keys_menu_open = false;
                                        this.send_macro("Win", win_key_sequence());
                                        window.focus(&this.canvas_focus);
                                        cx.notify();
                                    })),
                            )
                            .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
                            .child(
                                menu_row(
                                    "win-menu-mac",
                                    "⌘ 映射为 Ctrl",
                                    Some(self.keymap.mac_cmd_to_ctrl),
                                    &pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.keymap.mac_cmd_to_ctrl = !this.keymap.mac_cmd_to_ctrl;
                                    this.send_input(RdpInputEvent::UpdateKeymap(this.keymap));
                                    this.set_timed_hint(if this.keymap.mac_cmd_to_ctrl {
                                        "已开启 ⌘→Ctrl 映射"
                                    } else {
                                        "已关闭 ⌘→Ctrl 映射（⌘ 发送 Win 键）"
                                    });
                                    window.focus(&this.canvas_focus);
                                    cx.notify();
                                })),
                            ),
                    ),
            )
        } else {
            None
        };

        let display_menu_overlay = if self.display_menu_open {
            Some(
                div()
                    .id("win-rdp-disp-backdrop")
                    .absolute()
                    .top(dim::TOOL_H)
                    .left_0()
                    .right_0()
                    .bottom_0()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.display_menu_open = false;
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        }),
                    )
                    .child(
                        v_flex()
                            .id("win-rdp-disp-popover")
                            .absolute()
                            .top(px(6.0))
                            .right(px(64.0))
                            .w(px(236.0))
                            .p(px(6.0))
                            .gap(px(2.0))
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(pal.line_2)
                            .shadow_lg()
                            .occlude()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                menu_row(
                                    "win-menu-clip",
                                    "双向剪贴板同步",
                                    Some(self.clipboard_policy.enabled),
                                    &pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.clipboard_policy.enabled = !this.clipboard_policy.enabled;
                                    this.send_input(RdpInputEvent::UpdateClipboardEnabled(
                                        this.clipboard_policy.enabled,
                                    ));
                                    this.set_timed_hint(if this.clipboard_policy.enabled {
                                        "已开启双向剪贴板"
                                    } else {
                                        "已关闭双向剪贴板"
                                    });
                                    window.focus(&this.canvas_focus);
                                    cx.notify();
                                })),
                            )
                            .child(
                                menu_row("win-menu-sync-clip", "立即同步本机剪贴板", None, &pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.display_menu_open = false;
                                        this.send_input(RdpInputEvent::PollClipboardNow);
                                        this.set_timed_hint("已触发本机剪贴板同步");
                                        window.focus(&this.canvas_focus);
                                        cx.notify();
                                    })),
                            )
                            .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
                            .child(
                                menu_row(
                                    "win-menu-dynres",
                                    "窗口大小自适应",
                                    Some(self.dynamic_resize_enabled),
                                    &pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.dynamic_resize_enabled = !this.dynamic_resize_enabled;
                                    this.set_timed_hint(if this.dynamic_resize_enabled {
                                        "已开启窗口自适应分辨率"
                                    } else {
                                        "已锁定当前远程分辨率"
                                    });
                                    window.focus(&this.canvas_focus);
                                    cx.notify();
                                })),
                            )
                            .child(
                                menu_row("win-menu-fit", "立即适配当前窗口", None, &pal).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        this.display_menu_open = false;
                                        this.fit_window_now(window);
                                        window.focus(&this.canvas_focus);
                                        cx.notify();
                                    }),
                                ),
                            )
                            .child(
                                menu_row(
                                    "win-menu-hidpi",
                                    "Retina 高清缩放（2x）",
                                    Some(self.hidpi_sharp),
                                    &pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.hidpi_sharp = !this.hidpi_sharp;
                                    this.display_menu_open = false;
                                    this.fit_window_now(window);
                                    window.focus(&this.canvas_focus);
                                    cx.notify();
                                })),
                            ),
                    ),
            )
        } else {
            None
        };

        let desktop_surface = div()
            .id("rdp-window-canvas")
            .key_context("RdpCanvas")
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(pal.term_bg)
            .overflow_hidden()
            .track_focus(&self.canvas_focus)
            // Intercept `Tab` and `Shift+Tab` BEFORE `gpui_component::Root`'s focus-cycling action,
            // sending BOTH key-down (`press: true`) and key-up (`press: false`) so remote Windows never sticks!
            .on_action(cx.listener(|this, _: &RdpCanvasTab, _, cx| {
                this.send_input(RdpInputEvent::SyncKey {
                    key: "tab".into(),
                    key_char: None,
                    modifiers: HostKeyModifiers::default(),
                    press: true,
                });
                this.send_input(RdpInputEvent::SyncKey {
                    key: "tab".into(),
                    key_char: None,
                    modifiers: HostKeyModifiers::default(),
                    press: false,
                });
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &RdpCanvasShiftTab, _, cx| {
                let mods = HostKeyModifiers {
                    shift: true,
                    ..Default::default()
                };
                this.send_input(RdpInputEvent::SyncKey {
                    key: "tab".into(),
                    key_char: None,
                    modifiers: mods,
                    press: true,
                });
                this.send_input(RdpInputEvent::SyncKey {
                    key: "tab".into(),
                    key_char: None,
                    modifiers: mods,
                    press: false,
                });
                cx.stop_propagation();
            }))
            .on_mouse_move(cx.listener(|this, evt: &MouseMoveEvent, _, _| {
                // Only clamp outside desktop bounds during an active drag; ignore idle hover on black bars.
                let clamp_outside = evt.pressed_button.is_some();
                if let Some((x, y)) = this.project_point_to_rdp(evt.position, clamp_outside) {
                    this.send_input(RdpInputEvent::MouseMove { x, y });
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, evt: &MouseDownEvent, window, _| {
                    window.focus(&this.canvas_focus);
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position, false) {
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
            .on_mouse_up_out(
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
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position, false) {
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
            .on_mouse_up_out(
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
                    if let Some((x, y)) = this.project_point_to_rdp(evt.position, false) {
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
            .on_mouse_up_out(
                MouseButton::Middle,
                cx.listener(|this, _, _, _| {
                    this.send_input(RdpInputEvent::MouseButton {
                        button: RdpMouseButton::Middle,
                        press: false,
                    });
                }),
            )
            .on_scroll_wheel(cx.listener(|this, evt: &ScrollWheelEvent, _, _| {
                // Reject scrolls over black letterbox bars AND sync cursor coordinates before wheel!
                let Some((x, y)) = this.project_point_to_rdp(evt.position, false) else {
                    return;
                };
                let (wx, wy) = match evt.delta {
                    ScrollDelta::Lines(pt) => this.wheel_accum.push_lines(pt.x, pt.y),
                    ScrollDelta::Pixels(pt) => {
                        this.wheel_accum.push_pixels(pt.x.into(), pt.y.into())
                    }
                };
                if wx.is_some() || wy.is_some() {
                    this.send_input(RdpInputEvent::MouseMove { x, y });
                }
                if let Some(dy) = wy {
                    this.send_input(RdpInputEvent::MouseWheel {
                        vertical: true,
                        delta: dy,
                    });
                }
                if let Some(dx) = wx {
                    this.send_input(RdpInputEvent::MouseWheel {
                        vertical: false,
                        delta: dx,
                    });
                }
            }))
            .on_modifiers_changed(cx.listener(|this, evt: &ModifiersChangedEvent, _, cx| {
                this.send_input(RdpInputEvent::SyncModifiers(Self::to_host_mods(
                    &evt.modifiers,
                )));
                cx.stop_propagation();
            }))
            .on_key_down(cx.listener(|this, evt: &KeyDownEvent, _, cx| {
                // Let OS CJK IME compose non-ASCII characters natively via `RdpImeBridge`!
                let is_ime_composing = !this.ime_bridge.read(cx).preedit.is_empty();
                let is_non_ascii_text = !evt.keystroke.modifiers.platform
                    && !evt.keystroke.modifiers.control
                    && !evt.keystroke.modifiers.alt
                    && evt
                        .keystroke
                        .key_char
                        .as_deref()
                        .is_some_and(|s| !s.is_ascii());
                if is_ime_composing || is_non_ascii_text {
                    return;
                }
                this.handle_key(&evt.keystroke, true);
                cx.stop_propagation();
            }))
            .on_key_up(cx.listener(|this, evt: &KeyUpEvent, _, cx| {
                if !this.ime_bridge.read(cx).preedit.is_empty() {
                    return;
                }
                this.handle_key(&evt.keystroke, false);
                cx.stop_propagation();
            }))
            .child({
                let canvas_fh = self.canvas_focus.clone();
                let ime_ent = self.ime_bridge.clone();
                canvas(
                    move |bounds, _, _| {
                        if let Ok(mut b) = bounds_ref.lock() {
                            *b = bounds;
                        }
                    },
                    move |bounds, _, window, cx| {
                        window.handle_input(
                            &canvas_fh,
                            ElementInputHandler::new(bounds, ime_ent.clone()),
                            cx,
                        );
                    },
                )
                .absolute()
                .inset_0()
            })
            .child(if let Some(render_img) = &self.current_render_image {
                img(render_img.clone())
                    .object_fit(ObjectFit::Contain)
                    .size_full()
                    .into_any_element()
            } else {
                let is_err = matches!(
                    telem.state,
                    RdpConnState::Failed | RdpConnState::Disconnected
                );
                let err_copy = telem.status_text.clone();
                let cert_mismatch = telem.cert_mismatch.clone();
                v_flex()
                    .size_full()
                    .items_center()
                    .justify_center()
                    .p(px(24.0))
                    .child(
                        v_flex()
                            .max_w(px(580.0))
                            .p(px(20.0))
                            .gap(px(12.0))
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(if is_err {
                                pal.danger.opacity(0.45)
                            } else {
                                pal.line
                            })
                            .child(
                                h_flex()
                                    .gap(px(8.0))
                                    .items_center()
                                    .child(icon_16(
                                        if is_err {
                                            Icon::TriangleAlert
                                        } else {
                                            Icon::Monitor
                                        },
                                        if is_err { pal.danger } else { pal.text_3 },
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(15.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.text_1)
                                            .child(telem.mode_label.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .line_height(px(20.0))
                                    .text_color(pal.text_2)
                                    .child(telem.status_text.clone()),
                            )
                            .when_some(cert_mismatch.clone(), |el, mm| {
                                el.child(
                                    v_flex()
                                        .w_full()
                                        .p(px(10.0))
                                        .gap(px(4.0))
                                        .rounded(dim::RAD_ROW)
                                        .bg(pal.bg_1)
                                        .border_1()
                                        .border_color(pal.danger.opacity(0.35))
                                        .font_family(mono_font_family())
                                        .text_size(px(11.0))
                                        .child(
                                            div()
                                                .text_color(pal.text_3)
                                                .child(format!("已固定：{}", mm.expected)),
                                        )
                                        .child(
                                            div()
                                                .text_color(pal.danger)
                                                .child(format!("本次收到：{}", mm.observed)),
                                        ),
                                )
                            })
                            .when(is_err, |el| {
                                el.child(
                                    h_flex()
                                        .w_full()
                                        .pt(px(4.0))
                                        .gap(px(8.0))
                                        .flex_wrap()
                                        .items_center()
                                        .when_some(cert_mismatch.clone(), |row, mm| {
                                            let observed = mm.observed.clone();
                                            row.child(
                                                v3_btn(
                                                    "win-rdp-repin-retry",
                                                    "更新指纹并重连",
                                                    Some(Icon::ShieldCheck),
                                                    BtnKind::Danger,
                                                    false,
                                                    &pal,
                                                )
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.pin_fingerprint_to_store(
                                                            observed.clone(),
                                                        );
                                                        this.reconnect_in_place(window);
                                                        cx.notify();
                                                    },
                                                )),
                                            )
                                        })
                                        .when(cert_mismatch.is_none(), |row| {
                                            row.child(
                                                v3_btn(
                                                    "win-rdp-reconnect",
                                                    "重新连接",
                                                    Some(Icon::Sync),
                                                    BtnKind::Primary,
                                                    false,
                                                    &pal,
                                                )
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.reconnect_in_place(window);
                                                    cx.notify();
                                                })),
                                            )
                                        })
                                        .child(
                                            v3_btn(
                                                "win-rdp-err-native",
                                                "用系统客户端打开",
                                                Some(Icon::ExternalLink),
                                                BtnKind::Secondary,
                                                false,
                                                &pal,
                                            )
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.launch_native_from_window();
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            v3_btn(
                                                "win-rdp-copy-err",
                                                "复制错误信息",
                                                Some(Icon::Copy),
                                                BtnKind::Ghost,
                                                false,
                                                &pal,
                                            )
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    err_copy.clone(),
                                                ));
                                                this.set_timed_hint("已复制错误信息到剪贴板");
                                                cx.notify();
                                            })),
                                        ),
                                )
                            }),
                    )
                    .into_any_element()
            })
            .when_some(tofu_banner, |el, b| el.child(b))
            .when_some(unicode_overlay, |el, u| el.child(u))
            .when(!self.ime_bridge.read(cx).preedit.is_empty(), |el| {
                let pre = self.ime_bridge.read(cx).preedit.clone();
                el.child(
                    h_flex()
                        .absolute()
                        .bottom(px(16.0))
                        .left(px(16.0))
                        .px(px(10.0))
                        .py(px(4.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.accent)
                        .shadow_md()
                        .text_size(px(13.0))
                        .text_color(pal.text_1)
                        .child(pre),
                )
            })
            .when(self.toolbar_collapsed, |el| {
                let restore_hover = pal.raise_2;
                let host_name = self.asset.name.clone();
                el.child(
                    h_flex()
                        .id("win-rdp-restore-bar")
                        .absolute()
                        .top(px(8.0))
                        .left(px(12.0))
                        .h(px(28.0))
                        .px(px(10.0))
                        .gap(px(6.0))
                        .items_center()
                        .rounded(px(999.0))
                        .bg(pal.bg_2.opacity(0.88))
                        .border_1()
                        .border_color(pal.line_2)
                        .shadow_md()
                        .text_size(px(12.0))
                        .text_color(pal.text_1)
                        .cursor_pointer()
                        .hover(move |s| s.bg(restore_hover))
                        .tooltip(tip("退出沉浸模式，恢复顶部工具栏"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.toolbar_collapsed = false;
                            window.focus(&this.canvas_focus);
                            cx.notify();
                        }))
                        .child(icon_14(Icon::Minimize, pal.text_2))
                        .child(format!("恢复工具栏 · {host_name}")),
                )
            });

        let status_primary = self
            .active_timed_hint(telem.state)
            .map(ToString::to_string)
            .unwrap_or_else(|| telem.status_text.clone());

        let fp_badge = telem.server_fingerprint.as_deref().map(|fp| {
            let pinned = self.asset.server_cert_fingerprint_sha256.as_deref() == Some(fp);
            if pinned {
                format!("证书已验证 · {}", short_fingerprint(fp))
            } else {
                format!("证书 {}", short_fingerprint(fp))
            }
        });

        let win_status = status_bar(&pal)
            .bg(pal.bg_1)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(if matches!(telem.state, RdpConnState::Failed) {
                        pal.danger
                    } else if is_downgraded {
                        pal.ansi_yellow
                    } else {
                        pal.text_2
                    })
                    .child(status_primary),
            )
            .when_some(fp_badge, |el, label| {
                el.child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_color(pal.text_3)
                        .child(label),
                )
            })
            .when_some(telem.active_share_name.clone(), |el, share| {
                el.child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_color(pal.text_3)
                        .child(format!("共享 \\\\tsclient\\{share}")),
                )
            })
            .when(telem.active_tunnel_bind.is_some(), |el| {
                el.child(div().flex_none().text_color(pal.text_3).child("经 SSH 隧道"))
            });

        div()
            .relative()
            .size_full()
            .bg(pal.term_bg)
            // Esc closes floating popover/IME bar first; when none open, propagates to remote Windows!
            .on_action(cx.listener(|this, _: &CloseOverlay, window, cx| {
                if this.keys_menu_open {
                    this.keys_menu_open = false;
                    window.focus(&this.canvas_focus);
                    cx.notify();
                } else if this.display_menu_open {
                    this.display_menu_open = false;
                    window.focus(&this.canvas_focus);
                    cx.notify();
                } else if this.confirm_disconnect {
                    this.confirm_disconnect = false;
                    window.focus(&this.canvas_focus);
                    cx.notify();
                } else if this.unicode_bar_open {
                    this.unicode_bar_open = false;
                    window.focus(&this.canvas_focus);
                    cx.notify();
                } else {
                    cx.propagate();
                }
            }))
            .child(
                v_flex()
                    .size_full()
                    .when(!self.toolbar_collapsed, |el| {
                        el.child(top_bar).when(is_prod, |inner| {
                            inner.child(
                                h_flex()
                                    .flex_none()
                                    .w_full()
                                    .h(px(36.0))
                                    .px(px(16.0))
                                    .gap(px(8.0))
                                    .items_center()
                                    .bg(pal.danger_tint)
                                    .border_b_1()
                                    .border_color(pal.line)
                                    .child(icon_14(Icon::TriangleAlert, pal.danger))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(12.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.text_1)
                                            .child(format!(
                                                "生产主机 · {} ({}) · {}",
                                                self.asset.name,
                                                addr_label,
                                                self.asset.display_user()
                                            )),
                                    ),
                            )
                        })
                    })
                    .child(desktop_surface)
                    .when(!self.toolbar_collapsed, |el| el.child(win_status)),
            )
            .when_some(keys_menu_overlay, |el, m| el.child(m))
            .when_some(display_menu_overlay, |el, m| el.child(m))
    }
}

fn rgba_vec_to_gpui_render_image(
    width: u32,
    height: u32,
    mut rgba: Vec<u8>,
) -> Option<Arc<RenderImage>> {
    swizzle_rgba_to_bgra_in_place(&mut rgba);
    let img = RgbaImage::from_raw(width, height, rgba)?;
    Some(Arc::new(RenderImage::new(smallvec![Frame::new(img)])))
}

fn short_quality_label(q: RdpQualityPreset) -> &'static str {
    match q {
        RdpQualityPreset::LanSharp => "清晰",
        RdpQualityPreset::Balanced => "平衡",
        RdpQualityPreset::LowBandwidth => "省流",
    }
}

/// Renders the RDP host list inside the unified 248px left sidebar (`docs/design/src/sides.mjs`).
pub fn render_rdp_sidebar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let rdp = &app.rdp;
    let q = rdp.filter_input.read(cx).value().trim().to_lowercase();
    let filter_box = sidebar_filter_box(&rdp.filter_input, pal);
    let active_proj = app.active_project_id.as_deref();

    let mut prod_hosts = Vec::new();
    let mut other_hosts = Vec::new();
    for h in &rdp.store.hosts {
        if !project_matches(h.project_id.as_deref(), active_proj) {
            continue;
        }
        let matched = q.is_empty()
            || h.name.to_lowercase().contains(&q)
            || h.hostname.to_lowercase().contains(&q)
            || h.project_id
                .as_deref()
                .is_some_and(|p| p.to_lowercase().contains(&q));
        if !matched {
            continue;
        }
        if h.is_prod() {
            prod_hosts.push(h);
        } else {
            other_hosts.push(h);
        }
    }

    let other_env = if other_hosts
        .iter()
        .any(|h| matches!(h.env.to_ascii_lowercase().as_str(), "stage" | "staging" | "uat"))
    {
        Some("stage")
    } else {
        None
    };

    let mut list = v_flex().w_full().px(px(8.0)).pb(px(12.0)).gap(px(2.0));
    if active_proj.is_some() {
        list = list.child(
            sidebar_project_filter_row("rdp-proj-active-row", app.active_project_label(), pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_active_project(None);
                    cx.notify();
                })),
        );
    }
    let mut first_grp = true;

    if prod_hosts.is_empty() && other_hosts.is_empty() {
        list = list.child(
            v_flex()
                .flex_none()
                .px(px(8.0))
                .py(px(12.0))
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(if active_proj.is_some() && q.is_empty() {
                            "当前项目下暂无远程主机"
                        } else if q.is_empty() {
                            "暂无远程主机"
                        } else {
                            "没有匹配的主机"
                        }),
                )
                .when(active_proj.is_some(), |el| {
                    el.child(
                        v3_btn(
                            "rdp-proj-show-all",
                            "显示全部",
                            None,
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_active_project(None);
                            cx.notify();
                        })),
                    )
                }),
        );
    }

    for (title, env, hosts) in [
        ("生产主机", Some("prod"), prod_hosts),
        ("运维与办公", other_env, other_hosts),
    ] {
        if hosts.is_empty() {
            continue;
        }
        list = list.child(sidebar_group(title, env, first_grp, pal));
        first_grp = false;
        for host in hosts {
            let hid = host.id.clone();
            let hid_ctx = host.id.clone();
            let hname = host.name.clone();
            let haddr = host.hostname.clone();
            let henv = host.env.clone();
            let active = rdp.selected_host_id.as_deref() == Some(host.id.as_str());
            let host_key = format_socket_addr(&host.hostname, host.port);
            // Green dot ONLY lights up when a session for this host is genuinely Connected!
            let live = rdp
                .active_sessions
                .iter()
                .any(|s| s.is_connected() && s.host_port == host_key);
            let meta = if host.ssh_tunnel_host_id.is_some() {
                "隧道"
            } else {
                "直连"
            };
            let view_handle = cx.entity().clone();
            list = list.child(with_context_menu(
                SharedString::from(format!("rdp-sb-ctx-{}", host.id)),
                sidebar_row2(
                    SharedString::from(format!("rdp-sb-{}", host.id)),
                    RowLeading::Dot(live),
                    host.name.clone(),
                    host.hostname.clone(),
                    true,
                    Some(SharedString::from(meta)),
                    active,
                    pal,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                        this.rdp.select_host(&hid, window, cx);
                        this.record_recent(RecentActivityItem {
                            key: format!("rdp:{hid}"),
                            icon: Icon::Monitor,
                            title: hname.clone(),
                            meta: haddr.clone(),
                            env: Some(henv.clone()),
                            target: RecentActivityTarget::RdpHost(hid.clone()),
                        });
                        this.navigate_to(MainSection::Rdp, cx);
                        if e.click_count >= 2 {
                            let vault = this.vault.clone();
                            let wake = this.wake_notify.clone();
                            this.rdp
                                .open_live_ironrdp_window(&vault, wake, false, window, cx);
                            this.sync_vault_state();
                            cx.notify();
                        }
                    }),
                ),
                move |menu, _window, _cx| {
                    let v1 = view_handle.clone();
                    let v2 = view_handle.clone();
                    let v3 = view_handle.clone();
                    let v4 = view_handle.clone();
                    let id1 = hid_ctx.clone();
                    let id2 = hid_ctx.clone();
                    let id3 = hid_ctx.clone();
                    let id4 = hid_ctx.clone();
                    menu.item(PopupMenuItem::new("打开远程桌面").on_click(
                        move |_, window, cx| {
                            let id = id1.clone();
                            v1.update(cx, |this, cx| {
                                this.rdp.select_host(&id, window, cx);
                                this.navigate_to(MainSection::Rdp, cx);
                                let vault = this.vault.clone();
                                let wake = this.wake_notify.clone();
                                this.rdp
                                    .open_live_ironrdp_window(&vault, wake, false, window, cx);
                                this.sync_vault_state();
                                cx.notify();
                            });
                        },
                    ))
                    .item(PopupMenuItem::new("用系统客户端打开").on_click(
                        move |_, window, cx| {
                            let id = id2.clone();
                            v2.update(cx, |this, cx| {
                                this.rdp.select_host(&id, window, cx);
                                this.rdp.launch_native_fallback(cx);
                                cx.notify();
                            });
                        },
                    ))
                    .separator()
                    .item(PopupMenuItem::new("编辑主机").on_click(move |_, window, cx| {
                        let id = id3.clone();
                        v3.update(cx, |this, cx| {
                            this.rdp.select_host(&id, window, cx);
                            this.navigate_to(MainSection::Rdp, cx);
                            let proj = this.active_project_id.clone();
                            this.rdp.open_edit_host_drawer(proj, window, cx);
                            cx.notify();
                        });
                    }))
                    .item(PopupMenuItem::new("删除主机").on_click(move |_, window, cx| {
                        let id = id4.clone();
                        v4.update(cx, |this, cx| {
                            this.rdp.select_host(&id, window, cx);
                            this.rdp.confirm_delete_host_id = Some(id);
                            this.navigate_to(MainSection::Rdp, cx);
                            cx.notify();
                        });
                    }))
                },
            ));
        }
    }

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(filter_box)
        .child(
            div()
                .id("rdp-sidebar-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(list),
        )
        .into_any_element()
}

/// Main window's RDP Console (`docs/design/src/pages/rdp.mjs`).
pub fn render_rdp(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let rdp = &app.rdp;
    let selected_asset = rdp.selected_asset().cloned();
    let typed_host_raw = rdp.host_input.read(cx).value().trim().to_owned();
    let host_edited_away = selected_asset.as_ref().is_some_and(|a| {
        let saved_addr = format_socket_addr(&a.hostname, a.port);
        !typed_host_raw.is_empty()
            && !typed_host_raw.eq_ignore_ascii_case(&saved_addr)
            && !typed_host_raw.eq_ignore_ascii_case(&a.hostname)
    });
    let host_title = if host_edited_away {
        format!("临时目标 · {typed_host_raw}")
    } else {
        selected_asset
            .as_ref()
            .map(|a| a.name.clone())
            .unwrap_or_else(|| "远程桌面".into())
    };
    let host_env = if host_edited_away {
        "dev"
    } else {
        selected_asset
            .as_ref()
            .map(|a| a.env.as_str())
            .unwrap_or("dev")
    };
    let active_quality = selected_asset
        .as_ref()
        .map(|a| a.quality)
        .unwrap_or(RdpQualityPreset::Balanced);

    // Verify actual Vault secret existence instead of blindly trusting `auth_secret_id.is_some()`!
    let secret_id_opt = selected_asset
        .as_ref()
        .and_then(|a| a.auth_secret_id.as_deref());
    let has_verified_vault_secret = !app.vault_locked
        && secret_id_opt.is_some_and(|sid| app.vault_secrets.iter().any(|m| m.id == sid));
    let has_locked_vault_secret = app.vault_locked && secret_id_opt.is_some();

    let live_count = rdp.connected_session_count();
    let (w, h) = rdp
        .custom_fixed_res
        .unwrap_or_else(|| rdp.launch_res.dims());
    let meta_str = format!("{w} × {h} · {}", short_quality_label(active_quality));

    let tunnel_label = match &rdp.selected_ssh_tunnel_id {
        Some(id) => rdp
            .ssh_store
            .hosts
            .iter()
            .find(|h| &h.id == id)
            .map(|h| format!("经隧道 · {}", h.name))
            .unwrap_or_else(|| "经隧道 · 未找到跳板机".into()),
        None => "直连".into(),
    };

    // 44px Toolbar (`rdp.mjs`)
    let top_bar = toolbar(pal)
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .gap(px(8.0))
                .items_center()
                .child(status_dot(live_count > 0, pal))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(host_title),
                )
                .when_some(env_badge(host_env, pal), |el, b| el.child(b))
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(meta_str),
                ),
        )
        .child(
            v3_btn(
                "rdp-toggle-mac",
                "⌘ 当 Ctrl",
                Some(Icon::Keyboard),
                if rdp.keymap.mac_cmd_to_ctrl {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.rdp.keymap.mac_cmd_to_ctrl = !this.rdp.keymap.mac_cmd_to_ctrl;
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "rdp-toggle-clip",
                "剪贴板",
                Some(Icon::Clipboard),
                if rdp.clipboard_policy.enabled {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.rdp.clipboard_policy.enabled = !this.rdp.clipboard_policy.enabled;
                let clip_en = this.rdp.clipboard_policy.enabled;
                if let Some(a) = this.rdp.selected_asset_mut() {
                    a.enable_clipboard = clip_en;
                }
                let _ = this.rdp.store.save(&this.rdp.assets_path);
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "rdp-tb-share",
                "共享目录",
                Some(Icon::HardDrive),
                if rdp.folder_policy.is_enabled() || rdp.share_drawer_open {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                if this.rdp.share_drawer_open {
                    this.rdp.close_drawers();
                } else {
                    this.rdp.open_share_drawer(window, cx);
                }
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "rdp-tb-import",
                "导入",
                Some(Icon::Download),
                if rdp.import_drawer_open {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                if this.rdp.import_drawer_open {
                    this.rdp.close_drawers();
                } else {
                    this.rdp.open_import_drawer(window, cx);
                }
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "rdp-tb-new-host",
                "新建主机",
                Some(Icon::Plus),
                if rdp.host_drawer_open && rdp.editing_host_id.is_none() {
                    BtnKind::Active
                } else {
                    BtnKind::Secondary
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                let proj = this.active_project_id.clone();
                this.rdp.open_new_host_drawer(proj, window, cx);
                cx.notify();
            })),
        );

    // Resolution segmented switcher (persists display_mode so `.rdp` FixedScale never silently overrides!)
    let mut res_seg = seg_container(pal);
    for (res_opt, label, rw, rh) in RdpLaunchResolution::ALL {
        let opt = *res_opt;
        let rw = *rw;
        let rh = *rh;
        let active = rdp.custom_fixed_res.is_none() && rdp.launch_res == opt;
        res_seg = res_seg.child(
            seg_item(
                SharedString::from(format!("rdp-res-{label}")),
                *label,
                active,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.rdp.launch_res = opt;
                this.rdp.custom_fixed_res = None;
                let dyn_en = this.rdp.dynamic_resize_enabled;
                if let Some(a) = this.rdp.selected_asset_mut() {
                    a.display_mode = if dyn_en {
                        RdpDisplayMode::DynamicResize
                    } else {
                        RdpDisplayMode::FixedScale {
                            width: rw,
                            height: rh,
                        }
                    };
                }
                let _ = this.rdp.store.save(&this.rdp.assets_path);
                this.rdp.feedback = format!("初始分辨率已设为 {}", opt.label());
                cx.notify();
            })),
        );
    }

    let pinned_fp = selected_asset
        .as_ref()
        .and_then(|a| a.server_cert_fingerprint_sha256.clone());

    let prod_share_confirm_banner = if rdp.pending_prod_share_confirm
        && let Some(grant) = rdp.folder_policy.active_grant().cloned()
    {
        Some(
            v_flex()
                .w_full()
                .p(px(12.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.danger_tint)
                .border_1()
                .border_color(pal.danger.opacity(0.45))
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_14(Icon::TriangleAlert, pal.danger))
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(12.0))
                                .line_height(px(18.0))
                                .text_color(pal.text_1)
                                .child(format!(
                                    "即将向生产主机共享本地目录（只读 · \\\\tsclient\\{}），请确认该目录不含敏感凭据。",
                                    grant.share_name
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            v3_btn(
                                "rdp-prod-share-strip-connect",
                                "关闭共享并连接",
                                None,
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.rdp.folder_policy.revoke();
                                this.rdp.rdpdr_dir_input.update(cx, |i, cx| {
                                    i.set_value(String::new(), window, cx)
                                });
                                let vault = this.vault.clone();
                                let wake = this.wake_notify.clone();
                                this.rdp
                                    .open_live_ironrdp_window(&vault, wake, true, window, cx);
                                this.sync_vault_state();
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "rdp-prod-share-confirm-connect",
                                "确认共享并连接",
                                None,
                                BtnKind::Danger,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                let vault = this.vault.clone();
                                let wake = this.wake_notify.clone();
                                this.rdp
                                    .open_live_ironrdp_window(&vault, wake, true, window, cx);
                                this.sync_vault_state();
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "rdp-prod-share-cancel",
                                "取消",
                                None,
                                BtnKind::Ghost,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rdp.pending_prod_share_confirm = false;
                                cx.notify();
                            })),
                        ),
                ),
        )
    } else {
        None
    };

    // Connection configuration card
    let connect_card = v_flex()
        .flex_none()
        .w_full()
        .max_w(px(760.0))
        .p(px(24.0))
        .gap(px(16.0))
        .rounded(dim::RAD_SCENE)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_size(px(16.0))
                                .line_height(px(24.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("连接远程桌面"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child("在独立窗口打开远程画面，支持双向剪贴板、证书校验与自适应分辨率"),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(4.0))
                        .items_center()
                        .when(selected_asset.is_some(), |el| {
                            el.child(
                                icon_btn_tip(
                                    "rdp-edit-sel-host",
                                    Icon::Pencil,
                                    false,
                                    "编辑主机信息",
                                    None,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let proj = this.active_project_id.clone();
                                    this.rdp.open_edit_host_drawer(proj, window, cx);
                                    cx.notify();
                                })),
                            )
                        })
                        .when_some(selected_asset.as_ref().map(|a| a.id.clone()), |el, hid| {
                            let confirming =
                                rdp.confirm_delete_host_id.as_deref() == Some(hid.as_str());
                            if confirming {
                                el.child(
                                    h_flex()
                                        .flex_none()
                                        .gap(px(6.0))
                                        .items_center()
                                        .child(
                                            v3_btn(
                                                "rdp-del-cancel",
                                                "取消",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.rdp.confirm_delete_host_id = None;
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            v3_btn(
                                                "rdp-del-sel-host",
                                                "确认删除",
                                                Some(Icon::Trash),
                                                BtnKind::Danger,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                let vault = this.vault.clone();
                                                this.rdp.delete_host(&hid, &vault, window, cx);
                                                this.sync_vault_state();
                                                cx.notify();
                                            })),
                                        ),
                                )
                            } else {
                                el.child(
                                    icon_btn_tip(
                                        "rdp-del-sel-host",
                                        Icon::Trash,
                                        false,
                                        "删除当前主机",
                                        None,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.rdp.confirm_delete_host_id = Some(hid.clone());
                                        cx.notify();
                                    })),
                                )
                            }
                        }),
                ),
        )
        .when_some(prod_share_confirm_banner, |el, b| el.child(b))
        .child(
            v_flex()
                .w_full()
                .gap(px(12.0))
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(12.0))
                        .items_start()
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(pal.text_3)
                                        .child("主机地址"),
                                )
                                .child(v3_input(&rdp.host_input, pal.bg_1, true)),
                        )
                        .child(
                            v_flex()
                                .w(px(220.0))
                                .min_w(px(140.0))
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(pal.text_3)
                                        .child("登录账号"),
                                )
                                .child(v3_input(&rdp.user_input, pal.bg_1, true)),
                        ),
                )
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(4.0))
                        .child(
                            h_flex()
                                .w_full()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(pal.text_3)
                                        .child("登录密码"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(if has_verified_vault_secret {
                                            pal.live
                                        } else if has_locked_vault_secret {
                                            pal.ansi_yellow
                                        } else {
                                            pal.text_3
                                        })
                                        .child(if has_verified_vault_secret {
                                            "已加密保存在保险库"
                                        } else if has_locked_vault_secret {
                                            "保险库已锁定（连接时需解锁）"
                                        } else {
                                            "尚未保存密码"
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(8.0))
                                .items_center()
                                .child(
                                    div().flex_1().min_w_0().child(
                                        v3_input(&rdp.pass_input, pal.bg_1, false)
                                            .mask_toggle(),
                                    ),
                                )
                                .child(
                                    v3_btn(
                                        "rdp-save-vault",
                                        if has_verified_vault_secret {
                                            "更新密码"
                                        } else {
                                            "存入保险库"
                                        },
                                        Some(Icon::KeyRound),
                                        BtnKind::Secondary,
                                        true,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let vault = this.vault.clone();
                                        this.rdp.save_password_to_vault(&vault, window, cx);
                                        this.sync_vault_state();
                                        cx.notify();
                                    })),
                                ),
                        ),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_center()
                .flex_wrap()
                .child(res_seg)
                .child(
                    v3_btn(
                        "rdp-toggle-dynres",
                        if rdp.dynamic_resize_enabled {
                            "自适应窗口"
                        } else {
                            "固定分辨率"
                        },
                        None,
                        if rdp.dynamic_resize_enabled {
                            BtnKind::Active
                        } else {
                            BtnKind::Secondary
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.rdp.dynamic_resize_enabled = !this.rdp.dynamic_resize_enabled;
                        let dyn_en = this.rdp.dynamic_resize_enabled;
                        let (rw, rh) = this
                            .rdp
                            .custom_fixed_res
                            .unwrap_or_else(|| this.rdp.launch_res.dims());
                        if let Some(a) = this.rdp.selected_asset_mut() {
                            a.display_mode = if dyn_en {
                                RdpDisplayMode::DynamicResize
                            } else {
                                RdpDisplayMode::FixedScale {
                                    width: rw,
                                    height: rh,
                                }
                            };
                        }
                        let _ = this.rdp.store.save(&this.rdp.assets_path);
                        cx.notify();
                    })),
                )
                .child({
                    let q_items = vec![
                        DropdownItem::new(
                            RdpQualityPreset::LanSharp,
                            "清晰（局域网高画质）",
                            active_quality == RdpQualityPreset::LanSharp,
                        ),
                        DropdownItem::new(
                            RdpQualityPreset::Balanced,
                            "平衡（默认）",
                            active_quality == RdpQualityPreset::Balanced,
                        ),
                        DropdownItem::new(
                            RdpQualityPreset::LowBandwidth,
                            "省流（弱网低带宽）",
                            active_quality == RdpQualityPreset::LowBandwidth,
                        ),
                    ];
                    v3_select(
                        "rdp-quality-sel",
                        format!("画质 · {}", short_quality_label(active_quality)),
                        q_items,
                        pal,
                        cx,
                        |this, next, _, cx| {
                            if let Some(a) = this.rdp.selected_asset_mut() {
                                a.quality = next;
                            }
                            let _ = this.rdp.store.save(&this.rdp.assets_path);
                            this.rdp.feedback =
                                format!("画质已设为 {}", short_quality_label(next));
                            cx.notify();
                        },
                    )
                })
                .child({
                    let cur_tun = rdp.selected_ssh_tunnel_id.clone();
                    let mut tun_items = vec![DropdownItem::new(None, "直连", cur_tun.is_none())];
                    for h in &rdp.ssh_store.hosts {
                        tun_items.push(
                            DropdownItem::new(
                                Some(h.id.clone()),
                                h.name.clone(),
                                cur_tun.as_deref() == Some(h.id.as_str()),
                            )
                            .meta(format!("{}@{}", h.username, h.hostname)),
                        );
                    }
                    v3_select(
                        "rdp-tunnel-sel",
                        tunnel_label,
                        tun_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.rdp.selected_ssh_tunnel_id = picked.clone();
                            if let Some(a) = this.rdp.selected_asset_mut() {
                                a.ssh_tunnel_host_id = picked;
                            }
                            let _ = this.rdp.store.save(&this.rdp.assets_path);
                            cx.notify();
                        },
                    )
                }),
        )
        .when_some(pinned_fp, |el, fp| {
            el.child(
                h_flex()
                    .w_full()
                    .px(px(10.0))
                    .py(px(6.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .child(icon_14(Icon::ShieldCheck, pal.live))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(11.0))
                            .text_color(pal.text_2)
                            .child(format!("已固定证书指纹：{}", short_fingerprint(&fp))),
                    )
                    .child(
                        v3_btn(
                            "rdp-reset-fp",
                            "重置指纹",
                            None,
                            BtnKind::Ghost,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rdp.reset_selected_host_fingerprint();
                            cx.notify();
                        })),
                    ),
            )
        })
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .flex_wrap()
                .items_center()
                .child(
                    v3_btn(
                        "rdp-launch-pri",
                        "打开远程桌面",
                        Some(Icon::Monitor),
                        BtnKind::Primary,
                        true,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        let vault = this.vault.clone();
                        let wake = this.wake_notify.clone();
                        this.rdp
                            .open_live_ironrdp_window(&vault, wake, false, window, cx);
                        this.sync_vault_state();
                        cx.notify();
                    })),
                )
                .child(
                    v3_btn(
                        "rdp-native-mstsc",
                        "系统客户端",
                        Some(Icon::ExternalLink),
                        BtnKind::Ghost,
                        true,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.rdp.launch_native_fallback(cx);
                        cx.notify();
                    })),
                )
                .child(div().flex_1())
                .child(
                    v3_btn("rdp-save-host", "保存主机", None, BtnKind::Ghost, true, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            let proj = this.active_project_id.clone();
                            this.rdp.save_current_as_host(proj, window, cx);
                            cx.notify();
                        }),
                    ),
                ),
        );

    // Active sessions list card (clickable row focuses RDP window; "断开" closes window & removes entry!)
    let sessions_card = if !rdp.active_sessions.is_empty() {
        let hover_bg = pal.raise;
        let mut s_rows = v_flex().w_full();
        for (idx, sess) in rdp.active_sessions.iter().enumerate() {
            let telem = sess.telemetry.lock().map(|t| t.clone()).unwrap_or_default();
            let sid_focus = sess.id.clone();
            let sid_kill = sess.id.clone();
            let is_live = sess.is_connected();
            let state_badge = match telem.state {
                RdpConnState::Connected => "在线",
                RdpConnState::Connecting => "连接中",
                RdpConnState::Failed => "失败",
                RdpConnState::Disconnected => "已断开",
            };
            s_rows = s_rows.child(
                h_flex()
                    .id(("rdp-active-sess", idx))
                    .flex_none()
                    .w_full()
                    .px(px(16.0))
                    .py(px(12.0))
                    .gap(px(12.0))
                    .items_center()
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .when(idx > 0, |el| el.border_t_1().border_color(pal.line))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.rdp.focus_session_window(&sid_focus, cx);
                    }))
                    .child(status_dot(is_live, pal))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .gap(px(8.0))
                                    .items_center()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(13.0))
                                            .line_height(px(20.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.text_1)
                                            .child(sess.title.clone()),
                                    )
                                    .when(sess.is_prod, |el| {
                                        el.when_some(env_badge("prod", pal), |e, b| e.child(b))
                                    })
                                    .child(
                                        div()
                                            .flex_none()
                                            .text_size(px(11.0))
                                            .text_color(if is_live {
                                                pal.live
                                            } else if telem.state == RdpConnState::Failed {
                                                pal.danger
                                            } else {
                                                pal.text_3
                                            })
                                            .child(state_badge),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family(mono_font_family())
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(format!(
                                        "{} · {} · {}",
                                        sess.host_port, sess.username, telem.status_text
                                    )),
                            ),
                    )
                    .child(
                        v3_btn(("rdp-kill-sess", idx), "断开", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.rdp.terminate_and_close_session(&sid_kill, cx);
                                cx.notify();
                            })),
                    ),
            );
        }
        Some(
            v_flex()
                .flex_none()
                .w_full()
                .max_w(px(760.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .overflow_hidden()
                .child(
                    h_flex()
                        .flex_none()
                        .h(px(36.0))
                        .px(px(16.0))
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(pal.line)
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!("远程窗口会话 · {}", rdp.active_sessions.len()))
                        .child("点击行唤起对应窗口"),
                )
                .child(s_rows),
        )
    } else {
        None
    };

    // Right Overlay Drawers with click-outside backdrop, `.max_w_full()`, and inline errors!
    let drawer: Option<AnyElement> = if rdp.share_drawer_open {
        let share_panel = v_flex()
            .id("rdp-share-drawer")
            .absolute()
            .top(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .w(dim::DRAWER_W)
            .max_w_full()
            .bg(pal.bg_2)
            .border_l_1()
            .border_color(pal.line)
            .shadow_lg()
            .overflow_hidden()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                h_flex()
                    .flex_none()
                    .h(dim::TOOL_H)
                    .pl(px(16.0))
                    .pr(px(8.0))
                    .items_center()
                    .border_b_1()
                    .border_color(pal.line)
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child("共享目录"),
                    )
                    .child(div().flex_1())
                    .child(
                        icon_btn_tip("rdp-share-close", Icon::X, false, "关闭", None, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rdp.close_drawers();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .id("rdp-share-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(
                        v_flex()
                            .w_full()
                            .p(px(16.0))
                            .gap(px(12.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(18.0))
                                    .text_color(pal.text_3)
                                    .child("默认关闭，仅对当前主机生效且按会话只读共享单个目录；自动拒绝整盘、用户主目录、敏感凭据目录及越界符号链接，切换主机时自动撤销"),
                            )
                            .when_some(rdp.folder_policy.active_grant().cloned(), |el, grant| {
                                el.child(
                                    v_flex()
                                        .w_full()
                                        .p(px(12.0))
                                        .gap(px(4.0))
                                        .rounded(dim::RAD_ROW)
                                        .bg(pal.bg_1)
                                        .border_1()
                                        .border_color(pal.line)
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .line_height(px(16.0))
                                                .text_color(pal.live)
                                                .child("已授权只读共享"),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .truncate()
                                                .font_family(mono_font_family())
                                                .text_size(px(12.0))
                                                .line_height(px(18.0))
                                                .text_color(pal.text_1)
                                                .child(grant.host_root.display().to_string()),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .truncate()
                                                .font_family(mono_font_family())
                                                .text_size(px(12.0))
                                                .line_height(px(16.0))
                                                .text_color(pal.text_3)
                                                .child(format!(
                                                    "远端路径 \\\\tsclient\\{}",
                                                    grant.share_name
                                                )),
                                        ),
                                )
                            })
                            .child(
                                h_flex()
                                    .w_full()
                                    .gap(px(6.0))
                                    .items_center()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .child(v3_input(&rdp.rdpdr_dir_input, pal.bg_1, true)),
                                    )
                                    .child(
                                        browse_icon_btn(
                                            "rdp-share-browse",
                                            "选择本地共享目录",
                                            pal,
                                        )
                                        .on_click(cx.listener(|_, _, window, cx| {
                                            pick_directory_for(
                                                "选择要只读共享的本地目录",
                                                window,
                                                cx,
                                                |this, path, window, cx| {
                                                    this.rdp.rdpdr_dir_input.update(cx, |i, cx| {
                                                        i.set_value(
                                                            path.to_string_lossy().into_owned(),
                                                            window,
                                                            cx,
                                                        );
                                                    });
                                                },
                                            );
                                        })),
                                    ),
                            )
                            .when_some(rdp.share_drawer_error.clone(), |el, err| {
                                el.child(
                                    div()
                                        .p(px(10.0))
                                        .rounded(dim::RAD_ROW)
                                        .bg(pal.danger_tint)
                                        .border_1()
                                        .border_color(pal.danger.opacity(0.4))
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(pal.danger)
                                        .child(err),
                                )
                            })
                            .child(
                                h_flex()
                                    .gap(px(8.0))
                                    .child(
                                        v3_btn(
                                            "rdp-grant-dir",
                                            "授权只读",
                                            None,
                                            BtnKind::Primary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.rdp.apply_rdpdr_folder_grant(cx);
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        v3_btn(
                                            "rdp-revoke-dir",
                                            "撤销",
                                            None,
                                            BtnKind::Secondary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.rdp.folder_policy.revoke();
                                            this.rdp.share_drawer_error = None;
                                            this.rdp.pending_prod_share_confirm = false;
                                            this.rdp.rdpdr_dir_input.update(cx, |i, cx| {
                                                i.set_value(String::new(), window, cx)
                                            });
                                            this.rdp.feedback = "已关闭共享文件夹".into();
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    ),
            );
        Some(wrap_drawer_backdrop(share_panel, pal, cx))
    } else if rdp.import_drawer_open {
        let import_panel = v_flex()
            .id("rdp-import-drawer")
            .absolute()
            .top(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .w(dim::DRAWER_W)
            .max_w_full()
            .bg(pal.bg_2)
            .border_l_1()
            .border_color(pal.line)
            .shadow_lg()
            .overflow_hidden()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                h_flex()
                    .flex_none()
                    .h(dim::TOOL_H)
                    .pl(px(16.0))
                    .pr(px(8.0))
                    .items_center()
                    .border_b_1()
                    .border_color(pal.line)
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child("导入远程桌面"),
                    )
                    .child(div().flex_1())
                    .child(
                        icon_btn_tip("rdp-import-close", Icon::X, false, "关闭", None, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rdp.close_drawers();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .id("rdp-import-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(
                        v_flex()
                            .w_full()
                            .p(px(16.0))
                            .gap(px(12.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(18.0))
                                    .text_color(pal.text_3)
                                    .child("粘贴 4A 导出的 rdp:// 链接或 .rdp 文件内容，或直接从本机选取 .rdp 文件（导入时自动剥离整盘映射）"),
                            )
                            .child(
                                h_flex().gap(px(8.0)).child(
                                    v3_btn(
                                        "rdp-import-pick-file",
                                        "从 .rdp 文件读取",
                                        Some(Icon::FolderOpen),
                                        BtnKind::Secondary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|_, _, window, cx| {
                                        pick_file_for(
                                            "选择 .rdp 配置文件",
                                            window,
                                            cx,
                                            |this, path, window, cx| {
                                                match std::fs::read(&path) {
                                                    Ok(bytes) => {
                                                        let text = if bytes.starts_with(&[0xFF, 0xFE]) {
                                                            let u16s: Vec<u16> = bytes[2..]
                                                                .as_chunks::<2>()
                                                                .0
                                                                .iter()
                                                                .map(|&c| u16::from_le_bytes(c))
                                                                .collect();
                                                            String::from_utf16_lossy(&u16s)
                                                        } else {
                                                            String::from_utf8_lossy(&bytes).into_owned()
                                                        };
                                                        this.rdp.portal_import_input.update(
                                                            cx,
                                                            |i, cx| i.set_value(text, window, cx),
                                                        );
                                                        this.rdp.import_drawer_error = None;
                                                    }
                                                    Err(e) => {
                                                        this.rdp.import_drawer_error =
                                                            Some(format!("读取文件失败：{e}"));
                                                    }
                                                }
                                                cx.notify();
                                            },
                                        );
                                    })),
                                ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .h(px(140.0))
                                    .child(v3_textarea(&rdp.portal_import_input, pal.bg_1, true)),
                            )
                            .when_some(rdp.import_drawer_error.clone(), |el, err| {
                                el.child(
                                    div()
                                        .p(px(10.0))
                                        .rounded(dim::RAD_ROW)
                                        .bg(pal.danger_tint)
                                        .border_1()
                                        .border_color(pal.danger.opacity(0.4))
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(pal.danger)
                                        .child(err),
                                )
                            })
                            .child(
                                h_flex().justify_end().child(
                                    v3_btn(
                                        "rdp-import-portal",
                                        "解析导入",
                                        None,
                                        BtnKind::Primary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        if this.rdp.import_portal_target(window, cx) {
                                            this.rdp.import_drawer_open = false;
                                        }
                                        cx.notify();
                                    })),
                                ),
                            ),
                    ),
            );
        Some(wrap_drawer_backdrop(import_panel, pal, cx))
    } else if rdp.host_drawer_open {
        let is_edit = rdp.editing_host_id.is_some();
        let mut env_seg = seg_container(pal);
        for (val, label) in [("dev", "开发"), ("staging", "预发"), ("prod", "生产")] {
            let v = val.to_string();
            env_seg = env_seg.child(
                seg_item(
                    SharedString::from(format!("rdp-edit-env-{val}")),
                    label,
                    rdp.edit_env == val,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.rdp.edit_env = v.clone();
                    cx.notify();
                })),
            );
        }

        let edit_proj_label = rdp
            .edit_project_id
            .as_deref()
            .map(|pid| app.project_label_for(pid))
            .unwrap_or_else(|| "未归属".into());

        let edit_tunnel_label = match &rdp.edit_ssh_tunnel_id {
            Some(id) => rdp
                .ssh_store
                .hosts
                .iter()
                .find(|h| &h.id == id)
                .map(|h| format!("经隧道 · {}", h.name))
                .unwrap_or_else(|| "经隧道".into()),
            None => "直连（不使用 SSH 隧道）".into(),
        };

        let host_panel = v_flex()
            .id("rdp-host-drawer")
            .absolute()
            .top(px(0.0))
            .right(px(0.0))
            .bottom(px(0.0))
            .w(dim::DRAWER_W)
            .max_w_full()
            .bg(pal.bg_2)
            .border_l_1()
            .border_color(pal.line)
            .shadow_lg()
            .overflow_hidden()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                h_flex()
                    .flex_none()
                    .h(dim::TOOL_H)
                    .pl(px(16.0))
                    .pr(px(8.0))
                    .items_center()
                    .border_b_1()
                    .border_color(pal.line)
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child(if is_edit { "编辑远程主机" } else { "新建远程主机" }),
                    )
                    .child(div().flex_1())
                    .child(
                        icon_btn_tip("rdp-host-drawer-close", Icon::X, false, "关闭", None, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rdp.close_drawers();
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .id("rdp-host-drawer-body")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(
                        v_flex()
                            .w_full()
                            .p(px(16.0))
                            .gap(px(12.0))
                            .child(
                                v_flex()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("名称"),
                                    )
                                    .child(v3_input(&rdp.edit_name_input, pal.bg_1, false)),
                            )
                            .child(
                                v_flex()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("主机地址:端口"),
                                    )
                                    .child(v3_input(&rdp.edit_host_input, pal.bg_1, true)),
                            )
                            .child(
                                v_flex()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("登录账号"),
                                    )
                                    .child(v3_input(&rdp.edit_user_input, pal.bg_1, true)),
                            )
                            .child(
                                v_flex()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("环境级别"),
                                    )
                                    .child(env_seg),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("所属项目"),
                                    )
                                    .child({
                                        let cur_p = rdp.edit_project_id.clone();
                                        let mut proj_items = vec![DropdownItem::new(
                                            None,
                                            "未归属",
                                            cur_p.is_none(),
                                        )];
                                        for p in &app.config.projects {
                                            proj_items.push(DropdownItem::new(
                                                Some(p.id.clone()),
                                                p.name.clone(),
                                                cur_p.as_deref() == Some(p.id.as_str()),
                                            ));
                                        }
                                        v3_select(
                                            "rdp-edit-proj-sel",
                                            edit_proj_label,
                                            proj_items,
                                            pal,
                                            cx,
                                            |this, picked, _, cx| {
                                                this.rdp.edit_project_id = picked;
                                                cx.notify();
                                            },
                                        )
                                    }),
                            )
                            .child(
                                v_flex()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child("SSH 跳板隧道"),
                                    )
                                    .child({
                                        let cur_tun = rdp.edit_ssh_tunnel_id.clone();
                                        let mut tun_items = vec![DropdownItem::new(
                                            None,
                                            "直连（不使用 SSH 隧道）",
                                            cur_tun.is_none(),
                                        )];
                                        for h in &rdp.ssh_store.hosts {
                                            tun_items.push(
                                                DropdownItem::new(
                                                    Some(h.id.clone()),
                                                    h.name.clone(),
                                                    cur_tun.as_deref() == Some(h.id.as_str()),
                                                )
                                                .meta(format!("{}@{}", h.username, h.hostname)),
                                            );
                                        }
                                        v3_select(
                                            "rdp-edit-tun-sel",
                                            edit_tunnel_label,
                                            tun_items,
                                            pal,
                                            cx,
                                            |this, picked, _, cx| {
                                                this.rdp.edit_ssh_tunnel_id = picked;
                                                cx.notify();
                                            },
                                        )
                                    }),
                            )
                            .when_some(rdp.host_drawer_error.clone(), |el, err| {
                                el.child(
                                    div()
                                        .p(px(10.0))
                                        .rounded(dim::RAD_ROW)
                                        .bg(pal.danger_tint)
                                        .border_1()
                                        .border_color(pal.danger.opacity(0.4))
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(pal.danger)
                                        .child(err),
                                )
                            })
                            .child(
                                h_flex()
                                    .pt(px(4.0))
                                    .gap(px(8.0))
                                    .justify_end()
                                    .child(
                                        v3_btn(
                                            "rdp-host-drawer-cancel",
                                            "取消",
                                            None,
                                            BtnKind::Ghost,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.rdp.close_drawers();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        v3_btn(
                                            "rdp-host-drawer-save",
                                            if is_edit { "保存修改" } else { "添加主机" },
                                            None,
                                            BtnKind::Primary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.rdp.save_host_drawer(window, cx);
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    ),
            );
        Some(wrap_drawer_backdrop(host_panel, pal, cx))
    } else {
        None
    };

    let feedback_is_err = rdp.feedback.contains("失败")
        || rdp.feedback.contains("请")
        || rdp.feedback.contains("无效")
        || rdp.feedback.contains("不能")
        || rdp.feedback.contains("拒绝")
        || rdp.feedback.contains("锁定")
        || rdp.feedback.contains("未找到");

    let canvas_area = div()
        .id("rdp-canvas-scroll")
        .flex_1()
        .min_h_0()
        .w_full()
        .bg(pal.bg_1)
        .overflow_y_scrollbar()
        .child(
            v_flex()
                .w_full()
                .p(px(32.0))
                .gap(px(16.0))
                .items_center()
                .child(connect_card)
                .when_some(sessions_card, |el, s| el.child(s))
                .when(!rdp.feedback.is_empty() && rdp.feedback != "就绪", |el| {
                    el.child(
                        div()
                            .flex_none()
                            .w_full()
                            .max_w(px(760.0))
                            .px(px(12.0))
                            .py(px(8.0))
                            .rounded(dim::RAD_ROW)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(if feedback_is_err {
                                pal.danger.opacity(0.35)
                            } else {
                                pal.line
                            })
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .text_color(if feedback_is_err {
                                pal.danger
                            } else {
                                pal.text_2
                            })
                            .child(rdp.feedback.clone()),
                    )
                }),
        );

    div()
        .relative()
        .size_full()
        .overflow_hidden()
        .child(
            v_flex()
                .size_full()
                .overflow_hidden()
                .child(top_bar)
                .child(canvas_area),
        )
        .when_some(drawer, |el, d| el.child(d))
        .into_any_element()
}

fn wrap_drawer_backdrop(
    panel: impl IntoElement,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    div()
        .id("rdp-drawer-backdrop")
        .absolute()
        .top(dim::TOOL_H)
        .left_0()
        .right_0()
        .bottom_0()
        .bg(pal.scrim)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.rdp.close_drawers();
                cx.notify();
            }),
        )
        .child(panel)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prod_asset() -> RdpAsset {
        RdpAsset {
            id: "rdp_prod_1".into(),
            name: "生产跳板机".into(),
            group: "production/windows".into(),
            env: "prod".into(),
            project_id: Some("trade-core".into()),
            tags: vec!["prod".into()],
            hostname: "10.20.40.15".into(),
            port: 3389,
            domain: Some("CORP".into()),
            username: "ops_admin".into(),
            auth_secret_id: Some("sec_prod_secret".into()),
            ssh_tunnel_host_id: None,
            server_cert_fingerprint_sha256: Some("SHA256:prodpin".into()),
            quality: RdpQualityPreset::LowBandwidth,
            display_mode: RdpDisplayMode::DynamicResize,
            enable_clipboard: true,
            shared_folder: None,
            prefer_native_client: false,
            gateway_hostname: None,
        }
    }

    #[::core::prelude::v1::test]
    fn effective_asset_isolates_cross_host_secrets_prod_env_and_tofu_pin() {
        let prod = sample_prod_asset();

        // Typing a DIFFERENT IP while prod host is selected MUST NOT inherit prod secret, env, or TOFU pin!
        let adhoc = resolve_effective_asset(
            Some(&prod),
            "192.168.1.99:3390",
            "devuser",
            true,
            None,
            RdpLaunchResolution::Fhd1920x1080,
            None,
            false,
        )
        .expect("valid adhoc host");
        assert_eq!(adhoc.hostname, "192.168.1.99");
        assert_eq!(adhoc.port, 3390);
        assert_eq!(adhoc.env, "dev");
        assert!(!adhoc.is_prod());
        assert!(adhoc.auth_secret_id.is_none());
        assert!(adhoc.server_cert_fingerprint_sha256.is_none());
        assert_eq!(
            adhoc.display_mode,
            RdpDisplayMode::FixedScale {
                width: 1920,
                height: 1080
            }
        );

        // Matching the selected prod host preserves its Vault secret, env=prod, and TOFU pin
        let matched = resolve_effective_asset(
            Some(&prod),
            "10.20.40.15:3389",
            "CORP\\ops_admin",
            true,
            None,
            RdpLaunchResolution::Hd1280x720,
            None,
            true,
        )
        .expect("matched prod host");
        assert_eq!(matched.auth_secret_id.as_deref(), Some("sec_prod_secret"));
        assert_eq!(
            matched.server_cert_fingerprint_sha256.as_deref(),
            Some("SHA256:prodpin")
        );
        assert!(matched.is_prod());
        assert_eq!(matched.display_mode, RdpDisplayMode::DynamicResize);

        // Rejects empty host, invalid port, empty user, and parses IPv6 cleanly
        assert!(
            resolve_effective_asset(
                Some(&prod),
                "",
                "admin",
                true,
                None,
                RdpLaunchResolution::Hd1280x720,
                None,
                true,
            )
            .is_err()
        );
        assert!(
            resolve_effective_asset(
                Some(&prod),
                "10.20.40.15:notaport",
                "admin",
                true,
                None,
                RdpLaunchResolution::Hd1280x720,
                None,
                true,
            )
            .is_err()
        );
        assert!(
            resolve_effective_asset(
                Some(&prod),
                "[::1]:3391",
                "",
                true,
                None,
                RdpLaunchResolution::Hd1280x720,
                None,
                true,
            )
            .is_err()
        );
        let ipv6 = resolve_effective_asset(
            Some(&prod),
            "[::1]:3391",
            "LAB\\tester",
            true,
            None,
            RdpLaunchResolution::Hd1280x720,
            None,
            true,
        )
        .expect("IPv6 host");
        assert_eq!(ipv6.hostname, "::1");
        assert_eq!(ipv6.port, 3391);
        assert_eq!(ipv6.domain.as_deref(), Some("LAB"));
        assert_eq!(ipv6.username, "tester");
    }

    #[::core::prelude::v1::test]
    fn letterbox_hit_testing_rejects_outside_clicks_and_projects_inside() {
        // 1600x900 canvas rendering 800x600 remote desktop (4:3 inside 16:9):
        // scale = min(1600/800=2.0, 900/600=1.5) = 1.5 -> draw_w = 1200, draw_h = 900, left = 200..1400
        assert_eq!(
            project_canvas_point_to_rdp(50.0, 450.0, 0.0, 0.0, 1600.0, 900.0, 800.0, 600.0, false),
            None,
            "click in left black letterbox bar must return None"
        );
        assert_eq!(
            project_canvas_point_to_rdp(1500.0, 450.0, 0.0, 0.0, 1600.0, 900.0, 800.0, 600.0, false),
            None,
            "click in right black letterbox bar must return None"
        );
        // Active drag outside letterbox clamps cleanly to edge
        assert_eq!(
            project_canvas_point_to_rdp(50.0, 450.0, 0.0, 0.0, 1600.0, 900.0, 800.0, 600.0, true),
            Some((0, 300))
        );
        // Center of desktop maps cleanly to (400, 300)
        assert_eq!(
            project_canvas_point_to_rdp(800.0, 450.0, 0.0, 0.0, 1600.0, 900.0, 800.0, 600.0, false),
            Some((400, 300))
        );
    }

    #[::core::prelude::v1::test]
    fn wheel_accumulator_emits_windows_120_units_and_coalesces_trackpad_micro_deltas() {
        let mut acc = RdpWheelAccumulator::default();
        // Standard 1-line mouse wheel notch -> ±120 Windows WHEEL_DELTA
        assert_eq!(acc.push_lines(0.0, 1.0), (None, Some(120)));
        assert_eq!(acc.push_lines(0.0, -1.0), (None, Some(-120)));
        assert_eq!(acc.push_lines(0.0, 5.0), (None, Some(240)));

        // Micro trackpad deltas below threshold coalesce instead of flooding packets
        assert_eq!(acc.push_pixels(0.0, 4.0), (None, None)); // 12 units (< 30)
        assert_eq!(acc.push_pixels(0.0, 4.0), (None, None)); // 24 units (< 30)
        assert_eq!(acc.push_pixels(0.0, 4.0), (None, Some(36))); // 36 units -> flushes!
    }
}
