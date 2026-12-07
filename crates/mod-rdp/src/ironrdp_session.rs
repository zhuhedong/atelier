use crate::assets::{RdpAsset, RdpQualityPreset};
use crate::channels::{ClipboardPolicy, RdpdrFolderPolicy};
use crate::cliprdr_bridge::{AtelierCliprdrBackend, ClipboardBridgeHandle, CliprdrCommand};
use crate::framebuffer::RdpFramebufferPublisher;
use crate::keymap::{
    HostKeyModifiers, KeyAction, RdpInputEvent, RdpKeymapConfig, RdpMouseButton,
    logical_key_to_scancode, scancodes,
};
use crate::rdpdr_bridge::{AtelierRdpdrBackend, active_drive_announcement};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ironrdp::cliprdr::CliprdrClient;
use ironrdp::connector::{
    BitmapConfig, ClientConnector, Config, Credentials, DesktopSize, Sequence as _,
    connection_activation::{ConnectionActivationSequence, ConnectionActivationState},
    legacy::{IoChannelPdu, decode_io_channel, decode_send_data_indication, decode_share_control},
};
use ironrdp::displaycontrol::client::DisplayControlClient;
use ironrdp::displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp::dvc::DrdynvcClient;
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{
    Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode, WheelRotations,
};
use ironrdp::pdu::Action;
use ironrdp::pdu::geometry::Rectangle as _;
use ironrdp::pdu::nego::NegoRequestData;
use ironrdp::pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType};
use ironrdp::pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp::pdu::rdp::headers::{ShareControlPdu, ShareDataPdu};
use ironrdp::pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp::rdpdr::Rdpdr;
use ironrdp::rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp::session::fast_path::ProcessorBuilder as FastPathProcessorBuilder;
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Once;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Ensure `rustls` has a process-level `CryptoProvider` (`ring`) installed.
/// Required when workspace crates unify both `ring` and `aws-lc-rs` features on `rustls 0.23`.
pub fn ensure_rustls_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Compute OpenSSH-style `SHA256:...` fingerprint of an X.509 DER server certificate for TOFU.
pub fn cert_der_fingerprint_sha256(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Negotiated RDP transport & authentication security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpSecurityMode {
    /// CredSSP / Network Level Authentication (NLA) over TLS.
    CredSspNla,
    /// Pure TLS fallback after CredSSP/NLA negotiation was rejected by peer/gateway.
    PureTlsDowngraded,
}

impl RdpSecurityMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::CredSspNla => "TLS + NLA",
            Self::PureTlsDowngraded => "纯 TLS（NLA 已降级）",
        }
    }

    pub fn is_downgraded(self) -> bool {
        matches!(self, Self::PureTlsDowngraded)
    }
}

/// Structured TOFU server certificate mismatch error so UI layers can render expected vs observed
/// fingerprints and offer an explicit user confirmation to re-pin without string parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpCertMismatchError {
    pub host_port: String,
    pub expected: String,
    pub observed: String,
}

impl std::fmt::Display for RdpCertMismatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "远程桌面服务器证书指纹发生变化（{}）：已固定 {}，本次收到 {}。可能存在中间人拦截或服务器重装了证书，已阻止凭据发送。",
            self.host_port, self.expected, self.observed
        )
    }
}

impl std::error::Error for RdpCertMismatchError {}

/// Format a `host:port` socket address safely for IPv4, hostnames, and IPv6 literals.
pub fn format_socket_addr(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') && !h.ends_with(']') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

/// Parse user-entered RDP host/address (`host`, `host:port`, `[::1]`, `[::1]:3389`, or bare IPv6 `::1`).
/// Rejects empty addresses, malformed IPv6 brackets, port `0`, or non-numeric port suffixes.
pub fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("请输入远程桌面主机地址（例如 192.168.1.10 或 host:3389）");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            bail!("IPv6 地址缺少右括号 `]`：{trimmed}");
        };
        let host = host.trim();
        if host.is_empty() {
            bail!("IPv6 主机地址不能为空");
        }
        if after.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            bail!("IPv6 地址格式无效：{trimmed}（请使用 [地址]:端口）");
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("端口 `{port_str}` 无效（有效范围 1–65535）"))?;
        if port == 0 {
            bail!("端口不能为 0（有效范围 1–65535）");
        }
        return Ok((host.to_string(), port));
    }

    // Multiple colons without brackets -> bare IPv6 literal (e.g. `::1` or `fe80::1`).
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok((trimmed.to_string(), default_port));
        }
        bail!("IPv6 地址格式无效：{trimmed}（带端口时请使用 [地址]:端口）");
    }

    if let Some((host, port_str)) = trimmed.split_once(':') {
        let host = host.trim();
        if host.is_empty() {
            bail!("主机地址不能为空");
        }
        let port_str = port_str.trim();
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("端口 `{port_str}` 无效（有效范围 1–65535）"))?;
        if port == 0 {
            bail!("端口不能为 0（有效范围 1–65535）");
        }
        return Ok((host.to_string(), port));
    }

    Ok((trimmed.to_string(), default_port))
}

/// Clamp mouse wheel rotation units into the 9-bit signed range `[-255, 255]` supported by
/// `[MS-RDPBCGR] 2.2.8.1.1.3.1.1.3` (`MousePdu` truncates `i16 as u8`), preventing wrap-around.
pub fn clamp_wheel_rotation_units(delta: i16) -> i16 {
    delta.clamp(-255, 255)
}

/// Compute the exact `Operation` deltas required to synchronize remote modifier keys
/// (`Ctrl`/`Shift`/`Alt`/`Win`) with `target`, respecting `mac_cmd_to_ctrl`.
pub fn compute_modifier_sync_ops(
    db: &InputDatabase,
    target: HostKeyModifiers,
    mac_cmd_to_ctrl: bool,
) -> Vec<Operation> {
    let mut ops = Vec::new();
    let want_ctrl = target.ctrl || (mac_cmd_to_ctrl && target.cmd);
    let want_win = target.cmd && !mac_cmd_to_ctrl;
    let pairs = [
        (Scancode::from_u8(false, scancodes::LCTRL), want_ctrl),
        (Scancode::from_u8(false, scancodes::LSHIFT), target.shift),
        (Scancode::from_u8(false, scancodes::LALT), target.alt),
        (Scancode::from_u8(true, scancodes::LWIN_EXT), want_win),
    ];
    for (sc, desired) in pairs {
        let currently = db.is_key_pressed(sc);
        if desired && !currently {
            ops.push(Operation::KeyPressed(sc));
        } else if !desired && currently {
            ops.push(Operation::KeyReleased(sc));
        }
    }
    ops
}

/// Verify a server certificate fingerprint against an optional TOFU pinned fingerprint.
pub fn verify_tofu_fingerprint(
    host_port: &str,
    expected: Option<&str>,
    observed: &str,
) -> Result<()> {
    if let Some(pin) = expected
        && pin != observed
    {
        return Err(anyhow::Error::new(RdpCertMismatchError {
            host_port: host_port.to_string(),
            expected: pin.to_string(),
            observed: observed.to_string(),
        }));
    }
    Ok(())
}

/// Map `RdpQualityPreset` to IronRDP `PerformanceFlags`.
pub fn quality_to_performance_flags(preset: RdpQualityPreset) -> PerformanceFlags {
    match preset {
        RdpQualityPreset::LanSharp => {
            PerformanceFlags::ENABLE_FONT_SMOOTHING | PerformanceFlags::ENABLE_DESKTOP_COMPOSITION
        }
        RdpQualityPreset::Balanced => {
            PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS
                | PerformanceFlags::ENABLE_FONT_SMOOTHING
        }
        RdpQualityPreset::LowBandwidth => {
            PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS
                | PerformanceFlags::DISABLE_THEMING
                | PerformanceFlags::DISABLE_CURSOR_SHADOW
        }
    }
}

/// Build a spec-compliant ASCII `mstshash` X.224 cookie (max 9 ASCII printable non-space chars,
/// matching `mstsc.exe` and `[MS-RDPBCGR] 2.2.1.1.1`) so strict gateways never drop X.224 with EOF.
pub fn safe_mstshash_cookie(username: &str) -> Option<NegoRequestData> {
    let cleaned: String = username
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '\r' | '\n' | '\\'))
        .take(9)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(NegoRequestData::cookie(cleaned))
    }
}

/// Detect whether an IronRDP X.224 negotiation failure is a peer-closed EOF / reset / protocol mismatch
/// that benefits from automatic retry or pure-TLS fallback.
pub fn is_retryable_x224_error(err_chain: &str) -> bool {
    let lower = err_chain.to_ascii_lowercase();
    lower.contains("not enough bytes")
        || lower.contains("unexpected eof")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("negotiation failure")
}

/// Translate common Windows CredSSP / NLA / TLS / TCP RDP error chains into crystal-clear,
/// actionable Chinese diagnostics while preserving the underlying error code for debugging.
pub fn format_friendly_rdp_error(raw_err: &str) -> String {
    let lower = raw_err.to_ascii_lowercase();
    if lower.contains("0xc000006d") || lower.contains("status_logon_failure") {
        return format!(
            "身份验证失败：用户名或密码错误（0xC000006D）。请核对账号（域账号请填写 域名\\用户名）和密码，确认无误后可点击「保存密码」存入保险库。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc0000234") || lower.contains("status_account_locked_out") {
        return format!(
            "账号已被锁定（0xC0000234）：远端 Windows 因多次密码错误临时锁定了该账号，请稍后再试或联系管理员解锁。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc0000071")
        || lower.contains("0xc0000224")
        || lower.contains("status_password_expired")
        || lower.contains("status_password_must_change")
    {
        return format!(
            "密码已过期或需要修改（0xC0000071 / 0xC0000224）：远端 Windows 要求先修改账号密码后才能远程登录。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc0000072") || lower.contains("status_account_disabled") {
        return format!(
            "账号已被禁用（0xC0000072）：请确认远端 Windows 该账号处于启用状态。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc000006e") || lower.contains("status_account_restriction") {
        return format!(
            "登录受策略限制（0xC000006E）：远端 Windows 禁止空密码远程登录或限制了该账号的登录策略。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc000015b") || lower.contains("status_logon_type_not_granted") {
        return format!(
            "无远程桌面权限（0xC000015B）：请将该账号加入远端 Windows 的 Remote Desktop Users 组。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("0xc0000022") || lower.contains("status_access_denied") {
        return format!(
            "远端拒绝访问（0xC0000022）：请确认账号权限及远端安全登录策略。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("connection refused") || lower.contains("积极拒绝") {
        return format!(
            "目标端口拒绝连接：请确认远端 Windows 已开机、已开启远程桌面（默认 3389）且端口映射正确。\n[详情: {raw_err}]"
        );
    }
    if lower.contains("timed out") || lower.contains("超时") {
        return format!(
            "连接超时：请检查主机地址与端口、防火墙策略，以及本机系统代理或 VPN 分流规则。\n[详情: {raw_err}]"
        );
    }
    raw_err.to_string()
}

/// Build an `ironrdp::connector::Config` from an `RdpAsset` and ephemeral Vault secret.
pub fn build_ironrdp_config(
    asset: &RdpAsset,
    password: Zeroizing<String>,
    desktop_width: u16,
    desktop_height: u16,
    scale_factor: u32,
) -> Config {
    let width = (desktop_width.clamp(640, 8192)) & !1;
    let height = desktop_height.clamp(480, 8192);
    let color_depth = match asset.quality {
        RdpQualityPreset::LowBandwidth => 16,
        RdpQualityPreset::Balanced | RdpQualityPreset::LanSharp => 32,
    };

    Config {
        credentials: Credentials::UsernamePassword {
            username: asset.username.clone(),
            password: password.as_str().to_string(),
        },
        domain: asset.domain.clone(),
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: ironrdp::pdu::gcc::KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width, height },
        desktop_scale_factor: scale_factor.clamp(100, 500),
        bitmap: Some(BitmapConfig {
            lossy_compression: asset.quality != RdpQualityPreset::LanSharp,
            color_depth,
            codecs: BitmapCodecs(Vec::new()),
        }),
        client_build: 0,
        client_name: "Atelier-RDP".to_string(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_string(),
        platform: if cfg!(target_os = "macos") {
            MajorPlatformType::MACINTOSH
        } else if cfg!(target_os = "windows") {
            MajorPlatformType::WINDOWS
        } else {
            MajorPlatformType::UNIX
        },
        hardware_id: None,
        request_data: safe_mstshash_cookie(&asset.username),
        autologon: false,
        enable_audio_playback: false,
        performance_flags: quality_to_performance_flags(asset.quality),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        enable_server_pointer: true,
        pointer_software_rendering: true,
    }
}

/// Convert `KeyAction` scancode sequences directly into `ironrdp::input::Operation` events.
pub fn key_actions_to_ironrdp_ops(actions: &[KeyAction]) -> Vec<Operation> {
    actions
        .iter()
        .map(|a| {
            let sc = Scancode::from_u8(a.extended, a.scancode);
            if a.press {
                Operation::KeyPressed(sc)
            } else {
                Operation::KeyReleased(sc)
            }
        })
        .collect()
}

/// Encode `KeyAction` sequences into IronRDP Fast-Path input packets via `InputDatabase`.
pub fn encode_key_actions_fastpath(
    db: &mut InputDatabase,
    actions: &[KeyAction],
) -> Vec<ironrdp::pdu::input::fast_path::FastPathInputEvent> {
    let ops = key_actions_to_ironrdp_ops(actions);
    db.apply(ops).into_iter().collect()
}

/// Convenience helper for UI previews: returns how many IronRDP Fast-Path events `actions` produce.
pub fn preview_fastpath_event_count(actions: &[KeyAction]) -> usize {
    let mut db = InputDatabase::new();
    encode_key_actions_fastpath(&mut db, actions).len()
}

/// Live IronRDP connection endpoint (supports direct connection or `mod-ssh` local tunnel `127.0.0.1:<port>`).
#[derive(Debug, Clone)]
pub struct RdpDialTarget {
    pub tcp_host: String,
    pub tcp_port: u16,
    pub server_name: String,
}

impl RdpDialTarget {
    pub fn direct(asset: &RdpAsset) -> Self {
        Self {
            tcp_host: asset.hostname.clone(),
            tcp_port: asset.port,
            server_name: asset.hostname.clone(),
        }
    }

    pub fn via_ssh_tunnel(asset: &RdpAsset, local_tunnel_port: u16) -> Self {
        Self {
            tcp_host: "127.0.0.1".into(),
            tcp_port: local_tunnel_port,
            server_name: asset.hostname.clone(),
        }
    }
}

/// Session options passed when opening a live IronRDP connection (virtual channels + keymap).
#[derive(Debug, Clone)]
pub struct RdpSessionOptions {
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub keymap: RdpKeymapConfig,
    pub clipboard_policy: ClipboardPolicy,
    pub folder_policy: RdpdrFolderPolicy,
    pub temp_dir: PathBuf,
}

impl Default for RdpSessionOptions {
    fn default() -> Self {
        Self {
            desktop_width: 1280,
            desktop_height: 720,
            keymap: RdpKeymapConfig::default(),
            clipboard_policy: ClipboardPolicy::default(),
            folder_policy: RdpdrFolderPolicy::disabled(),
            temp_dir: std::env::temp_dir(),
        }
    }
}

/// Classification of IO-channel `ShareDataPdu` packets for `ironrdp-session 0.7.0` /
/// `ironrdp-connector 0.7.1` compatibility (avoids fatal disconnects on `MonitorLayout`,
/// `SetKeyboardImeStatus`, `StatusInfoPdu`, etc. sent by Windows during `MS-RDPEDISP` resizes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoShareDataDisposition {
    /// Forward to `ActiveStage::process` (supported natively by `ironrdp-session 0.7.0`).
    ForwardToActiveStage,
    /// Forward to `ConnectionActivationSequence::step` during `ConnectionFinalization`.
    ForwardToFinalization,
    /// Non-fatal informational PDU not handled by `ironrdp 0.13` — ignore safely.
    IgnoreSafely,
}

/// Classify a `ShareDataPdu` received during the normal active session stage.
pub fn classify_active_io_share_data(pdu: &ShareDataPdu) -> IoShareDataDisposition {
    match pdu {
        ShareDataPdu::SaveSessionInfo(_)
        | ShareDataPdu::SetKeyboardIndicators(_)
        | ShareDataPdu::ServerSetErrorInfo(_)
        | ShareDataPdu::ShutdownDenied => IoShareDataDisposition::ForwardToActiveStage,
        _ => IoShareDataDisposition::IgnoreSafely,
    }
}

/// Classify a `ShareDataPdu` received during `DeactivateAll` -> `ConnectionFinalization`.
pub fn classify_finalization_share_data(pdu: &ShareDataPdu) -> IoShareDataDisposition {
    match pdu {
        ShareDataPdu::Synchronize(_)
        | ShareDataPdu::Control(_)
        | ShareDataPdu::FontMap(_)
        | ShareDataPdu::ServerSetErrorInfo(_) => IoShareDataDisposition::ForwardToFinalization,
        _ => IoShareDataDisposition::IgnoreSafely,
    }
}

/// Opaque framed RDP PDU returned by cancel-safe [`LiveIronRdpSession::read_next_pdu`] and
/// processed uninterruptibly by [`LiveIronRdpSession::process_pdu_and_publish`].
pub struct IncomingRdpPdu {
    action: Action,
    payload: Vec<u8>,
}

/// Connected pure-Rust IronRDP active session with:
/// - `CLIPRDR` bidirectional text + image clipboard
/// - `MS-RDPEDISP` dynamic window resize DVC with safe `DeactivateAll` reactivation
/// - `RDPDR` + `RDPSND` confined single-folder redirection (when explicitly authorized)
/// - Full modifier-synchronized keyboard + Chinese/Unicode input + mouse + software cursor
pub struct LiveIronRdpSession {
    pub server_fingerprint_sha256: String,
    pub security_mode: RdpSecurityMode,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub rdpdr_active_share: Option<String>,
    io_channel_id: u16,
    keymap: RdpKeymapConfig,
    framed: TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    active_stage: ActiveStage,
    image: DecodedImage,
    input_db: InputDatabase,
    clipboard_bridge: ClipboardBridgeHandle,
    cliprdr_rx: mpsc::UnboundedReceiver<CliprdrCommand>,
    resize_in_flight: bool,
    resize_started_at: Option<Instant>,
    last_resize_completed_at: Option<Instant>,
    pending_resize: Option<(u16, u16)>,
}

impl LiveIronRdpSession {
    /// Establish a pure-Rust TLS + CredSSP/NLA IronRDP session with all virtual channels wired.
    pub async fn connect(
        asset: &RdpAsset,
        target: &RdpDialTarget,
        password: Zeroizing<String>,
        desktop_width: u16,
        desktop_height: u16,
    ) -> Result<Self> {
        let opts = RdpSessionOptions {
            desktop_width,
            desktop_height,
            clipboard_policy: ClipboardPolicy {
                enabled: asset.enable_clipboard,
                ..Default::default()
            },
            ..Default::default()
        };
        Self::connect_with_options(asset, target, password, opts).await
    }

    pub async fn connect_with_options(
        asset: &RdpAsset,
        target: &RdpDialTarget,
        password: Zeroizing<String>,
        options: RdpSessionOptions,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let tcp_addr = format_socket_addr(&target.tcp_host, target.tcp_port);

        // Resilient 3-stage connection negotiation:
        // 1) Standard CredSSP/NLA + TLS
        // 2) Short retry on transient NAT / FRP / TUN / Windows session-cleanup EOF
        // 3) Pure-TLS fallback (`enable_credssp = false`) for non-NLA / strict gateways that close TCP on HYBRID_EX
        //    (explicitly surfaced to the UI via `security_mode = RdpSecurityMode::PureTlsDowngraded`!)
        let attempts: &[(bool, u64)] = &[(true, 0), (true, 300), (false, 250)];
        let mut last_x224_err: Option<(String, String)> = None;
        let mut negotiated = None;

        for (idx, &(enable_credssp, delay_ms)) in attempts.iter().enumerate() {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let tcp = TcpStream::connect(&tcp_addr)
                .await
                .with_context(|| format!("远程桌面 TCP 连接失败: {tcp_addr}"))?;
            let _ = tcp.set_nodelay(true);
            let client_addr = tcp.local_addr().context("read local TCP addr")?;
            let peer_label = tcp
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| tcp_addr.clone());

            let mut config = build_ironrdp_config(
                asset,
                password.clone(),
                options.desktop_width,
                options.desktop_height,
                100,
            );
            config.enable_credssp = enable_credssp;

            let (clip_tx, clip_rx) = mpsc::unbounded_channel::<CliprdrCommand>();
            let clipboard_bridge =
                ClipboardBridgeHandle::new(options.clipboard_policy.clone(), clip_tx);
            let clip_backend = AtelierCliprdrBackend::new(
                options.temp_dir.to_string_lossy().to_string(),
                clipboard_bridge.clone(),
            );

            // 1. Always attach CLIPRDR (policy can be toggled live at runtime)
            // 2. Always attach DRDYNVC + MS-RDPEDISP DisplayControl for dynamic window resize
            let dvc = DrdynvcClient::new()
                .with_dynamic_channel(DisplayControlClient::new(|_caps| Ok(Vec::new())));

            let mut connector = ClientConnector::new(config, client_addr)
                .with_static_channel(CliprdrClient::new(Box::new(clip_backend)))
                .with_static_channel(dvc);

            // 3. Attach RDPDR (+ required RDPSND per MS-RDPEFS Appendix A<1>) ONLY when user explicitly authorized a folder
            let rdpdr_active_share = if let Some((dev_id, share_name)) =
                active_drive_announcement(&options.folder_policy)
            {
                let rdpdr = Rdpdr::new(
                    Box::new(AtelierRdpdrBackend::new(options.folder_policy.clone())),
                    "ATELIER".to_string(),
                )
                .with_drives(Some(vec![(dev_id, share_name.clone())]));
                connector = connector
                    .with_static_channel(rdpdr)
                    .with_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
                Some(share_name)
            } else {
                None
            };

            let mut framed = TokioFramed::new(tcp);
            match ironrdp_tokio::connect_begin(&mut framed, &mut connector).await {
                Ok(should_upgrade) => {
                    let security_mode = if enable_credssp {
                        RdpSecurityMode::CredSspNla
                    } else {
                        RdpSecurityMode::PureTlsDowngraded
                    };
                    negotiated = Some((
                        framed,
                        connector,
                        should_upgrade,
                        clipboard_bridge,
                        clip_rx,
                        rdpdr_active_share,
                        security_mode,
                    ));
                    break;
                }
                Err(err) => {
                    let err_msg = format!("{err:#}");
                    let retryable = is_retryable_x224_error(&err_msg);
                    last_x224_err = Some((peer_label, err_msg));
                    if !retryable || idx + 1 == attempts.len() {
                        break;
                    }
                }
            }
        }

        let Some((
            framed,
            mut connector,
            should_upgrade,
            clipboard_bridge,
            clip_rx,
            rdpdr_active_share,
            security_mode,
        )) = negotiated
        else {
            let (peer_label, raw_err) = last_x224_err.unwrap_or_else(|| {
                (tcp_addr.clone(), "unknown negotiation error".into())
            });
            bail!(
                "远程桌面协议握手被对端直接关闭（已连上 {tcp_addr} → {peer_label}，已自动重试并尝试纯 TLS 兼容连接）。常见原因：1) 本机系统代理或 VPN 拦截，建议将目标地址加入直连规则；2) 端口转发后端未在线或该端口非远程桌面服务；3) 远端 Windows 正在清理旧会话或限制并发。\n[详情: {raw_err}]"
            );
        };

        let initial_stream = framed.into_inner_no_leftover();
        let (tls_stream, server_cert) =
            ironrdp_tls::upgrade(initial_stream, &target.server_name)
                .await
                .context("远程桌面 TLS 安全握手失败")?;

        let server_public_key_der = ironrdp_tls::extract_tls_server_public_key(&server_cert)
            .context("服务器 TLS 证书缺少公钥信息")?
            .to_vec();

        let observed_fp = cert_der_fingerprint_sha256(&server_public_key_der);
        verify_tofu_fingerprint(
            &tcp_addr,
            asset.server_cert_fingerprint_sha256.as_deref(),
            &observed_fp,
        )?;

        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let mut tls_framed = TokioFramed::new(tls_stream);
        let mut network_client = ironrdp_tokio::reqwest::ReqwestNetworkClient::new();
        let connection_result = ironrdp_tokio::connect_finalize(
            upgraded,
            &mut tls_framed,
            connector,
            ironrdp::connector::ServerName::new(&target.server_name),
            server_public_key_der,
            Some(&mut network_client),
            None,
        )
        .await
        .context("远程桌面身份认证与会话初始化失败")?;

        let w = connection_result.desktop_size.width;
        let h = connection_result.desktop_size.height;
        let io_channel_id = connection_result.io_channel_id;
        let image = DecodedImage::new(PixelFormat::RgbA32, w, h);
        let active_stage = ActiveStage::new(connection_result);

        Ok(Self {
            server_fingerprint_sha256: observed_fp,
            security_mode,
            desktop_width: w,
            desktop_height: h,
            rdpdr_active_share,
            io_channel_id,
            keymap: options.keymap,
            framed: tls_framed,
            active_stage,
            image,
            input_db: InputDatabase::new(),
            clipboard_bridge,
            cliprdr_rx: clip_rx,
            resize_in_flight: false,
            resize_started_at: None,
            last_resize_completed_at: None,
            pending_resize: None,
        })
    }

    /// Poll local OS clipboard for user copy actions, flush CLIPRDR, and dispatch any deferred resize.
    /// Returns `true` if a new local clipboard item was just announced to remote Windows.
    pub async fn poll_clipboard_and_flush(&mut self) -> Result<bool> {
        self.poll_clipboard_and_flush_with_options(true).await
    }

    /// Poll local OS clipboard (with optional image decoding) and flush pending CLIPRDR / resize frames.
    pub async fn poll_clipboard_and_flush_with_options(
        &mut self,
        include_images: bool,
    ) -> Result<bool> {
        let announced = self
            .clipboard_bridge
            .poll_local_os_clipboard_with_options(include_images);
        self.flush_cliprdr_commands().await?;
        let _ = self.flush_pending_resize().await?;
        Ok(announced)
    }

    /// Drain pending CLIPRDR backend commands (`InitiateCopy`, `InitiatePaste`, `SubmitFormatData`).
    pub async fn flush_cliprdr_commands(&mut self) -> Result<()> {
        while let Ok(cmd) = self.cliprdr_rx.try_recv() {
            let maybe_msgs = {
                let Some(clip) = self.active_stage.get_svc_processor_mut::<CliprdrClient>() else {
                    continue;
                };
                match cmd {
                    CliprdrCommand::InitiateCopy(formats) => clip.initiate_copy(&formats).ok(),
                    CliprdrCommand::InitiatePaste(fmt_id) => clip.initiate_paste(fmt_id).ok(),
                    CliprdrCommand::SubmitFormatData(resp) => clip.submit_format_data(resp).ok(),
                }
            };
            if let Some(msgs) = maybe_msgs
                && let Ok(frame) = self.active_stage.process_svc_processor_messages(msgs)
                && !frame.is_empty()
            {
                self.framed.write_all(&frame).await?;
            }
        }
        Ok(())
    }

    /// Cancel-safe read of the next server PDU frame.
    /// Safe to use directly inside `tokio::select!`; pass the returned [`IncomingRdpPdu`] to
    /// [`Self::process_pdu_and_publish`] outside `tokio::select!` so writes and `DeactivateAll`
    /// reactivation sequences are never dropped mid-flight.
    pub async fn read_next_pdu(&mut self) -> Result<IncomingRdpPdu> {
        let (action, payload) = self.framed.read_pdu().await.context("read IronRDP PDU")?;
        Ok(IncomingRdpPdu {
            action,
            payload: payload.to_vec(),
        })
    }

    /// Process a previously read [`IncomingRdpPdu`] to completion (uninterruptible) and flush SHM.
    pub async fn process_pdu_and_publish(
        &mut self,
        pdu: IncomingRdpPdu,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        let action = pdu.action;
        let payload = pdu.payload;

        // Pre-filter IO-channel `ShareDataPdu` variants that `ironrdp-session 0.7.0` rejects
        // (most importantly `ShareDataPdu::MonitorLayout` emitted by Windows right after resize!).
        if action == Action::X224
            && let Ok(data_ctx) = decode_send_data_indication(&payload)
            && data_ctx.channel_id == self.io_channel_id
            && let Ok(IoChannelPdu::Data(share_ctx)) = decode_io_channel(data_ctx)
            && classify_active_io_share_data(&share_ctx.pdu)
                == IoShareDataDisposition::IgnoreSafely
        {
            self.flush_cliprdr_commands().await?;
            return Ok(publisher.flush());
        }

        let outputs = self
            .active_stage
            .process(&mut self.image, action, &payload)
            .context("process IronRDP ActiveStage PDU")?;

        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(bytes) => {
                    if !bytes.is_empty() {
                        self.framed.write_all(&bytes).await?;
                    }
                }
                ActiveStageOutput::GraphicsUpdate(region) => {
                    self.blit_region_to_publisher(region, publisher)?;
                }
                ActiveStageOutput::DeactivateAll(mut connection_activation) => {
                    self.reactivate_after_deactivate_all(&mut connection_activation)
                        .await
                        .context("IronRDP DeactivateAll reactivation failed")?;
                    // Return immediately so caller can recreate the SHM buffer with the new dimensions
                    // before any subsequent graphics frames are blitted.
                    self.flush_cliprdr_commands().await?;
                    return Ok(None);
                }
                ActiveStageOutput::Terminate(reason) => {
                    bail!("远端服务器已断开会话: {reason}");
                }
                _ => {}
            }
        }

        // Flush any CLIPRDR responses triggered while processing server PDUs!
        self.flush_cliprdr_commands().await?;
        Ok(publisher.flush())
    }

    /// Read one RDP server PDU, process graphics/clipboard/RDPDR updates, and flush SHM.
    /// Note: NOT cancel-safe as a combined future; callers using `tokio::select!` MUST split
    /// into [`Self::read_next_pdu`] + [`Self::process_pdu_and_publish`].
    pub async fn step_and_publish(
        &mut self,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        let pdu = self.read_next_pdu().await?;
        self.process_pdu_and_publish(pdu, publisher).await
    }

    /// Safely drive the Deactivation-Reactivation Sequence (`MS-RDPBCGR 1.3.1.3`) across
    /// `MS-RDPEDISP` dynamic resizes without failing on in-flight Fast-Path frames, SVC frames,
    /// or `ShareDataPdu::MonitorLayout` (which `ironrdp-connector 0.7.1` doesn't handle).
    async fn reactivate_after_deactivate_all(
        &mut self,
        connection_activation: &mut ConnectionActivationSequence,
    ) -> Result<()> {
        let mut buf = ironrdp::core::WriteBuf::new();

        loop {
            if let ConnectionActivationState::Finalized {
                io_channel_id,
                user_channel_id,
                desktop_size,
                enable_server_pointer,
                pointer_software_rendering,
            } = connection_activation.state
            {
                self.io_channel_id = io_channel_id;
                self.desktop_width = desktop_size.width;
                self.desktop_height = desktop_size.height;
                self.image = DecodedImage::new(
                    PixelFormat::RgbA32,
                    self.desktop_width,
                    self.desktop_height,
                );
                // Reset Fast-Path processor to discard any stale partial fragments / old pointer cache!
                self.active_stage.set_fastpath_processor(
                    FastPathProcessorBuilder {
                        io_channel_id,
                        user_channel_id,
                        enable_server_pointer,
                        pointer_software_rendering,
                    }
                    .build(),
                );
                self.resize_in_flight = false;
                self.resize_started_at = None;
                self.last_resize_completed_at = Some(Instant::now());
                return Ok(());
            }

            // Pure client-send steps (`SendSynchronize`, `SendControlCooperate`, `SendRequestControl`, `SendFontList`)
            if connection_activation.next_pdu_hint().is_none() {
                buf.clear();
                let written = connection_activation
                    .step(&[], &mut buf)
                    .context("reactivation client step")?;
                if let Some(len) = written.size() {
                    self.framed.write_all(&buf[..len]).await?;
                }
                continue;
            }

            // Waiting for server PDU (`CapabilitiesExchange` or `ConnectionFinalization::WaitForResponse`)
            let (action, frame) = self
                .framed
                .read_pdu()
                .await
                .context("read PDU during reactivation")?;

            // Drop in-flight Fast-Path graphics/pointer frames from the old desktop surface.
            if action != Action::X224 {
                continue;
            }

            let data_ctx = match decode_send_data_indication(&frame) {
                Ok(ctx) => ctx,
                Err(err) => {
                    bail!("server disconnected during reactivation: {err}");
                }
            };

            // Route in-flight SVC frames (`DRDYNVC` / `CLIPRDR` / `RDPDR` / `RDPSND`) to `active_stage`
            // so virtual channels stay synchronized across resizes instead of crashing reactivation!
            if data_ctx.channel_id != self.io_channel_id {
                if let Ok(svc_outputs) =
                    self.active_stage
                        .process(&mut self.image, Action::X224, &frame)
                {
                    for out in svc_outputs {
                        if let ActiveStageOutput::ResponseFrame(bytes) = out
                            && !bytes.is_empty()
                        {
                            self.framed.write_all(&bytes).await?;
                        }
                    }
                }
                continue;
            }

            let Ok(ctrl_ctx) = decode_share_control(data_ctx) else {
                continue;
            };

            match (&connection_activation.state, ctrl_ctx.pdu) {
                (
                    ConnectionActivationState::CapabilitiesExchange { .. },
                    ShareControlPdu::ServerDemandActive(_),
                ) => {
                    buf.clear();
                    let written = connection_activation
                        .step(&frame, &mut buf)
                        .context("reactivation DemandActive step")?;
                    if let Some(len) = written.size() {
                        self.framed.write_all(&buf[..len]).await?;
                    }
                }
                (
                    ConnectionActivationState::CapabilitiesExchange { .. },
                    ShareControlPdu::Data(hdr),
                ) => {
                    if let ShareDataPdu::ServerSetErrorInfo(err_pdu) = hdr.share_data_pdu
                        && !matches!(
                            err_pdu.0,
                            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::None)
                        )
                    {
                        bail!("server error during reactivation: {}", err_pdu.0.description());
                    }
                    // Ignore stray pre-reactivation IO data frames while waiting for ServerDemandActive.
                }
                (
                    ConnectionActivationState::ConnectionFinalization { .. },
                    ShareControlPdu::ServerDeactivateAll(_),
                ) => {
                    // Server issued a nested DeactivateAll (common during rapid display mode transitions).
                    *connection_activation = connection_activation.reset_clone();
                }
                (
                    ConnectionActivationState::ConnectionFinalization { .. },
                    ShareControlPdu::ServerDemandActive(_),
                ) => {
                    *connection_activation = connection_activation.reset_clone();
                    buf.clear();
                    let written = connection_activation
                        .step(&frame, &mut buf)
                        .context("reactivation restarted DemandActive step")?;
                    if let Some(len) = written.size() {
                        self.framed.write_all(&buf[..len]).await?;
                    }
                }
                (
                    ConnectionActivationState::ConnectionFinalization { .. },
                    ShareControlPdu::Data(hdr),
                ) if classify_finalization_share_data(&hdr.share_data_pdu)
                    == IoShareDataDisposition::ForwardToFinalization =>
                {
                    buf.clear();
                    let written = connection_activation
                        .step(&frame, &mut buf)
                        .context("reactivation ConnectionFinalization step")?;
                    if let Some(len) = written.size() {
                        self.framed.write_all(&buf[..len]).await?;
                    }
                }
                // Otherwise (`MonitorLayout`, `SaveSessionInfo`, `SetKeyboardIndicators`, etc.):
                // safely skip so `ironrdp-connector 0.7.1` doesn't fail with "unexpected server message"!
                _ => {}
            }
        }
    }

    fn blit_region_to_publisher(
        &self,
        region: ironrdp::pdu::geometry::InclusiveRectangle,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<()> {
        let (pub_w, pub_h) = publisher.dimensions();
        if pub_w != self.image.width() as u32 || pub_h != self.image.height() as u32 {
            // Skip mismatched blit during a resolution transition until caller recreates SHM.
            return Ok(());
        }
        let rx = region.left as u32;
        let ry = region.top as u32;
        let rw = region.width() as u32;
        let rh = region.height() as u32;
        let img_w = self.image.width() as usize;
        let data = self.image.data();
        let mut rect_rgba = Vec::with_capacity((rw as usize) * (rh as usize) * 4);
        for row in ry..(ry + rh) {
            let start = ((row as usize) * img_w + (rx as usize)) * 4;
            let end = start + (rw as usize) * 4;
            if end <= data.len() {
                rect_rgba.extend_from_slice(&data[start..end]);
            }
        }
        if rect_rgba.len() == (rw as usize) * (rh as usize) * 4 {
            publisher.blit_dirty_rect(rx, ry, rw, rh, &rect_rgba)?;
        }
        Ok(())
    }

    /// Check whether `Microsoft::Windows::RDS::DisplayControl` DVC is BOTH capabilities-ready
    /// AND still open in `DrdynvcClient` (guards against `ironrdp-dvc 0.4.1` stale `channel_id`).
    pub fn is_display_control_ready(&mut self) -> bool {
        let Some(channel_id) = self
            .active_stage
            .get_dvc::<DisplayControlClient>()
            .and_then(|dvc| {
                let dc = dvc.channel_processor_downcast_ref::<DisplayControlClient>()?;
                if dc.ready() {
                    dvc.channel_id()
                } else {
                    None
                }
            })
        else {
            return false;
        };
        self.active_stage.get_dvc_by_channel_id(channel_id).is_some()
    }

    /// Dispatch a deferred resize once DVC is ready and the post-resize cooldown has elapsed.
    pub async fn flush_pending_resize(&mut self) -> Result<bool> {
        // Safety release if server ignored an earlier resize request for > 4s
        if self.resize_in_flight
            && self
                .resize_started_at
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(4))
        {
            self.resize_in_flight = false;
            self.resize_started_at = None;
        }
        if self.resize_in_flight {
            return Ok(false);
        }
        if let Some(done_at) = self.last_resize_completed_at
            && done_at.elapsed() < Duration::from_millis(600)
        {
            return Ok(false);
        }
        let Some((w, h)) = self.pending_resize else {
            return Ok(false);
        };
        if !self.is_display_control_ready() {
            return Ok(false);
        }
        self.pending_resize = None;
        self.send_resize_now(w, h).await
    }

    /// Request dynamic remote desktop resize over `MS-RDPEDISP` DVC (serialized + coalesced).
    pub async fn request_resize(&mut self, width: u16, height: u16) -> Result<bool> {
        // Align width to multiple of 4 and height to even for maximum Windows RDP compatibility.
        let aligned_w = (width & !3).clamp(640, 4096);
        let aligned_h = (height & !1).clamp(480, 4096);
        let (adj_w, adj_h) =
            MonitorLayoutEntry::adjust_display_size(aligned_w as u32, aligned_h as u32);
        if adj_w == self.desktop_width as u32 && adj_h == self.desktop_height as u32 {
            self.pending_resize = None;
            return Ok(false);
        }

        // Release stale in-flight lock if server didn't reactivate within 4s
        if self.resize_in_flight
            && self
                .resize_started_at
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(4))
        {
            self.resize_in_flight = false;
            self.resize_started_at = None;
        }

        let cooldown_active = self
            .last_resize_completed_at
            .is_some_and(|t| t.elapsed() < Duration::from_millis(600));

        if self.resize_in_flight || cooldown_active || !self.is_display_control_ready() {
            // Coalesce into latest requested size — will fire cleanly via `flush_pending_resize`.
            self.pending_resize = Some((adj_w as u16, adj_h as u16));
            return Ok(false);
        }

        self.pending_resize = None;
        self.send_resize_now(adj_w as u16, adj_h as u16).await
    }

    async fn send_resize_now(&mut self, width: u16, height: u16) -> Result<bool> {
        let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(width as u32, height as u32);
        if adj_w == self.desktop_width as u32 && adj_h == self.desktop_height as u32 {
            return Ok(false);
        }
        if let Some(res) = self
            .active_stage
            .encode_resize(adj_w, adj_h, Some(100), None)
        {
            let bytes = res.context("encode MS-RDPEDISP resize PDU")?;
            if !bytes.is_empty() {
                self.framed.write_all(&bytes).await?;
                self.resize_in_flight = true;
                self.resize_started_at = Some(Instant::now());
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Synchronize exact modifier key state (`Ctrl`/`Shift`/`Alt`/`Win`) into `ops`.
    fn push_modifier_sync(&self, target: HostKeyModifiers, mac_cmd_to_ctrl: bool, ops: &mut Vec<Operation>) {
        ops.extend(compute_modifier_sync_ops(&self.input_db, target, mac_cmd_to_ctrl));
    }

    /// Send translated keyboard scancode actions to the remote Windows host.
    pub async fn send_key_actions(&mut self, actions: &[KeyAction]) -> Result<()> {
        let events = encode_key_actions_fastpath(&mut self.input_db, actions);
        let outputs = self
            .active_stage
            .process_fastpath_input(&mut self.image, &events)
            .context("encode Fast-Path input")?;
        for out in outputs {
            if let ActiveStageOutput::ResponseFrame(bytes) = out
                && !bytes.is_empty()
            {
                self.framed.write_all(&bytes).await?;
            }
        }
        Ok(())
    }

    /// Send any mouse/keyboard/wheel/resize/clipboard `RdpInputEvent` to the active IronRDP session.
    pub async fn send_input_event(
        &mut self,
        event: RdpInputEvent,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        let ops: Vec<Operation> = match event {
            RdpInputEvent::RequestResize { width, height } => {
                let _ = self.request_resize(width, height).await?;
                return Ok(None);
            }
            RdpInputEvent::UpdateClipboardEnabled(enabled) => {
                self.clipboard_bridge.set_policy(ClipboardPolicy {
                    enabled,
                    ..Default::default()
                });
                return Ok(None);
            }
            RdpInputEvent::UpdateKeymap(km) => {
                self.keymap = km;
                return Ok(None);
            }
            RdpInputEvent::PollClipboardNow => {
                let _ = self.poll_clipboard_and_flush_with_options(true).await?;
                return Ok(None);
            }
            RdpInputEvent::ReleaseAllKeys => {
                let fp_events: Vec<_> = self.input_db.release_all().into_iter().collect();
                return self.send_fastpath_events_chunked(&fp_events, publisher).await;
            }
            RdpInputEvent::SyncModifiers(mods) => {
                let mut ops = Vec::new();
                // Respect `self.keymap.mac_cmd_to_ctrl` so pressing `Cmd` on macOS maps to
                // remote `Ctrl` instead of firing `Win` (which popped up the Windows Start Menu!).
                self.push_modifier_sync(mods, self.keymap.mac_cmd_to_ctrl, &mut ops);
                ops
            }
            RdpInputEvent::TypeUnicodeString(text) => {
                let mut ops = Vec::with_capacity(text.chars().count() * 2);
                for ch in text.chars() {
                    if ch == '\n' {
                        let enter = Scancode::from_u8(false, scancodes::ENTER);
                        ops.push(Operation::KeyPressed(enter));
                        ops.push(Operation::KeyReleased(enter));
                    } else if ch != '\r' {
                        ops.push(Operation::UnicodeKeyPressed(ch));
                        ops.push(Operation::UnicodeKeyReleased(ch));
                    }
                }
                ops
            }
            RdpInputEvent::SyncKey {
                key,
                key_char,
                modifiers,
                press,
            } => {
                let mut ops = Vec::new();
                let key_lower = key.trim().to_ascii_lowercase();
                let map_cmd_to_ctrl = self.keymap.mac_cmd_to_ctrl;

                // If pasting with Ctrl+V / Cmd+V, poll local clipboard immediately first so remote sees latest data!
                if press
                    && key_lower == "v"
                    && (modifiers.ctrl || (map_cmd_to_ctrl && modifiers.cmd))
                    && self
                        .poll_clipboard_and_flush_with_options(true)
                        .await
                        .unwrap_or(false)
                {
                    // Give remote `rdpclip.exe` a brief moment to register the new FormatList before Ctrl+V lands!
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }

                // Non-ASCII / Chinese IME character without Ctrl/Alt/Cmd -> send via RDP Unicode event!
                if !modifiers.ctrl
                    && !modifiers.alt
                    && !modifiers.cmd
                    && let Some(ref s) = key_char
                    && !s.is_ascii()
                {
                    if press {
                        for ch in s.chars() {
                            ops.push(Operation::UnicodeKeyPressed(ch));
                            ops.push(Operation::UnicodeKeyReleased(ch));
                        }
                    }
                } else {
                    self.push_modifier_sync(modifiers, map_cmd_to_ctrl, &mut ops);
                    if let Some((sc, ext)) = logical_key_to_scancode(&key_lower) {
                        let scancode = Scancode::from_u8(ext, sc);
                        if press {
                            ops.push(Operation::KeyPressed(scancode));
                        } else {
                            ops.push(Operation::KeyReleased(scancode));
                        }
                    } else if let Some(ref s) = key_char
                        && press
                    {
                        for ch in s.chars() {
                            ops.push(Operation::UnicodeKeyPressed(ch));
                            ops.push(Operation::UnicodeKeyReleased(ch));
                        }
                    }
                }
                ops
            }
            RdpInputEvent::KeyActions(actions) => key_actions_to_ironrdp_ops(&actions),
            RdpInputEvent::UnicodeChar { ch, press } => {
                if press {
                    vec![Operation::UnicodeKeyPressed(ch)]
                } else {
                    vec![Operation::UnicodeKeyReleased(ch)]
                }
            }
            RdpInputEvent::MouseMove { x, y } => {
                let cx = x.min(self.desktop_width.saturating_sub(1));
                let cy = y.min(self.desktop_height.saturating_sub(1));
                vec![Operation::MouseMove(MousePosition { x: cx, y: cy })]
            }
            RdpInputEvent::MouseButton { button, press } => {
                let mb = match button {
                    RdpMouseButton::Left => MouseButton::Left,
                    RdpMouseButton::Middle => MouseButton::Middle,
                    RdpMouseButton::Right => MouseButton::Right,
                };
                if press {
                    vec![Operation::MouseButtonPressed(mb)]
                } else {
                    vec![Operation::MouseButtonReleased(mb)]
                }
            }
            RdpInputEvent::MouseWheel { vertical, delta } => {
                vec![Operation::WheelRotations(WheelRotations {
                    is_vertical: vertical,
                    rotation_units: clamp_wheel_rotation_units(delta),
                })]
            }
        };

        let fp_events: Vec<_> = self.input_db.apply(ops).into_iter().collect();
        self.send_fastpath_events_chunked(&fp_events, publisher).await
    }

    /// Encode & transmit Fast-Path input events in chunks of at most 15 events per PDU.
    /// Per `[MS-RDPBCGR] 2.2.8.1.2`, the 4-bit `numEvents` field holds at most 15 events —
    /// chunking ensures long Chinese/Unicode strings (`TypeUnicodeString`) never fail to encode!
    async fn send_fastpath_events_chunked(
        &mut self,
        fp_events: &[ironrdp::pdu::input::fast_path::FastPathInputEvent],
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        if fp_events.is_empty() {
            return Ok(None);
        }
        const MAX_FASTPATH_EVENTS_PER_PDU: usize = 15;
        for chunk in fp_events.chunks(MAX_FASTPATH_EVENTS_PER_PDU) {
            let outputs = self
                .active_stage
                .process_fastpath_input(&mut self.image, chunk)
                .context("encode Fast-Path input event")?;
            for out in outputs {
                match out {
                    ActiveStageOutput::ResponseFrame(bytes) => {
                        if !bytes.is_empty() {
                            self.framed.write_all(&bytes).await?;
                        }
                    }
                    ActiveStageOutput::GraphicsUpdate(region) => {
                        self.blit_region_to_publisher(region, publisher)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(publisher.flush())
    }

    pub fn is_finalized_activation_state(state: &ConnectionActivationState) -> bool {
        matches!(state, ConnectionActivationState::Finalized { .. })
    }
}
