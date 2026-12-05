use crate::assets::{RdpAsset, RdpQualityPreset};
use crate::framebuffer::RdpFramebufferPublisher;
use crate::keymap::{KeyAction, RdpInputEvent, RdpMouseButton};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ironrdp::connector::{
    BitmapConfig, ClientConnector, Config, Credentials, DesktopSize,
    connection_activation::ConnectionActivationState,
};
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{
    Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode, WheelRotations,
};
use ironrdp::pdu::geometry::Rectangle as _;
use ironrdp::pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType};
use ironrdp::pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed};
use sha2::{Digest, Sha256};
use std::sync::Once;
use tokio::net::TcpStream;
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

/// Verify a server certificate fingerprint against an optional TOFU pinned fingerprint.
pub fn verify_tofu_fingerprint(
    host_port: &str,
    expected: Option<&str>,
    observed: &str,
) -> Result<()> {
    if let Some(pin) = expected
        && pin != observed
    {
        bail!(
            "RDP 服务器证书指纹不匹配（{host_port}）：预期 {pin}，实际 {observed}（疑似中间人攻击或服务器重装证书）"
        );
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
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        performance_flags: quality_to_performance_flags(asset.quality),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        enable_server_pointer: true,
        pointer_software_rendering: true,
    }
}

/// Convert `KeyAction` scancode sequences (including macOS Cmd->Ctrl translations and Ctrl+Alt+Del)
/// directly into `ironrdp::input::Operation` events for Fast-Path transmission.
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

/// Connected pure-Rust IronRDP active session backed by `TokioFramed` + `DecodedImage`.
pub struct LiveIronRdpSession {
    pub server_fingerprint_sha256: String,
    pub desktop_width: u16,
    pub desktop_height: u16,
    framed: TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    active_stage: ActiveStage,
    image: DecodedImage,
    input_db: InputDatabase,
}

impl LiveIronRdpSession {
    /// Establish a pure-Rust TLS + CredSSP/NLA IronRDP session with TOFU server cert verification.
    pub async fn connect(
        asset: &RdpAsset,
        target: &RdpDialTarget,
        password: Zeroizing<String>,
        desktop_width: u16,
        desktop_height: u16,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let tcp_addr = format!("{}:{}", target.tcp_host, target.tcp_port);
        let tcp = TcpStream::connect(&tcp_addr)
            .await
            .with_context(|| format!("RDP TCP connect failed: {tcp_addr}"))?;
        let client_addr = tcp.local_addr().context("read local TCP addr")?;

        let config = build_ironrdp_config(asset, password, desktop_width, desktop_height, 100);
        let mut connector = ClientConnector::new(config, client_addr);
        let mut framed = TokioFramed::new(tcp);

        let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
            .await
            .context("IronRDP X.224 negotiate failed")?;

        let initial_stream = framed.into_inner_no_leftover();
        let (tls_stream, server_cert) =
            ironrdp_tls::upgrade(initial_stream, &target.server_name)
                .await
                .context("IronRDP rustls-ring TLS upgrade failed")?;

        let server_public_key_der = ironrdp_tls::extract_tls_server_public_key(&server_cert)
            .context("missing subjectPublicKey in RDP server TLS certificate")?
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
        .context("IronRDP CredSSP/NLA connect_finalize failed")?;

        let w = connection_result.desktop_size.width;
        let h = connection_result.desktop_size.height;
        let image = DecodedImage::new(PixelFormat::RgbA32, w, h);
        let active_stage = ActiveStage::new(connection_result);

        Ok(Self {
            server_fingerprint_sha256: observed_fp,
            desktop_width: w,
            desktop_height: h,
            framed: tls_framed,
            active_stage,
            image,
            input_db: InputDatabase::new(),
        })
    }

    /// Read one RDP server PDU, decode any graphics/bitmap updates into `publisher`, and flush SHM.
    pub async fn step_and_publish(
        &mut self,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        let (action, payload) = self.framed.read_pdu().await.context("read IronRDP PDU")?;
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
                    let mut buf = ironrdp::core::WriteBuf::new();
                    loop {
                        ironrdp_tokio::single_sequence_step(
                            &mut self.framed,
                            &mut *connection_activation,
                            &mut buf,
                        )
                        .await
                        .context("IronRDP DeactivateAll reactivation step failed")?;
                        if let ConnectionActivationState::Finalized { desktop_size, .. } =
                            connection_activation.state
                        {
                            if desktop_size.width != self.desktop_width
                                || desktop_size.height != self.desktop_height
                            {
                                self.desktop_width = desktop_size.width;
                                self.desktop_height = desktop_size.height;
                                self.image = DecodedImage::new(
                                    PixelFormat::RgbA32,
                                    self.desktop_width,
                                    self.desktop_height,
                                );
                            }
                            break;
                        }
                    }
                }
                ActiveStageOutput::Terminate(reason) => {
                    bail!("RDP session terminated by server: {reason}");
                }
                _ => {}
            }
        }
        Ok(publisher.flush())
    }

    fn blit_region_to_publisher(
        &self,
        region: ironrdp::pdu::geometry::InclusiveRectangle,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<()> {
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

    /// Send any mouse/keyboard/wheel `RdpInputEvent` and publish pointer framebuffer updates if any.
    pub async fn send_input_event(
        &mut self,
        event: RdpInputEvent,
        publisher: &mut RdpFramebufferPublisher,
    ) -> Result<Option<atelier_protocol::FrameReadySignal>> {
        let ops: Vec<Operation> = match event {
            RdpInputEvent::KeyActions(actions) => key_actions_to_ironrdp_ops(&actions),
            RdpInputEvent::UnicodeChar { ch, press } => {
                if press {
                    vec![Operation::UnicodeKeyPressed(ch)]
                } else {
                    vec![Operation::UnicodeKeyReleased(ch)]
                }
            }
            RdpInputEvent::MouseMove { x, y } => vec![Operation::MouseMove(MousePosition { x, y })],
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
                    rotation_units: delta,
                })]
            }
        };

        let fp_events: Vec<_> = self.input_db.apply(ops).into_iter().collect();
        if fp_events.is_empty() {
            return Ok(None);
        }
        let outputs = self
            .active_stage
            .process_fastpath_input(&mut self.image, &fp_events)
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
        Ok(publisher.flush())
    }

    pub fn is_finalized_activation_state(state: &ConnectionActivationState) -> bool {
        matches!(state, ConnectionActivationState::Finalized { .. })
    }
}
