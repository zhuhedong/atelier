//! RFC-05: `mod-rdp` — Pure-Rust IronRDP Remote Desktop Sidecar Engine.
//!
//! Features:
//! - Pure-Rust `IronRDP` (`rustls-ring`, CredSSP/NLA, TOFU certificate pinning, Fast-Path input)
//! - Zero-copy double-buffered Shared Memory dirty-rectangle framebuffer (`ShmFrameBuffer`)
//! - macOS `Cmd -> Ctrl` ergonomic keymap translation (default ON on macOS, toggleable)
//! - 4A / UGate Web Portal `.rdp` file and `rdp://` URI parsing
//! - `CLIPRDR` bidirectional clipboard (ON by default) + confined single-folder `RDPDR` (OFF by default)
//! - Optional `mod-ssh` tunnel target wiring (`127.0.0.1:<local_port> -> internal:3389`)
//! - OS native client fallback launcher (`mstsc.exe` / macOS Windows App / `xfreerdp`)

pub mod assets;
pub mod channels;
pub mod cliprdr_bridge;
pub mod framebuffer;
pub mod ironrdp_session;
pub mod keymap;
pub mod native_fallback;
pub mod portal_rdp;
pub mod rdpdr_bridge;

pub use assets::{
    RdpAsset, RdpAssetStore, RdpDisplayMode, RdpQualityPreset, RdpSharedFolderConfig,
};
pub use channels::{
    ClipboardPayloadKind, ClipboardPolicy, DEFAULT_MAX_CLIPBOARD_BYTES, RdpdrFolderPolicy,
    SharedFolderGrant,
};
pub use cliprdr_bridge::{
    AtelierCliprdrBackend, ClipboardBridgeHandle, CliprdrCommand, decode_dib_to_rgba,
    decode_utf16le_nul, encode_rgba_to_dib, encode_utf16le_crlf_nul,
};
pub use framebuffer::{
    RdpFramebufferPublisher, ResizeDebouncer, swizzle_rgba_to_bgra_in_place,
};
pub use ironrdp_session::{
    IncomingRdpPdu, IoShareDataDisposition, LiveIronRdpSession, RdpCertMismatchError,
    RdpDialTarget, RdpSecurityMode, RdpSessionOptions, build_ironrdp_config,
    cert_der_fingerprint_sha256, clamp_wheel_rotation_units, classify_active_io_share_data,
    classify_finalization_share_data, compute_modifier_sync_ops, encode_key_actions_fastpath,
    ensure_rustls_crypto_provider, format_friendly_rdp_error, format_socket_addr,
    is_retryable_x224_error, key_actions_to_ironrdp_ops, parse_host_port,
    preview_fastpath_event_count, quality_to_performance_flags, safe_mstshash_cookie,
    verify_tofu_fingerprint,
};
pub use keymap::{
    HostKeyModifiers, KeyAction, RdpInputEvent, RdpKeymapConfig, RdpMouseButton,
    ctrl_alt_del_sequence, logical_key_to_scancode, scancodes, translate_chord, win_key_sequence,
};
pub use native_fallback::{
    NativeLaunchPlan, cleanup_stale_rdp_files, generate_safe_rdp_file, prepare_native_launch,
    spawn_native_client,
};
pub use portal_rdp::{PortalRdpTarget, parse_rdp_file, parse_rdp_uri};
pub use rdpdr_bridge::{AtelierRdpdrBackend, active_drive_announcement, wildcard_match};

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, EnvironmentLevel, HOST_API_MAJOR, HOST_API_MINOR,
    HostToModule, ModuleManifest, ModuleToHost, PermissionScope, capabilities,
};
use std::path::PathBuf;

pub fn rdp_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-rdp".into(),
        name: "RDP 远程桌面 (Remote Desktop)".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        description: "纯 Rust IronRDP / SHM 零拷贝脏矩形帧 / macOS 键位映射 / 4A .rdp 唤起 / 原生兜底".into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::SHM_FRAMEBUFFER,
        permissions: vec![
            PermissionScope::VaultRdp,
            PermissionScope::NetworkOutbound,
            PermissionScope::LocalShm,
        ],
    }
}

/// Runs the `mod-rdp` Sidecar RPC loop over `atelier-ipc`.
pub async fn run_rdp_sidecar(
    mut reader: LocalIpcReader,
    mut writer: LocalIpcWriter,
    expected_token: String,
) -> Result<()> {
    let first = reader.recv().await?;
    let hs: HostToModule = first.decode_payload()?;
    let data_dir = match hs {
        HostToModule::Handshake {
            session_token,
            data_dir,
            ..
        } if session_token == expected_token => PathBuf::from(data_dir),
        _ => anyhow::bail!("invalid handshake for mod-rdp"),
    };

    writer
        .send(&IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: rdp_manifest(),
        })?)
        .await?;

    let assets_path = data_dir.join("rdp_assets.toml");
    let store = RdpAssetStore::load_or_starter(&assets_path)?;
    let items: Vec<CatalogSearchEntry> = store
        .hosts
        .iter()
        .map(|h| CatalogSearchEntry {
            id: h.id.clone(),
            module_id: "mod-rdp".into(),
            kind: CatalogKind::RdpHost,
            title: h.name.clone(),
            subtitle: format!("{}@{}:{}", h.display_user(), h.hostname, h.port),
            tags: h.tags.clone(),
            project_id: h.project_id.clone().or_else(|| Some(h.group.clone())),
            env: match h.env.as_str() {
                "prod" | "production" => EnvironmentLevel::Prod,
                "staging" | "uat" => EnvironmentLevel::Staging,
                _ => EnvironmentLevel::Dev,
            },
            action_route: format!("rdp/connect/{}", h.id),
        })
        .collect();

    writer
        .send(&IpcFrame::control(&ModuleToHost::UpsertSearchCatalog {
            items,
            removed_ids: vec![],
        })?)
        .await?;

    while let Ok(frame) = reader.recv().await {
        if frame.channel != ChannelKind::Control {
            continue;
        }
        let Ok(msg) = frame.decode_payload::<HostToModule>() else {
            continue;
        };
        match msg {
            HostToModule::Heartbeat { seq, sent_at_us } => {
                writer
                    .send(&IpcFrame::control_high_priority(
                        &ModuleToHost::HeartbeatAck {
                            seq,
                            echo_sent_at_us: sent_at_us,
                        },
                    )?)
                    .await?;
            }
            HostToModule::Shutdown => break,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_ipc::ShmFrameBuffer;
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    #[test]
    fn portal_rdp_file_and_uri_parsing_enforces_safe_defaults() {
        let rdp_text = "\u{feff}full address:s:10.20.40.15:3390\r\n\
            username:s:CORP\\ops_zhang\r\n\
            desktopwidth:i:1920\r\n\
            desktopheight:i:1080\r\n\
            gatewayhostname:s:ugate-rdp.corp.internal\r\n\
            drivestoredirect:s:*\r\n";

        let parsed = parse_rdp_file(rdp_text).unwrap();
        assert_eq!(parsed.hostname, "10.20.40.15");
        assert_eq!(parsed.port, 3390);
        assert_eq!(parsed.domain.as_deref(), Some("CORP"));
        assert_eq!(parsed.username.as_deref(), Some("ops_zhang"));
        assert_eq!(parsed.desktop_width, Some(1920));
        assert_eq!(parsed.desktop_height, Some(1080));
        assert_eq!(
            parsed.gateway_hostname.as_deref(),
            Some("ugate-rdp.corp.internal")
        );

        // Even though the downloaded .rdp tried `drivestoredirect:s:*`, Atelier strips it!
        let asset = parsed.into_asset("portal_1", "prod");
        assert!(asset.shared_folder.is_none());
        assert!(asset.enable_clipboard);
        assert!(asset.is_prod());

        // Microsoft rdp:// URI format
        let ms_uri = "rdp://full%20address=s:10.20.40.20:3389&username=s:CORP%5Cadmin&desktopwidth=i:1600&desktopheight=i:900";
        let p2 = parse_rdp_uri(ms_uri).unwrap();
        assert_eq!(p2.hostname, "10.20.40.20");
        assert_eq!(p2.domain.as_deref(), Some("CORP"));
        assert_eq!(p2.username.as_deref(), Some("admin"));
        assert_eq!(p2.desktop_width, Some(1600));

        // Standard URL rdp:// format with `-url` launcher prefix
        let std_uri = "-url \"rdp://devuser@192.168.50.88:3391?domain=LAB&width=1280&height=720\"";
        let p3 = parse_rdp_uri(std_uri).unwrap();
        assert_eq!(p3.hostname, "192.168.50.88");
        assert_eq!(p3.port, 3391);
        assert_eq!(p3.domain.as_deref(), Some("LAB"));
        assert_eq!(p3.username.as_deref(), Some("devuser"));
        assert_eq!(p3.desktop_height, Some(720));
    }

    #[test]
    fn macos_cmd_to_ctrl_keymap_and_ironrdp_fastpath_encoding() {
        let mac_on = RdpKeymapConfig {
            mac_cmd_to_ctrl: true,
        };
        let mac_off = RdpKeymapConfig {
            mac_cmd_to_ctrl: false,
        };

        // Cmd+C on macOS maps to Ctrl+C (LCTRL 0x1D + C 0x2E)
        let seq_on = translate_chord(
            mac_on,
            "c",
            HostKeyModifiers {
                cmd: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            seq_on,
            vec![
                KeyAction::press(scancodes::LCTRL, false),
                KeyAction::press(scancodes::KEY_C, false),
                KeyAction::release(scancodes::KEY_C, false),
                KeyAction::release(scancodes::LCTRL, false),
            ]
        );

        // Toggle off -> raw Win+C (LWIN_EXT 0x5B extended)
        let seq_off = translate_chord(
            mac_off,
            "c",
            HostKeyModifiers {
                cmd: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(seq_off[0], KeyAction::press(scancodes::LWIN_EXT, true));

        // Ctrl+Alt+Del toolbar sequence encodes cleanly into IronRDP FastPathInputEvents
        let cad = ctrl_alt_del_sequence();
        assert_eq!(cad.len(), 6);
        let mut db = ironrdp::input::Database::new();
        let fp_events = encode_key_actions_fastpath(&mut db, &cad);
        assert_eq!(fp_events.len(), 6);

        let win_tap = win_key_sequence();
        assert_eq!(win_tap.len(), 2);
    }

    #[test]
    fn rdpdr_default_off_single_folder_confinement_and_cliprdr_policy() {
        // CLIPRDR enabled by default
        let mut clip = ClipboardPolicy::default();
        assert!(clip.validate_transfer(ClipboardPayloadKind::Utf8Text, 128).is_ok());
        assert!(clip.validate_transfer(ClipboardPayloadKind::PngImage, 1024).is_ok());
        assert!(
            clip.validate_transfer(
                ClipboardPayloadKind::PngImage,
                DEFAULT_MAX_CLIPBOARD_BYTES + 1
            )
            .is_err()
        );
        clip.enabled = false;
        assert!(clip.validate_transfer(ClipboardPayloadKind::Utf8Text, 16).is_err());

        // RDPDR disabled by default
        let mut folder_policy = RdpdrFolderPolicy::disabled();
        assert!(!folder_policy.is_enabled());
        assert!(folder_policy.resolve_access("notes.txt", false).is_err());

        // Reject root drive/filesystem mount
        let root_path = if cfg!(windows) {
            std::path::PathBuf::from("C:\\")
        } else {
            std::path::PathBuf::from("/")
        };
        assert!(
            folder_policy
                .grant_single_folder(&root_path, "whole_disk", true)
                .is_err()
        );

        // Grant a single temporary exchange folder in read-only mode
        let exchange_dir = std::env::temp_dir().join(format!(
            "atelier_rdpdr_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&exchange_dir).unwrap();
        folder_policy
            .grant_single_folder(&exchange_dir, "exchange", true)
            .unwrap();
        assert!(folder_policy.is_enabled());
        assert!(folder_policy.resolve_access("report.log", false).is_ok());
        // Write blocked in read-only mode
        assert!(folder_policy.resolve_access("ransom.exe", true).is_err());
        // Path traversal blocked even for read
        assert!(
            folder_policy
                .resolve_access("../../Windows/System32/config", false)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&exchange_dir);
    }

    #[test]
    fn shm_dirty_rect_publisher_debouncer_ironrdp_config_and_native_fallback() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "atelier_rdp_shm_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let shm_path = tmp_dir.join("rdp_canvas.shm");

        // 1. Dirty-rect SHM publishing & idle 0-IPC behavior
        let mut pub_fb = RdpFramebufferPublisher::create("rdp-1", &shm_path, 64, 48).unwrap();
        assert!(pub_fb.flush().is_none(), "idle flush must emit nothing");

        let mut patch = vec![0u8; 4 * 4 * 4];
        for px in patch.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[255, 128, 64, 255]);
        }
        pub_fb.blit_dirty_rect(8, 10, 4, 4, &patch).unwrap();
        let sig = pub_fb.flush().expect("dirty rect should publish frame");
        assert_eq!(sig.frame_seq, 1);
        assert_eq!(sig.dirty_rects.len(), 1);
        assert_eq!(sig.dirty_rects[0].x, 8);
        assert_eq!(sig.dirty_rects[0].y, 10);

        // Verify Host-side reader sees exact pixel data in SHM
        let reader = ShmFrameBuffer::open(&shm_path).unwrap();
        let mut out = Vec::new();
        let read_seq = reader.read_latest_rgba(0, &mut out).unwrap();
        assert_eq!(read_seq, 1);
        let off = ((10 * 64 + 8) * 4) as usize;
        assert_eq!(&out[off..off + 4], &[255, 128, 64, 255]);

        // Verify RGBA -> BGRA swizzle for GPUI RenderImage
        swizzle_rgba_to_bgra_in_place(&mut out[off..off + 4]);
        assert_eq!(&out[off..off + 4], &[64, 128, 255, 255]);

        // 2. Diagnostic prod warning bar frame
        pub_fb.render_status_canvas(true, 3);
        let sig2 = pub_fb.flush().unwrap();
        assert_eq!(sig2.frame_seq, 2);
        assert_eq!(&pub_fb.staging_rgba()[0..4], &[198, 40, 40, 255]);

        // 3. 300ms MS-RDPEDISP resize debouncer
        let t0 = Instant::now();
        let mut deb = ResizeDebouncer::new(1280, 720, 300);
        deb.request_resize(1921, 1080, t0); // odd width rounds down to even 1920
        assert!(deb.poll_ready(t0 + Duration::from_millis(150)).is_none());
        assert_eq!(
            deb.poll_ready(t0 + Duration::from_millis(310)),
            Some((1920, 1080))
        );

        // 4. IronRDP Config + TOFU fingerprint check + Native fallback .rdp
        ensure_rustls_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        let store = RdpAssetStore::starter_assets();
        let prod_asset = &store.hosts[0];
        let cfg = build_ironrdp_config(
            prod_asset,
            Zeroizing::new("secret_pass".into()),
            1920,
            1080,
            100,
        );
        assert!(cfg.enable_tls);
        assert!(cfg.enable_credssp);
        assert_eq!(cfg.domain.as_deref(), Some("CORP"));
        assert_eq!(cfg.desktop_size.width, 1920);

        let fp = cert_der_fingerprint_sha256(b"demo-server-cert-der");
        assert!(fp.starts_with("SHA256:"));
        assert!(verify_tofu_fingerprint("10.20.40.15:3389", Some(&fp), &fp).is_ok());
        assert!(
            verify_tofu_fingerprint("10.20.40.15:3389", Some("SHA256:wrong"), &fp).is_err()
        );

        let rdp_plan = prepare_native_launch(
            prod_asset,
            "127.0.0.1",
            54321,
            &RdpdrFolderPolicy::disabled(),
            &tmp_dir,
        )
        .unwrap();
        let written = std::fs::read_to_string(&rdp_plan.temp_rdp_path).unwrap();
        assert!(written.contains("full address:s:127.0.0.1:54321"));
        assert!(written.contains("username:s:CORP\\ops_admin"));
        assert!(written.contains("redirectclipboard:i:1"));
        assert!(written.contains("drivestoredirect:s:\r\n"));

        drop(reader);
        drop(pub_fb);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn mod_rdp_sidecar_ipc_handshake_catalog_and_heartbeat_e2e() {
        use atelier_ipc::{
            IpcFrame, LocalIpcClient, LocalIpcServer, generate_endpoint_name,
            generate_session_token,
        };
        use atelier_protocol::{HostToModule, ModuleToHost};

        let tmp_dir = std::env::temp_dir().join(format!(
            "atelier_rdp_ipc_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let endpoint = generate_endpoint_name("mod-rdp-test");
        let token = generate_session_token();
        let server = LocalIpcServer::bind(endpoint.clone()).unwrap();

        let sidecar_endpoint = endpoint.clone();
        let sidecar_token = token.clone();
        let sidecar_task = tokio::spawn(async move {
            let stream = LocalIpcClient::connect(&sidecar_endpoint).await.unwrap();
            let (reader, writer) = stream.into_split();
            run_rdp_sidecar(reader, writer, sidecar_token).await.unwrap();
        });

        let host_stream = server.accept().await.unwrap();
        let (mut host_rx, mut host_tx) = host_stream.into_split();

        // 1. Handshake
        host_tx
            .send(
                &IpcFrame::control(&HostToModule::Handshake {
                    session_token: token.clone(),
                    host_api_major: HOST_API_MAJOR,
                    host_api_minor: HOST_API_MINOR,
                    capabilities: capabilities::ALL_V1,
                    data_dir: tmp_dir.to_string_lossy().to_string(),
                    locale: "zh-CN".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();

        // 2. Register manifest
        let reg_frame = host_rx.recv().await.unwrap();
        match reg_frame.decode_payload::<ModuleToHost>().unwrap() {
            ModuleToHost::Register { manifest, .. } => {
                assert_eq!(manifest.id, "mod-rdp");
                assert_ne!(manifest.capabilities & capabilities::SHM_FRAMEBUFFER, 0);
            }
            other => panic!("expected Register, got {other:?}"),
        }

        // 3. Starter RDP hosts published to Stage-1 catalog
        let cat_frame = host_rx.recv().await.unwrap();
        match cat_frame.decode_payload::<ModuleToHost>().unwrap() {
            ModuleToHost::UpsertSearchCatalog { items, .. } => {
                assert!(items.len() >= 2);
                assert!(items.iter().all(|i| i.kind == CatalogKind::RdpHost));
                assert!(items.iter().any(|i| i.env == EnvironmentLevel::Prod));
            }
            other => panic!("expected UpsertSearchCatalog, got {other:?}"),
        }

        // 4. Heartbeat & graceful Shutdown
        host_tx
            .send(
                &IpcFrame::control_high_priority(&HostToModule::Heartbeat {
                    seq: 7,
                    sent_at_us: 123_456,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        let ack = host_rx.recv().await.unwrap();
        match ack.decode_payload::<ModuleToHost>().unwrap() {
            ModuleToHost::HeartbeatAck {
                seq,
                echo_sent_at_us,
            } => {
                assert_eq!(seq, 7);
                assert_eq!(echo_sent_at_us, 123_456);
            }
            other => panic!("expected HeartbeatAck, got {other:?}"),
        }

        host_tx
            .send(&IpcFrame::control(&HostToModule::Shutdown).unwrap())
            .await
            .unwrap();
        sidecar_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cliprdr_utf16le_dib_image_and_rdpdr_wildcard_roundtrip() {
        // 1. UTF-16LE CRLF clipboard text (incl. Chinese!)
        let text = "你好 Atelier\nLine 2 🚀";
        let utf16 = encode_utf16le_crlf_nul(text);
        assert!(utf16.ends_with(&[0, 0]));
        assert_eq!(decode_utf16le_nul(&utf16), "你好 Atelier\r\nLine 2 🚀");

        // 2. CF_DIB 32-bit RGBA <-> DIB image roundtrip
        let rgba = vec![
            255, 0, 0, 255, // top-left red
            0, 255, 0, 255, // top-right green
            0, 0, 255, 255, // bottom-left blue
            255, 255, 0, 255, // bottom-right yellow
        ];
        let dib = encode_rgba_to_dib(2, 2, &rgba);
        let (w, h, decoded) = decode_dib_to_rgba(&dib).expect("decode DIB");
        assert_eq!((w, h), (2, 2));
        assert_eq!(decoded, rgba);

        // 2b. Windows 32bpp BGRX screenshot with all-zero alpha byte must decode opaque (alpha=255)
        let mut zero_alpha_dib = dib.clone();
        for px in zero_alpha_dib[40..].as_chunks_mut::<4>().0 {
            px[3] = 0;
        }
        let (_, _, opaque_decoded) = decode_dib_to_rgba(&zero_alpha_dib).expect("decode BGRX DIB");
        assert!(opaque_decoded.as_chunks::<4>().0.iter().all(|px| px[3] == 255));

        // 3. RDPDR wildcard matching
        assert!(wildcard_match("*", "report.xlsx"));
        assert!(wildcard_match("*.log", "NGINX_ERROR.LOG"));
        assert!(wildcard_match("app_?.txt", "app_1.txt"));
        assert!(!wildcard_match("app_?.txt", "app_12.txt"));
    }

    #[test]
    fn resize_reactivation_io_pdu_classification_prevents_ironrdp_013_disconnects() {
        use ironrdp::pdu::rdp::finalization_messages::{
            ControlAction, ControlPdu, FontPdu, MonitorLayoutPdu, SynchronizePdu,
        };
        use ironrdp::pdu::rdp::headers::ShareDataPdu;
        use ironrdp::pdu::rdp::server_error_info::{
            ErrorInfo, ProtocolIndependentCode, ServerSetErrorInfoPdu,
        };

        // Windows sends MonitorLayout / IME / StatusInfo during and right after MS-RDPEDISP resizes;
        // ironrdp 0.13 must safely ignore them rather than disconnecting.
        let monitor_layout = ShareDataPdu::MonitorLayout(MonitorLayoutPdu { monitors: Vec::new() });
        assert_eq!(
            classify_active_io_share_data(&monitor_layout),
            IoShareDataDisposition::IgnoreSafely
        );
        assert_eq!(
            classify_finalization_share_data(&monitor_layout),
            IoShareDataDisposition::IgnoreSafely
        );
        assert_eq!(
            classify_active_io_share_data(&ShareDataPdu::SetKeyboardImeStatus(Vec::new())),
            IoShareDataDisposition::IgnoreSafely
        );
        assert_eq!(
            classify_active_io_share_data(&ShareDataPdu::StatusInfoPdu(Vec::new())),
            IoShareDataDisposition::IgnoreSafely
        );

        // Critical control & error PDUs must still reach IronRDP handlers
        let err_pdu = ShareDataPdu::ServerSetErrorInfo(ServerSetErrorInfoPdu(
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::None),
        ));
        assert_eq!(
            classify_active_io_share_data(&err_pdu),
            IoShareDataDisposition::ForwardToActiveStage
        );
        assert_eq!(
            classify_finalization_share_data(&err_pdu),
            IoShareDataDisposition::ForwardToFinalization
        );
        assert_eq!(
            classify_active_io_share_data(&ShareDataPdu::ShutdownDenied),
            IoShareDataDisposition::ForwardToActiveStage
        );
        assert_eq!(
            classify_finalization_share_data(&ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: 1001,
            })),
            IoShareDataDisposition::ForwardToFinalization
        );
        assert_eq!(
            classify_finalization_share_data(&ShareDataPdu::Control(ControlPdu {
                action: ControlAction::Cooperate,
                grant_id: 0,
                control_id: 0,
            })),
            IoShareDataDisposition::ForwardToFinalization
        );
        assert_eq!(
            classify_finalization_share_data(&ShareDataPdu::FontMap(FontPdu::default())),
            IoShareDataDisposition::ForwardToFinalization
        );
    }

    #[test]
    fn long_chinese_fastpath_chunking_and_extended_scancodes_work() {
        use ironrdp::input::{Database, Operation};
        use ironrdp::pdu::input::fast_path::FastPathInput;

        // 30 Chinese chars -> 60 Fast-Path events; must chunk into <=15 events/PDU to encode cleanly!
        let text = "你好世界！这是一段超过十五个事件上限的中文长文本测试，确保直输永不失败。";
        let mut ops = Vec::new();
        for ch in text.chars() {
            ops.push(Operation::UnicodeKeyPressed(ch));
            ops.push(Operation::UnicodeKeyReleased(ch));
        }
        let mut db = Database::new();
        let fp_events: Vec<_> = db.apply(ops).into_iter().collect();
        assert!(fp_events.len() > 60);
        for chunk in fp_events.chunks(15) {
            let encoded = ironrdp::core::encode_vec(&FastPathInput(chunk.to_vec()))
                .expect("every <=15-event FastPathInput chunk must encode cleanly");
            assert!(!encoded.is_empty());
        }

        // Verify newly added system/lock keys map cleanly
        assert_eq!(logical_key_to_scancode("capslock"), Some((scancodes::CAPSLOCK, false)));
        assert_eq!(logical_key_to_scancode("numlock"), Some((scancodes::NUMLOCK, false)));
        assert_eq!(
            logical_key_to_scancode("printscreen"),
            Some((scancodes::PRINTSCREEN_EXT, true))
        );
        assert_eq!(
            logical_key_to_scancode("contextmenu"),
            Some((scancodes::CONTEXTMENU_EXT, true))
        );

        // Verify ReleaseAllKeys cleanly releases held modifiers
        let _ = db.apply([Operation::KeyPressed(ironrdp::input::Scancode::from_u8(
            false,
            scancodes::LALT,
        ))]);
        let released = db.release_all();
        assert_eq!(released.len(), 1);

        // Verify MS-RDPBCGR mstshash cookie sanitization & retryable X.224 EOF classifier
        assert!(matches!(
            safe_mstshash_cookie("Administrator"),
            Some(ironrdp::pdu::nego::NegoRequestData::Cookie(c)) if c.0 == "Administr"
        ));
        assert!(safe_mstshash_cookie("中文账号").is_none());
        assert!(is_retryable_x224_error("[read frame by hint] custom error: not enough bytes"));
        assert!(!is_retryable_x224_error("invalid password"));

        // Verify friendly Chinese RDP error code translations (and no internal/brand jargon!)
        let logon_err = format_friendly_rdp_error("STATUS_LOGON_FAILURE [0xc000006d]");
        assert!(logon_err.contains("用户名或密码错误"));
        assert!(!logon_err.contains("Vault 记密"));
        assert!(format_friendly_rdp_error("0xc0000234").contains("账号已被锁定"));
        assert!(format_friendly_rdp_error("0xc000015b").contains("无远程桌面权限"));
        assert!(format_friendly_rdp_error("os error: Connection refused").contains("拒绝连接"));
        let timeout_err = format_friendly_rdp_error("connection timed out");
        assert!(timeout_err.contains("连接超时"));
        assert!(!timeout_err.contains("FlClash"));
    }

    #[test]
    fn wave5_rdp_security_redlines_tofu_symlink_native_ro_modifiers_and_ipv6() {
        // 1. Starter hosts must NOT falsely claim a Vault secret ID before user saves a password
        let starters = RdpAssetStore::starter_assets();
        assert!(starters.hosts.iter().all(|h| h.auth_secret_id.is_none()));

        // 2. TOFU mismatch returns structured RdpCertMismatchError
        let err = verify_tofu_fingerprint("10.0.0.1:3389", Some("SHA256:aaa"), "SHA256:bbb")
            .unwrap_err();
        let mismatch = err
            .downcast_ref::<RdpCertMismatchError>()
            .expect("must downcast to structured RdpCertMismatchError");
        assert_eq!(mismatch.expected, "SHA256:aaa");
        assert_eq!(mismatch.observed, "SHA256:bbb");

        // 3. SyncModifiers respects mac_cmd_to_ctrl (never fires LWIN_EXT when mac_cmd_to_ctrl = true!)
        let db = ironrdp::input::Database::new();
        let ops_mapped = compute_modifier_sync_ops(
            &db,
            HostKeyModifiers {
                cmd: true,
                ..Default::default()
            },
            true,
        );
        assert!(matches!(
            ops_mapped.as_slice(),
            [ironrdp::input::Operation::KeyPressed(sc)]
                if *sc == ironrdp::input::Scancode::from_u8(false, scancodes::LCTRL)
        ));
        let ops_raw = compute_modifier_sync_ops(
            &db,
            HostKeyModifiers {
                cmd: true,
                ..Default::default()
            },
            false,
        );
        assert!(matches!(
            ops_raw.as_slice(),
            [ironrdp::input::Operation::KeyPressed(sc)]
                if *sc == ironrdp::input::Scancode::from_u8(true, scancodes::LWIN_EXT)
        ));

        // 4. Wheel rotation clamping prevents 9-bit wrap-around in MousePdu
        assert_eq!(clamp_wheel_rotation_units(120), 120);
        assert_eq!(clamp_wheel_rotation_units(-120), -120);
        assert_eq!(clamp_wheel_rotation_units(600), 255);
        assert_eq!(clamp_wheel_rotation_units(-600), -255);

        // 5. IPv6 / port validation in parse_host_port & format_socket_addr
        assert_eq!(parse_host_port("10.0.0.1", 3389).unwrap(), ("10.0.0.1".into(), 3389));
        assert_eq!(parse_host_port("10.0.0.1:3390", 3389).unwrap(), ("10.0.0.1".into(), 3390));
        assert_eq!(parse_host_port("[::1]:3391", 3389).unwrap(), ("::1".into(), 3391));
        assert_eq!(parse_host_port("[::1]", 3389).unwrap(), ("::1".into(), 3389));
        assert_eq!(parse_host_port("::1", 3389).unwrap(), ("::1".into(), 3389));
        assert!(parse_host_port("", 3389).is_err());
        assert!(parse_host_port("10.0.0.1:0", 3389).is_err());
        assert!(parse_host_port("10.0.0.1:abc", 3389).is_err());
        assert!(parse_host_port("[::1", 3389).is_err());
        assert_eq!(format_socket_addr("::1", 3389), "[::1]:3389");
        assert_eq!(format_socket_addr("10.0.0.1", 3389), "10.0.0.1:3389");

        // 6. Folder share rejects $HOME and symlink escapes, AND native fallback never escalates RO to RW
        let mut policy = RdpdrFolderPolicy::disabled();
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            assert!(
                policy.grant_single_folder(home, "home", true).is_err(),
                "must reject sharing entire user home directory"
            );
        }

        let base_tmp = std::env::temp_dir().join(format!(
            "atelier_rdp_wave5_{}",
            uuid::Uuid::new_v4()
        ));
        let shared = base_tmp.join("exchange");
        let outside = base_tmp.join("secret_outside");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        policy.grant_single_folder(&shared, "exchange", true).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, shared.join("escape_dir")).unwrap();
            std::os::unix::fs::symlink(outside.join("secret.txt"), shared.join("escape_file")).unwrap();
            assert!(
                policy.resolve_access("escape_file", false).is_err(),
                "must block file symlink escaping shared folder"
            );
            assert!(
                policy.resolve_access("escape_dir/secret.txt", false).is_err(),
                "must block directory symlink escaping shared folder"
            );
            assert!(!policy.is_entry_confined(&shared.join("escape_file")));
        }

        // Native fallback MUST strip read-only folder share to prevent RW escalation in Windows App / mstsc
        let plan = prepare_native_launch(
            &starters.hosts[1],
            "::1",
            3389,
            &policy,
            &base_tmp,
        )
        .unwrap();
        assert!(plan.folder_share_stripped_for_safety);
        let rdp_content = std::fs::read_to_string(&plan.temp_rdp_path).unwrap();
        assert!(rdp_content.contains("full address:s:[::1]:3389"));
        assert!(rdp_content.contains("drivestoredirect:s:\r\n"));
        assert!(!rdp_content.contains(&shared.display().to_string()));

        // Stale .rdp cleanup removes files matching age threshold
        let removed = cleanup_stale_rdp_files(&base_tmp, Duration::ZERO);
        assert!(removed >= 1);

        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn rdp_asset_project_id_backward_compat_and_roundtrip() {
        let legacy = r#"
[[hosts]]
id = "rdp_legacy"
name = "legacy-win"
hostname = "10.0.0.9"
"#;
        let parsed: RdpAssetStore = toml::from_str(legacy).expect("legacy rdp toml");
        assert_eq!(parsed.hosts.len(), 1);
        assert_eq!(parsed.hosts[0].project_id, None);

        let starter = RdpAssetStore::starter_assets();
        assert_eq!(starter.hosts[0].project_id.as_deref(), Some("trade-core"));
        assert_eq!(starter.hosts[1].project_id.as_deref(), Some("atelier"));

        let dir = std::env::temp_dir().join(format!(
            "atelier-rdp-proj-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("rdp_assets.toml");
        starter.save(&path).expect("save rdp assets");
        let reloaded = RdpAssetStore::load_or_starter(&path).expect("reload rdp assets");
        assert_eq!(reloaded.hosts[0].project_id.as_deref(), Some("trade-core"));
        assert_eq!(reloaded.hosts[1].project_id.as_deref(), Some("atelier"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
