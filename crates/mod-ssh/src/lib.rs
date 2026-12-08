pub mod assets;
pub mod bastion;
pub mod broadcast;
pub mod diagnose;
pub mod monitor;
pub mod safety;
pub mod sftp_zmodem;
pub mod ssh_client;
pub mod terminal_emu;
pub mod totp;

pub use assets::{
    AuthMethod, AuthProfile, ExpectStep, GatewayKind, GatewayProfile, HostAsset,
    PortalLaunchTarget, PortalProviderConfig, SshAssetStore, parse_portal_launch_uri,
    parse_ssh_config,
};
pub use bastion::{
    BastionExpectEngine, BastionState, ExpectAction, ExpectContext, render_username_template,
    strip_ansi,
};
pub use broadcast::{BroadcastCoordinator, BroadcastPlan, BroadcastTargetMeta};
pub use diagnose::{
    TerminalDiagnoseRequest, TerminalDiagnoseResult, diagnose_terminal_error,
    format_diagnose_as_runbook, sanitize_terminal_excerpt,
};
pub use monitor::{
    CpuSample, ServerMetrics, SessionLogger, cpu_usage_pct, parse_df_root_pct, parse_proc_meminfo,
    parse_proc_net_dev, parse_proc_stat_line, should_enable_monitor_probe,
};
pub use safety::{
    HighlightColor, HighlightRule, HighlightSet, HighlightSpan, SafetyCheckResult, SafetyGuard,
    SafetyRule, apply_highlight_set, builtin_highlight_sets,
};
pub use sftp_zmodem::{
    MAX_REMOTE_EDIT_BYTES, RemoteEditHandle, SftpEntry, SftpRemoteClient, TransferDirection,
    TransferQueue, TransferState, TransferTask, ZfileInfo, ZmodemFrame, ZmodemFrameType,
    ZmodemSession, ZmodemState, ZmodemStepOutput, ZmodemTrigger, crc16_xmodem, crc32_zmodem,
    detect_zmodem_header, encode_hex_frame, encode_subpacket_crc16, encode_zcan_abort,
    parse_hex_frame, parse_zfile_info, unique_non_clobbering_path, validate_safe_filename,
    zdle_escape, zdle_unescape,
};
pub use ssh_client::{
    ActiveTunnelInfo, HostKeyPolicy, KnownHostEntry, KnownHostsStore, LiveSshSession,
    SshAuthSecret, TunnelBroker, build_russh_config, public_key_fingerprint_sha256,
};
pub use terminal_emu::{
    LocalTerminalSession, TermColor, TermSpan, TerminalEmulator, TerminalSnapshot,
    looks_like_password_prompt,
};
pub use totp::{decode_base32, generate_totp_base32, generate_totp_now, generate_totp_raw};

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    CatalogKind, CatalogSearchEntry, ChannelKind, EnvironmentLevel, HOST_API_MAJOR, HOST_API_MINOR,
    HostToModule, ModuleManifest, ModuleToHost, PermissionScope, capabilities,
};
use std::path::PathBuf;

pub fn ssh_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-ssh".into(),
        name: "SSH & 4A 终端 (Terminal)".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        description: "纯 Rust SSH2 / 4A UGate Expect+TOTP 穿透 / 广播 / SFTP+Zmodem / 本地 Shell".into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::TERMINAL_HIGHLIGHT_RULES | capabilities::TERMINAL_BROADCAST,
        permissions: vec![
            PermissionScope::VaultSsh,
            PermissionScope::NetworkOutbound,
            PermissionScope::RemoteAi,
        ],
    }
}

/// Runs the `mod-ssh` Sidecar RPC loop over `atelier-ipc`.
pub async fn run_ssh_sidecar(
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
        _ => anyhow::bail!("invalid handshake for mod-ssh"),
    };

    writer
        .send(&IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: ssh_manifest(),
        })?)
        .await?;

    let assets_path = data_dir.join("ssh_assets.toml");
    let store = SshAssetStore::load_or_starter(&assets_path)?;
    let items: Vec<CatalogSearchEntry> = store
        .hosts
        .iter()
        .map(|h| CatalogSearchEntry {
            id: h.id.clone(),
            module_id: "mod-ssh".into(),
            kind: CatalogKind::SshHost,
            title: h.name.clone(),
            subtitle: format!("{}@{}:{}", h.username, h.hostname, h.port),
            tags: h.tags.clone(),
            project_id: h.project_id.clone().or_else(|| Some(h.group.clone())),
            env: match h.env.as_str() {
                "prod" | "production" => EnvironmentLevel::Prod,
                "staging" | "uat" => EnvironmentLevel::Staging,
                _ => EnvironmentLevel::Dev,
            },
            action_route: format!("ssh/connect/{}", h.id),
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
    use std::collections::HashMap;
    use std::time::Duration;

    #[test]
    fn rfc6238_totp_official_test_vectors() {
        // RFC 6238 Appendix B test secret: ASCII "12345678901234567890"
        let secret = b"12345678901234567890";
        assert_eq!(generate_totp_raw(secret, 59, 30, 8).unwrap(), "94287082");
        assert_eq!(
            generate_totp_raw(secret, 1_111_111_109, 30, 8).unwrap(),
            "07081804"
        );
        assert_eq!(
            generate_totp_raw(secret, 1_234_567_890, 30, 8).unwrap(),
            "89005924"
        );
        // Base32 of "12345678901234567890" is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        assert_eq!(
            generate_totp_base32("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ", 59).unwrap(),
            "287082"
        );
    }

    #[test]
    fn bastion_4a_expect_strips_ansi_and_handles_totp_and_mfa() {
        let steps = vec![
            ExpectStep {
                expect: "(OTP|动态口令):".into(),
                send: "{{totp:sec_4a_totp}}\r".into(),
                timeout_ms: 10_000,
                mask_log: true,
            },
            ExpectStep {
                expect: "(SMS|短信码):".into(),
                send: "{{prompt:\"请输入 4A 短信验证码\"}}\r".into(),
                timeout_ms: 10_000,
                mask_log: true,
            },
            ExpectStep {
                expect: "Opt>".into(),
                send: "{{target_ip}}\r".into(),
                timeout_ms: 10_000,
                mask_log: false,
            },
        ];
        let mut engine = BastionExpectEngine::new(steps).unwrap();
        assert!(!engine.is_shell_ready());

        let mut ctx = ExpectContext {
            portal_user: "ops_zhang".into(),
            target_ip: "10.20.30.41".into(),
            target_account: "appuser".into(),
            vault_secrets: HashMap::new(),
            totp_secrets: HashMap::new(),
            fixed_totp_override: Some("654321".into()),
        };
        ctx.totp_secrets
            .insert("sec_4a_totp".into(), "GEZDGNBVGY3TQOJQ".into());

        // Colored ANSI prompt from 4A bastion
        let act1 = engine
            .feed("\x1b[1;32m[UGate-4A]\x1b[0m 请输入 \x1b[33m动态口令:\x1b[0m ", &ctx)
            .unwrap();
        assert_eq!(
            act1,
            ExpectAction::Send {
                payload: "654321\r".into(),
                mask_log: true,
                shell_ready_after: false,
            }
        );

        // SMS prompt triggers interactive MFA modal
        let act2 = engine.feed("\x1b[36mSMS:\x1b[0m ", &ctx).unwrap();
        assert_eq!(
            act2,
            ExpectAction::RequestMfaPrompt {
                label: "请输入 4A 短信验证码".into()
            }
        );

        let act2_reply = engine.supply_mfa_response("889900", &ctx).unwrap();
        assert_eq!(
            act2_reply,
            ExpectAction::Send {
                payload: "889900\r".into(),
                mask_log: true,
                shell_ready_after: false,
            }
        );

        // Target IP selection -> transitions to ShellReady
        let act3 = engine.feed("UGate \x1b[35mOpt>\x1b[0m ", &ctx).unwrap();
        assert_eq!(
            act3,
            ExpectAction::Send {
                payload: "10.20.30.41\r".into(),
                mask_log: false,
                shell_ready_after: true,
            }
        );
        assert!(engine.is_shell_ready());
        assert_eq!(
            render_username_template(
                "{{portal_user}}@{{target_user}}@{{target_ip}}",
                "ops_zhang",
                "appuser",
                "10.20.30.41"
            ),
            "ops_zhang@appuser@10.20.30.41"
        );
    }

    #[test]
    fn ssh_config_portal_uri_safety_broadcast_zmodem_and_proc_monitor() {
        // 1. ~/.ssh/config parser
        let cfg = r#"
# ignore comments
Host *
    ServerAliveInterval 60

Host prod-api-01
    HostName 10.10.1.11
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyJump bastion-hz
"#;
        let parsed = parse_ssh_config(cfg);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "prod-api-01");
        assert_eq!(parsed[0].port, 2222);
        assert_eq!(parsed[0].env, "prod");
        assert!(parsed[0].gateway_id.is_none());
        assert_eq!(parsed[0].proxy_jump.as_deref(), Some("bastion-hz"));
        assert!(parsed[0].ai_exclude);

        // 2. Web Portal URI launch parser
        let target = parse_portal_launch_uri("-url \"ugate://ops_zhang:tok123@ugate.corp.internal:2222\"").unwrap();
        assert_eq!(target.hostname, "ugate.corp.internal");
        assert_eq!(target.port, 2222);
        assert_eq!(target.username.as_deref(), Some("ops_zhang"));
        assert_eq!(target.ephemeral_token.as_deref(), Some("tok123"));

        // 3. Safety Guard + Knowledge Dispatch auto-run guard
        let guard = SafetyGuard::default();
        assert_eq!(guard.check_command("tail -n 100 /var/log/nginx/error.log", "prod"), SafetyCheckResult::Safe);
        assert!(matches!(
            guard.check_command("rm -rf /data/releases/*", "prod"),
            SafetyCheckResult::NeedsConfirmation { is_prod: true, .. }
        ));
        assert!(!guard.should_auto_execute_dispatch("uptime", "prod", false));
        assert!(guard.should_auto_execute_dispatch("uptime", "prod", true));
        assert!(!guard.should_auto_execute_dispatch("reboot", "prod", true));

        // 4. Broadcast 3-layer safety guard
        let mut bc = BroadcastCoordinator::default();
        bc.set_enabled(true);
        bc.register_session(BroadcastTargetMeta {
            session_id: "s1".into(),
            display_name: "prod-web-01".into(),
            env: "prod".into(),
            shell_ready: true,
            muted: false,
        });
        bc.register_session(BroadcastTargetMeta {
            session_id: "s2".into(),
            display_name: "prod-web-02-4a-menu".into(),
            env: "prod".into(),
            shell_ready: false, // stuck in 4A menu -> MUST skip!
            muted: false,
        });
        bc.register_session(BroadcastTargetMeta {
            session_id: "s3".into(),
            display_name: "dev-muted".into(),
            env: "dev".into(),
            shell_ready: true,
            muted: true,
        });
        let plan = bc.plan_dispatch();
        assert_eq!(plan.active_targets.len(), 1);
        assert_eq!(plan.skipped_not_ready, vec!["prod-web-02-4a-menu"]);
        assert_eq!(plan.skipped_muted, vec!["dev-muted"]);
        assert!(plan.requires_prod_confirm);

        // 5. Highlight Set + Zmodem + 4A probe guard + /proc parser
        let sets = builtin_highlight_sets();
        let spans = apply_highlight_set(&sets[0], "ERROR 502 upstream timed out 10.20.30.41");
        assert!(spans.len() >= 3);
        assert_eq!(
            detect_zmodem_header(b"rz waiting**\x18B0100000023be50"),
            Some(ZmodemTrigger::RemoteReceiveFile)
        );
        assert_eq!(
            detect_zmodem_header(b"**\x18B00000000000000"),
            Some(ZmodemTrigger::RemoteSendFile)
        );

        let store = SshAssetStore::starter_assets();
        let gw = store.find_gateway("gw_ugate_prod").unwrap();
        let mut prod_host = store.hosts[0].clone();
        prod_host.enable_monitor = true;
        assert!(should_enable_monitor_probe(&prod_host, Some(gw)).is_err());

        let c1 = parse_proc_stat_line("cpu  100 0 50 850 0 0 0 0").unwrap();
        let c2 = parse_proc_stat_line("cpu  150 0 70 880 0 0 0 0").unwrap();
        assert!((cpu_usage_pct(c1, c2) - 70.0).abs() < 0.1);
        let (used, total) = parse_proc_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n");
        assert_eq!((used, total), (8000, 16000));
        assert_eq!(
            parse_df_root_pct("Filesystem 1024-blocks Used Avail Capacity Mounted on\n/dev/sda1 100 62 38 62% /\n"),
            62.0
        );
        let (rx, tx) = parse_proc_net_dev("Inter-|\n face |\n  lo: 100 0 0 0 0 0 0 0 200\n eth0: 5000 0 0 0 0 0 0 0 9000\n");
        assert_eq!((rx, tx), (5000, 9000));
    }

    #[test]
    fn terminal_emulator_and_real_local_pty_work() {
        // Headless VT100 + OSC 7 test
        let mut emu = TerminalEmulator::new(80, 10);
        emu.feed_bytes(b"\x1b]7;file://localhost/var/log/nginx\x07\x1b[32mAtelier OK\x1b[0m\r\n");
        let snap = emu.snapshot();
        assert!(snap.lines[0].contains("Atelier OK"));
        assert_eq!(snap.cwd_osc7.as_deref(), Some("/var/log/nginx"));

        // Real OS PTY spawn + interactive input test
        let (prog, args): (&str, &[&str]) = if cfg!(windows) {
            ("cmd.exe", &[])
        } else {
            ("/bin/sh", &[])
        };
        let sess = LocalTerminalSession::spawn_command(prog, args, "Test PTY", 80, 16).unwrap();
        std::thread::sleep(Duration::from_millis(250));
        sess.write_input("echo ATELIER_PTY_LIVE\r\n").unwrap();
        let mut found = false;
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(60));
            let s = sess.snapshot();
            if s.lines.iter().any(|l| l.contains("ATELIER_PTY_LIVE")) {
                found = true;
                break;
            }
        }
        assert!(found, "expected real OS PTY output to appear in alacritty_terminal grid: {:?}", sess.snapshot().lines);
    }

    #[test]
    fn zmodem_crc16_xmodem_and_zdle_roundtrip_all_bytes() {
        // Standard CRC-16/XMODEM check vector
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
        // Standard ZMODEM ZRINIT [01, 00, 00, 00, 23] -> 0xBE50
        assert_eq!(crc16_xmodem(&[0x01, 0x00, 0x00, 0x00, 0x23]), 0xBE50);

        // Full 0x00..=0xFF round-trip through ZDLE escape/unescape
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let escaped = zdle_escape(&all_bytes);
        assert!(escaped.len() > all_bytes.len());
        let unescaped = zdle_unescape(&escaped).unwrap();
        assert_eq!(unescaped, all_bytes);

        // `@\r` escaping sequence round-trip
        let at_cr = b"hello@\rworld\x18\x11\x13\x7f\xff";
        let esc2 = zdle_escape(at_cr);
        assert_eq!(zdle_unescape(&esc2).unwrap(), at_cr);

        // 5 consecutive ZDLE (CAN) triggers abort error
        assert!(zdle_unescape(&[0x18; 5]).is_err());
    }

    #[test]
    fn zmodem_hex_frame_roundtrip_all_types_and_crc_corruption() {
        let cases = [
            (ZmodemFrameType::ZRQINIT, [0, 0, 0, 0]),
            (ZmodemFrameType::ZRINIT, [0, 0, 0, 0x23]),
            (ZmodemFrameType::ZSINIT, [0, 0, 0, 1]),
            (ZmodemFrameType::ZFILE, [0, 0, 0, 0]),
            (ZmodemFrameType::ZDATA, 4096u32.to_le_bytes()),
            (ZmodemFrameType::ZEOF, 8192u32.to_le_bytes()),
            (ZmodemFrameType::ZFIN, [0, 0, 0, 0]),
            (ZmodemFrameType::ZACK, 1234u32.to_le_bytes()),
            (ZmodemFrameType::ZRPOS, 512u32.to_le_bytes()),
            (ZmodemFrameType::ZCAN, [0, 0, 0, 0]),
        ];

        for (ft, data) in cases {
            let encoded = encode_hex_frame(ft, data);
            let parsed = parse_hex_frame(&encoded).unwrap();
            assert_eq!(parsed, ZmodemFrame::new(ft, data));
        }

        // Exact wire match with standard lrzsz ZRINIT frame
        let zrinit = encode_hex_frame(ZmodemFrameType::ZRINIT, [0, 0, 0, 0x23]);
        assert!(zrinit.starts_with(b"**\x18B0100000023be50\r\n\x11"));

        // Corrupted CRC must fail verification
        let mut corrupted = zrinit.clone();
        corrupted[17] = if corrupted[17] == b'0' { b'1' } else { b'0' };
        assert!(parse_hex_frame(&corrupted).is_err());

        // Raw CAN*8 abort sequence parses as ZCAN
        let abort_seq = encode_zcan_abort();
        assert_eq!(
            parse_hex_frame(&abort_seq).unwrap().frame_type,
            ZmodemFrameType::ZCAN
        );
    }

    #[test]
    fn zmodem_parse_zfile_info_and_blocks_path_traversal() {
        let valid = b"nginx-error.log\x002048 14651234567 100644\0";
        let info = parse_zfile_info(valid).unwrap();
        assert_eq!(info.filename, "nginx-error.log");
        assert_eq!(info.size_bytes, Some(2048));
        assert_eq!(info.mtime_unix, Some(0o14651234567));
        assert_eq!(info.mode, Some(0o100644));

        // All path traversal / separator / drive / empty filenames MUST be rejected
        let malicious: &[&[u8]] = &[
            b"../etc/passwd\x00100\0",
            b"..\\windows\\win.ini\x00100\0",
            b"/etc/shadow\x00100\0",
            b"sub/dir/file.txt\x0010\0",
            b"sub\\file.txt\x0010\0",
            b"C:evil.exe\x0010\0",
            b"foo..bar\x0010\0",
            b"..\x0010\0",
            b".\x0010\0",
            b"\x0010\0",
            b"bad\nname.txt\x0010\0",
        ];
        for payload in malicious {
            assert!(
                parse_zfile_info(payload).is_err(),
                "expected malicious ZFILE payload {:?} to be rejected",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn zmodem_session_receive_send_and_dir_confinement() {
        let dir = std::env::temp_dir().join(format!(
            "atelier-zmodem-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut rx = ZmodemSession::new_receiver(&dir);
        assert_eq!(rx.state(), ZmodemState::Idle);

        // 1. ZRQINIT -> replies with ZRINIT
        let reply1 = rx
            .handle_frame(&ZmodemFrame::new(ZmodemFrameType::ZRQINIT, [0; 4]))
            .unwrap();
        assert_eq!(parse_hex_frame(&reply1).unwrap().frame_type, ZmodemFrameType::ZRINIT);
        assert_eq!(rx.state(), ZmodemState::ReceivingInit);

        // 2. Path traversal in ZFILE is strictly rejected
        assert!(rx.accept_zfile_payload(b"../../etc/cron.d/pwn\x0042\0").is_err());
        assert!(rx.active_target_path().is_none());

        // 3. Valid ZFILE -> replies with ZRPOS(0)
        let payload = b"bundle.bin\x0012\0";
        let reply2 = rx.accept_zfile_payload(payload).unwrap();
        let zrpos = parse_hex_frame(&reply2).unwrap();
        assert_eq!(zrpos.frame_type, ZmodemFrameType::ZRPOS);
        assert_eq!(zrpos.position(), 0);
        assert_eq!(rx.active_target_path(), Some(dir.join("bundle.bin").as_path()));

        // 4. ZDATA(0) + escaped binary chunk + ZEOF(len) + ZFIN
        let raw_bytes = b"A\x18B\x11C\x13D\x7fE\xffF!";
        let _ = rx
            .handle_frame(&ZmodemFrame::with_position(ZmodemFrameType::ZDATA, 0))
            .unwrap();
        let escaped = zdle_escape(raw_bytes);
        assert_eq!(rx.receive_data_chunk(&escaped).unwrap(), raw_bytes.len());

        let reply_eof = rx
            .handle_frame(&ZmodemFrame::with_position(
                ZmodemFrameType::ZEOF,
                raw_bytes.len() as u32,
            ))
            .unwrap();
        assert_eq!(
            parse_hex_frame(&reply_eof).unwrap().frame_type,
            ZmodemFrameType::ZRINIT
        );

        let reply_fin = rx
            .handle_frame(&ZmodemFrame::new(ZmodemFrameType::ZFIN, [0; 4]))
            .unwrap();
        assert_eq!(
            parse_hex_frame(&reply_fin).unwrap().frame_type,
            ZmodemFrameType::ZFIN
        );
        assert_eq!(rx.state(), ZmodemState::Completed);

        let saved = rx.flush_received_to_disk().unwrap();
        assert_eq!(saved, dir.join("bundle.bin"));
        assert_eq!(std::fs::read(&saved).unwrap(), raw_bytes);

        // 5. Sender state machine & abort
        let mut tx = ZmodemSession::new_sender(&dir);
        let zfile_hdr = tx
            .handle_frame(&ZmodemFrame::new(ZmodemFrameType::ZRINIT, [0, 0, 0, 0x23]))
            .unwrap();
        assert_eq!(parse_hex_frame(&zfile_hdr).unwrap().frame_type, ZmodemFrameType::ZFILE);
        let zdata_hdr = tx
            .handle_frame(&ZmodemFrame::with_position(ZmodemFrameType::ZRPOS, 64))
            .unwrap();
        let parsed_zdata = parse_hex_frame(&zdata_hdr).unwrap();
        assert_eq!(parsed_zdata.frame_type, ZmodemFrameType::ZDATA);
        assert_eq!(parsed_zdata.position(), 64);
        let zcan = tx.abort();
        assert_eq!(tx.state(), ZmodemState::Aborted);
        assert_eq!(parse_hex_frame(&zcan).unwrap().frame_type, ZmodemFrameType::ZCAN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_diagnose_sanitize_strips_ansi_and_redacts_secrets() {
        let raw = concat!(
            "\x1b[31m[ERROR]\x1b[0m upstream timed out 502 Bad Gateway disk=/dev/sda1 task=deploy\n",
            "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_secret_value'\n",
            "export DB_PASSWORD='SuperSecretPassword!'\n",
            "token=tok_live_9876543210abcdef\n",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
            "url=postgres://admin:PgPass2026@10.20.30.41:5432/prod\n",
            "mysql -u root -pMySqlRootPwd -e 'SHOW STATUS'\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
            "-----END OPENSSH PRIVATE KEY-----\n",
        );

        let clean = sanitize_terminal_excerpt(raw);
        assert!(!clean.contains("\x1b["));
        assert!(clean.contains("502 Bad Gateway"));
        assert!(clean.contains("disk=/dev/sda1"));
        assert!(clean.contains("task=deploy"));

        // Every secret MUST be redacted
        for secret in [
            "eyJhbGciOiJIUzI1NiJ9",
            "SuperSecretPassword!",
            "tok_live_9876543210abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI",
            "PgPass2026",
            "MySqlRootPwd",
            "b3BlbnNzaC1rZXktdjE",
        ] {
            assert!(
                !clean.contains(secret),
                "secret '{secret}' leaked into sanitized output:\n{clean}"
            );
        }
        assert!(clean.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(clean.contains("postgres://admin:[REDACTED]@10.20.30.41:5432/prod"));
        assert!(clean.contains("Bearer [REDACTED]"));
    }

    #[tokio::test]
    async fn ssh_diagnose_blocks_ai_exclude_and_parses_mock_response() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let saw_secret = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits_srv = Arc::clone(&hits);
        let secret_srv = Arc::clone(&saw_secret);

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.contains("TopSecretPwd999") || req_str.contains("\x1b[31m") {
                    secret_srv.store(true, Ordering::SeqCst);
                }
                let content = serde_json::json!({
                    "summary": "Nginx 上游连接超时导致 502",
                    "root_cause": "后端应用端口 8080 未监听或进程卡死，导致 upstream timed out。",
                    "suggested_commands": [
                        "tail -n 100 /var/log/nginx/error.log",
                        "ss -lntp | grep 8080"
                    ],
                    "matched_runbooks": ["Nginx 502 线上排查手册 (Runbook)"]
                })
                .to_string();
                let resp_body = serde_json::json!({
                    "choices": [{ "message": { "content": content } }],
                    "model": "gpt-4o-mini"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client =
            atelier_ai::RemoteAiClient::new(&atelier_ai::NetworkClientConfig::default()).unwrap();
        let mut profile = atelier_ai::AiProviderProfile::default_openai_template();
        profile.base_url = format!("http://{addr}/v1");
        let api_key = atelier_vault::SecretValue::new("sk-test-ssh-diagnose");

        // 1. ai_exclude == true MUST reject before touching network
        let blocked_req = TerminalDiagnoseRequest {
            host_label: "prod-core-db-01".into(),
            env: "prod".into(),
            terminal_excerpt: "FATAL: password authentication failed".into(),
            related_runbook_titles: vec![],
            ai_exclude: true,
        };
        let err = diagnose_terminal_error(&client, &profile, &api_key, &blocked_req)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ai_exclude"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2. Normal request sanitizes secrets & ANSI, parses JSON, and builds atelier:ssh Runbook
        let ok_req = TerminalDiagnoseRequest {
            host_label: "prod-web-01".into(),
            env: "prod".into(),
            terminal_excerpt: "\x1b[31mERROR 502\x1b[0m password=TopSecretPwd999 upstream timed out"
                .into(),
            related_runbook_titles: vec!["Nginx 502 线上排查手册 (Runbook)".into()],
            ai_exclude: false,
        };
        let res = diagnose_terminal_error(&client, &profile, &api_key, &ok_req)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(!saw_secret.load(Ordering::SeqCst));
        assert!(res.summary.contains("502"));
        assert_eq!(res.suggested_commands.len(), 2);
        assert_eq!(
            res.matched_runbooks,
            vec!["Nginx 502 线上排查手册 (Runbook)"]
        );
        assert!(res.markdown_runbook.contains("```bash atelier:ssh"));
        assert!(res.markdown_runbook.contains("kind: runbook"));

        srv.abort();
    }

    #[test]
    fn ssh_diagnose_format_runbook_marks_risky_commands_confirm_true() {
        let md = format_diagnose_as_runbook(
            "prod-web-01",
            "紧急排查手册",
            &[
                "tail -n 100 /var/log/nginx/error.log".into(),
                "rm -rf /var/cache/nginx/*".into(),
            ],
            "优先检查错误日志，再清理缓存。",
        );
        assert!(md.contains("kind: runbook"));
        assert!(md.contains("target_app: ssh"));
        assert!(md.contains("```bash atelier:ssh name=\"排查步骤 #1\" confirm=false"));
        assert!(md.contains("```bash atelier:ssh name=\"排查步骤 #2\" confirm=true"));
    }

    #[test]
    fn bastion_handles_over_8kb_cjk_output_without_utf8_panic_and_rejects_missing_totp() {
        let steps = vec![
            ExpectStep {
                expect: "动态口令:".into(),
                send: "{{totp:sec_missing}}\r".into(),
                timeout_ms: 5_000,
                mask_log: true,
            },
            ExpectStep {
                expect: "Opt>".into(),
                send: "{{target_ip}}\r".into(),
                timeout_ms: 5_000,
                mask_log: false,
            },
        ];
        let mut engine = BastionExpectEngine::new(steps).unwrap();
        let ctx = ExpectContext {
            portal_user: "ops".into(),
            target_ip: "10.0.0.1".into(),
            target_account: "root".into(),
            vault_secrets: HashMap::new(),
            totp_secrets: HashMap::new(),
            fixed_totp_override: None,
        };
        // Feed >10 KB of 3-byte Chinese characters so buffer truncation triggers mid-multibyte offset.
        let cjk_banner = "堡垒机安全审计提示信息：禁止越权操作。".repeat(300);
        assert!(cjk_banner.len() > 10_000);
        assert_eq!(engine.feed(&cjk_banner, &ctx).unwrap(), ExpectAction::WaitMore);

        // Missing TOTP secret MUST return Err instead of silently sending an empty OTP.
        assert!(engine.feed("请输入动态口令: ", &ctx).is_err());
    }

    #[test]
    fn portal_uri_error_redacts_embedded_credentials() {
        let err = parse_portal_launch_uri("not a url ops:SuperSecretPass999@bastion.corp?token=tok_secret")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SuperSecretPass999"));
        assert!(!err.contains("tok_secret"));
    }

    #[test]
    fn terminal_emulator_preserves_cjk_without_spacers_ansi_colors_and_scrollback() {
        let mut emu = TerminalEmulator::new(40, 5);
        // Push 12 lines so early lines scroll into alacritty_terminal history buffer.
        for i in 1..=12 {
            let line = format!("\x1b[1;31m第{i}行\x1b[0m \x1b[32m中文状态正常\x1b[0m\r\n");
            emu.feed_bytes(line.as_bytes());
        }
        let snap = emu.snapshot_with_history(50);
        assert!(snap.history_lines > 0, "expected scrollback lines to be captured");
        assert!(
            snap.lines.iter().any(|l| l.contains("第1行 中文状态正常")),
            "expected first scrolled-off CJK line without inserted wide-char spaces, got: {:?}",
            snap.lines
        );
        assert!(
            !snap.lines.iter().any(|l| l.contains("中 文")),
            "CJK wide-char spacer must not appear in rendered text: {:?}",
            snap.lines
        );
        let row_idx = snap
            .lines
            .iter()
            .position(|l| l.contains("第12行 中文状态正常"))
            .unwrap();
        let spans = &snap.styled_lines[row_idx];
        assert!(spans.iter().any(|s| s.fg == TermColor::Red && s.bold && s.text.contains("第12行")));
        assert!(spans.iter().any(|s| s.fg == TermColor::Green && s.text.contains("中文状态正常")));

        assert!(looks_like_password_prompt("[sudo] password for ops: "));
        assert!(looks_like_password_prompt("请输入密码："));
        assert!(!looks_like_password_prompt("ops@host:~$ "));
    }

    #[test]
    fn sftp_safe_filename_blocks_traversal_and_avoids_silent_clobber() {
        let dir = std::env::temp_dir().join(format!(
            "atelier-sftp-safe-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(unique_non_clobbering_path(&dir, "../../.zshrc").is_err());
        assert!(unique_non_clobbering_path(&dir, "/tmp/evil").is_err());
        assert!(unique_non_clobbering_path(&dir, "sub\\evil.sh").is_err());

        let first = unique_non_clobbering_path(&dir, "nginx.conf").unwrap();
        assert_eq!(first, dir.join("nginx.conf"));
        std::fs::write(&first, b"orig").unwrap();

        let second = unique_non_clobbering_path(&dir, "nginx.conf").unwrap();
        assert_eq!(second, dir.join("nginx (1).conf"));
        assert_eq!(std::fs::read(&first).unwrap(), b"orig");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zmodem_streaming_sender_receiver_loopback_handles_fragmented_binary() {
        let dir = std::env::temp_dir().join(format!(
            "atelier-zmodem-loop-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_file = src_dir.join("payload_测试.bin");
        let mut payload = Vec::new();
        for b in 0u8..=255u8 {
            payload.push(b);
        }
        payload.extend_from_slice(b"hello@\r\x18\x11\x13\x7f\xffend");
        std::fs::write(&src_file, &payload).unwrap();

        let mut sender = ZmodemSession::new_sender(&src_dir);
        let mut receiver = ZmodemSession::new_receiver(&dst_dir);

        let mut tx_to_rx = sender.start_send_file(&src_file).unwrap();
        let mut rx_to_tx = Vec::new();
        let mut saved_files = Vec::new();

        for _ in 0..32 {
            if !tx_to_rx.is_empty() {
                let to_feed = std::mem::take(&mut tx_to_rx);
                // Fragment into awkward 7-byte slices to stress incremental parsing.
                for chunk in to_feed.chunks(7) {
                    let step = receiver.feed_receive_stream(chunk).unwrap();
                    rx_to_tx.extend_from_slice(&step.reply_bytes);
                    saved_files.extend(step.saved_files);
                }
            }
            if !rx_to_tx.is_empty() {
                let to_feed = std::mem::take(&mut rx_to_tx);
                for chunk in to_feed.chunks(7) {
                    let step = sender.feed_send_stream(chunk).unwrap();
                    tx_to_rx.extend_from_slice(&step.reply_bytes);
                }
            }
            if receiver.state() == ZmodemState::Completed
                && sender.state() == ZmodemState::Completed
            {
                break;
            }
        }

        assert_eq!(receiver.state(), ZmodemState::Completed);
        assert_eq!(sender.state(), ZmodemState::Completed);
        assert_eq!(saved_files.len(), 1);
        assert_eq!(std::fs::read(&saved_files[0]).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_pty_always_sets_xterm_256color_and_invokes_wake() {
        let (prog, args, cmd): (&str, &[&str], &str) = if cfg!(windows) {
            (
                "cmd.exe",
                &[],
                "echo TERM=%TERM% COLORTERM=%COLORTERM%\r\n",
            )
        } else {
            (
                "/bin/sh",
                &[],
                "printf 'TERM=%s COLORTERM=%s\\n' \"$TERM\" \"$COLORTERM\"\r\n",
            )
        };
        let wakes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wakes_cb = wakes.clone();
        let sess = LocalTerminalSession::spawn_command_with_wake(
            prog,
            args,
            "Env PTY",
            80,
            16,
            Some(std::sync::Arc::new(move || {
                wakes_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            })),
        )
        .unwrap();
        sess.write_input(cmd).unwrap();
        let mut found = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let snap = sess.snapshot();
            if snap
                .lines
                .iter()
                .any(|l| l.contains("TERM=xterm-256color COLORTERM=truecolor"))
            {
                found = true;
                break;
            }
        }
        sess.kill();
        assert!(
            found,
            "expected TERM=xterm-256color and COLORTERM=truecolor in local PTY"
        );
        assert!(
            wakes.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "expected on_output wake callback to fire on PTY output"
        );
    }

    #[test]
    fn terminal_emulator_handles_zle_ls_redraw_modes_dsr_and_styled_cursor() {
        let mut emu = TerminalEmulator::new(80, 10);
        // Simulate Powerline prompt + DECCKM (`?1h`) + Bracketed Paste (`?2004h`).
        emu.feed_bytes(
            b"\x1b[44m\x1b[30m rust/atelier \x1b[49m\x1b[39m \x1b[?1h\x1b[?2004h",
        );
        // Type 'l' with zsh-syntax-highlighting (green 'l') + zsh-autosuggestions (gray 's').
        emu.feed_bytes(b"l\x08\x1b[32ml\x1b[39m\x08\x1b[32ml\x1b[39m\x1b[90ms\x1b[39m\x08");

        let snap_after_l = emu.snapshot();
        assert!(snap_after_l.app_cursor);
        assert!(snap_after_l.bracketed_paste);
        assert!(snap_after_l.show_cursor);
        let cur_line = &snap_after_l.lines[snap_after_l.cursor_row];
        assert_eq!(cur_line, " rust/atelier  ls");
        let (bs, be) = (
            snap_after_l.cursor_byte_start.unwrap(),
            snap_after_l.cursor_byte_end.unwrap(),
        );
        assert_eq!(&cur_line[bs..be], "s");
        let spans = &snap_after_l.styled_lines[snap_after_l.cursor_row];
        assert!(spans.iter().any(|s| {
            s.text == " rust/atelier " && s.fg == TermColor::Black && s.bg == TermColor::Blue
        }));
        assert!(spans.iter().any(|s| s.text == "l" && s.fg == TermColor::Green));
        assert!(spans.iter().any(|s| s.text == "s" && s.fg == TermColor::BrightBlack));

        // Type 's': redraws cleanly as "ls" (NEVER "llsls"!).
        emu.feed_bytes(b"\x08\x1b[32ml\x1b[32ms\x1b[39m");
        let snap_after_s = emu.snapshot();
        assert_eq!(
            snap_after_s.lines[snap_after_s.cursor_row],
            " rust/atelier  ls"
        );
        assert_eq!(snap_after_s.cursor_byte_start, None);
        assert_eq!(snap_after_s.cursor_pad_spaces, 0);

        // DSR cursor position query (`ESC[6n`) must return actual 1-based row;col via drain_pty_writes.
        emu.feed_bytes(b"\x1b[3;5H\x1b[6n\x1b[?25l");
        let replies = emu.drain_pty_writes();
        assert_eq!(replies, vec!["\x1b[3;5R".to_string()]);
        assert!(emu.drain_pty_writes().is_empty());
        assert!(!emu.snapshot().show_cursor);
    }

    #[test]
    fn ssh_asset_project_id_backward_compat_and_roundtrip() {
        // Legacy TOML without `project_id` must deserialize cleanly with `None`.
        let legacy = r#"
[[hosts]]
id = "h_legacy"
name = "legacy-box"
hostname = "10.0.0.5"
"#;
        let parsed: SshAssetStore = toml::from_str(legacy).expect("legacy ssh toml");
        assert_eq!(parsed.hosts.len(), 1);
        assert_eq!(parsed.hosts[0].project_id, None);

        // Starter assets carry project IDs and survive TOML save/reload.
        let starter = SshAssetStore::starter_assets();
        assert_eq!(starter.hosts[0].project_id.as_deref(), Some("trade-core"));
        assert_eq!(starter.hosts[2].project_id.as_deref(), Some("atelier"));

        let dir = std::env::temp_dir().join(format!(
            "atelier-ssh-proj-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("ssh_assets.toml");
        starter.save(&path).expect("save ssh assets");
        let reloaded = SshAssetStore::load_or_starter(&path).expect("reload ssh assets");
        assert_eq!(reloaded.hosts[0].project_id.as_deref(), Some("trade-core"));
        assert_eq!(reloaded.hosts[2].project_id.as_deref(), Some("atelier"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
