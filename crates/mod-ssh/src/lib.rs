pub mod assets;
pub mod bastion;
pub mod broadcast;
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
    TransferQueue, TransferState, TransferTask, ZmodemTrigger, detect_zmodem_header,
};
pub use ssh_client::{
    ActiveTunnelInfo, LiveSshSession, SshAuthSecret, TunnelBroker, build_russh_config,
    public_key_fingerprint_sha256,
};
pub use terminal_emu::{LocalTerminalSession, TerminalEmulator, TerminalSnapshot};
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
            project_id: Some(h.group.clone()),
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
        assert_eq!(parsed[0].gateway_id.as_deref(), Some("bastion-hz"));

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
}
