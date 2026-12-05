//! Host Sidecar entry: `db_manifest()` and `run_db_sidecar()`. Plan §3.2.8.
//!
//! Skeleton: handshake, `Register`, `HeartbeatAck` and `Shutdown` only.

use anyhow::Result;
use atelier_ipc::{IpcFrame, LocalIpcReader, LocalIpcWriter};
use atelier_protocol::{
    ChannelKind, HOST_API_MAJOR, HOST_API_MINOR, HostToModule, ModuleManifest, ModuleToHost,
    PermissionScope, capabilities,
};

pub fn db_manifest() -> ModuleManifest {
    ModuleManifest {
        id: "mod-db".into(),
        name: "数据库工作台 (Database)".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        description: "动态 drv-* 驱动 / 生产防呆护栏 / 结构与数据比对 / AI SQL 脱敏 / 只读 MCP"
            .into(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::GRAPH_SURFACE,
        permissions: vec![PermissionScope::VaultDb, PermissionScope::RemoteAi],
    }
}

/// Runs the `mod-db` Sidecar RPC loop over `atelier-ipc`.
pub async fn run_db_sidecar(
    mut reader: LocalIpcReader,
    mut writer: LocalIpcWriter,
    expected_token: String,
) -> Result<()> {
    let first = reader.recv().await?;
    let hs: HostToModule = first.decode_payload()?;
    match hs {
        HostToModule::Handshake { session_token, .. } if session_token == expected_token => {}
        _ => anyhow::bail!("invalid handshake for mod-db"),
    }

    writer
        .send(&IpcFrame::control(&ModuleToHost::Register {
            session_token: expected_token,
            manifest: db_manifest(),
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
    use atelier_ipc::{
        LocalIpcClient, LocalIpcServer, generate_endpoint_name, generate_session_token,
    };

    #[tokio::test]
    async fn sidecar_handshake_register_heartbeat_shutdown() {
        let endpoint = generate_endpoint_name("atelier-db");
        let server = LocalIpcServer::bind(endpoint.clone()).expect("bind");
        let token = generate_session_token();

        let module_token = token.clone();
        let module = tokio::spawn(async move {
            let stream = LocalIpcClient::connect(&endpoint).await.expect("connect");
            let (reader, writer) = stream.into_split();
            run_db_sidecar(reader, writer, module_token).await
        });

        let mut conn = server.accept().await.expect("accept");
        conn.send(
            &IpcFrame::control(&HostToModule::Handshake {
                session_token: token.clone(),
                host_api_major: HOST_API_MAJOR,
                host_api_minor: HOST_API_MINOR,
                capabilities: capabilities::ALL_V1,
                data_dir: std::env::temp_dir().to_string_lossy().into_owned(),
                locale: "zh-CN".into(),
            })
            .unwrap(),
        )
        .await
        .unwrap();

        match conn
            .recv()
            .await
            .unwrap()
            .decode_payload::<ModuleToHost>()
            .unwrap()
        {
            ModuleToHost::Register {
                session_token,
                manifest,
            } => {
                assert_eq!(session_token, token);
                assert_eq!(manifest, db_manifest());
            }
            other => panic!("unexpected {other:?}"),
        }

        conn.send(
            &IpcFrame::control(&HostToModule::Heartbeat {
                seq: 7,
                sent_at_us: 42,
            })
            .unwrap(),
        )
        .await
        .unwrap();
        match conn
            .recv()
            .await
            .unwrap()
            .decode_payload::<ModuleToHost>()
            .unwrap()
        {
            ModuleToHost::HeartbeatAck {
                seq,
                echo_sent_at_us,
            } => {
                assert_eq!((seq, echo_sent_at_us), (7, 42));
            }
            other => panic!("unexpected {other:?}"),
        }

        conn.send(&IpcFrame::control(&HostToModule::Shutdown).unwrap())
            .await
            .unwrap();
        module.await.unwrap().unwrap();
    }
}
