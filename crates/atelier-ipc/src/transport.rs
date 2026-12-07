use crate::framing::{FramingError, IpcFrame, read_frame, write_frame};
use anyhow::{Context, Result};
use interprocess::local_socket::{
    ListenerOptions, Name,
    tokio::{Listener, Stream, prelude::*},
};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const ENV_IPC_ENDPOINT: &str = "ATELIER_IPC_ENDPOINT";
pub const ENV_SESSION_TOKEN: &str = "ATELIER_SESSION_TOKEN";

/// Generates a 256-bit hex session token for handshake authentication.
pub fn generate_session_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Generates a unique platform-appropriate local socket endpoint identifier.
/// - Windows: Named Pipe namespace name (e.g. `atelier-ipc-<uuid>`)
/// - macOS/Unix: Temporary Unix Domain Socket path (e.g. `/tmp/atelier-ipc-<uuid>.sock`)
pub fn generate_endpoint_name(prefix: &str) -> String {
    let id = Uuid::new_v4().simple();
    #[cfg(windows)]
    {
        format!("{prefix}-{id}")
    }
    #[cfg(not(windows))]
    {
        let mut p = std::env::temp_dir();
        p.push(format!("{prefix}-{id}.sock"));
        p.to_string_lossy().into_owned()
    }
}

fn to_socket_name(endpoint: &str) -> Result<Name<'static>> {
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        endpoint
            .to_owned()
            .to_ns_name::<GenericNamespaced>()
            .with_context(|| format!("invalid Windows named pipe name: {endpoint}"))
    }
    #[cfg(not(windows))]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        std::path::PathBuf::from(endpoint)
            .to_fs_name::<GenericFilePath>()
            .with_context(|| format!("invalid Unix socket path: {endpoint}"))
    }
}

/// Host-side cross-platform local IPC server (Named Pipe on Windows, UDS on macOS/Linux).
pub struct LocalIpcServer {
    endpoint: String,
    listener: Listener,
}

impl LocalIpcServer {
    pub fn bind(endpoint: impl Into<String>) -> Result<Self> {
        let endpoint = endpoint.into();
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(&endpoint);
        }
        let name = to_socket_name(&endpoint)?;
        let listener = ListenerOptions::new()
            .name(name)
            .create_tokio()
            .with_context(|| format!("bind local IPC endpoint: {endpoint}"))?;
        Ok(Self { endpoint, listener })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn accept(&self) -> Result<LocalIpcStream> {
        let stream = self.listener.accept().await?;
        Ok(LocalIpcStream {
            inner: Arc::new(stream),
        })
    }
}

impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

/// Sidecar-side cross-platform local IPC client.
pub struct LocalIpcClient;

impl LocalIpcClient {
    pub async fn connect(endpoint: &str) -> Result<LocalIpcStream> {
        let name = to_socket_name(endpoint)?;
        let stream = Stream::connect(name)
            .await
            .with_context(|| format!("connect local IPC endpoint: {endpoint}"))?;
        Ok(LocalIpcStream {
            inner: Arc::new(stream),
        })
    }
}

/// Bidirectional framed local IPC stream with independent read/write handles backed by `Arc<Stream>`.
pub struct LocalIpcStream {
    inner: Arc<Stream>,
}

impl LocalIpcStream {
    pub fn into_split(self) -> (LocalIpcReader, LocalIpcWriter) {
        (
            LocalIpcReader {
                inner: self.inner.clone(),
            },
            LocalIpcWriter { inner: self.inner },
        )
    }

    pub async fn send(&mut self, frame: &IpcFrame) -> Result<(), FramingError> {
        let mut s = &*self.inner;
        write_frame(&mut s, frame).await
    }

    pub async fn recv(&mut self) -> Result<IpcFrame, FramingError> {
        let mut s = &*self.inner;
        read_frame(&mut s).await
    }
}

pub struct LocalIpcReader {
    inner: Arc<Stream>,
}

impl LocalIpcReader {
    pub async fn recv(&mut self) -> Result<IpcFrame, FramingError> {
        let mut s = &*self.inner;
        read_frame(&mut s).await
    }
}

pub struct LocalIpcWriter {
    inner: Arc<Stream>,
}

impl LocalIpcWriter {
    pub async fn send(&mut self, frame: &IpcFrame) -> Result<(), FramingError> {
        let mut s = &*self.inner;
        write_frame(&mut s, frame).await
    }
}

/// Development-mode in-process duplex channel matching the exact `IpcFrame` contract.
pub struct InProcessChannel {
    pub tx: mpsc::Sender<IpcFrame>,
    pub rx: mpsc::Receiver<IpcFrame>,
}

pub fn in_process_pair(capacity: usize) -> (InProcessChannel, InProcessChannel) {
    let (a_tx, b_rx) = mpsc::channel(capacity);
    let (b_tx, a_rx) = mpsc::channel(capacity);
    (
        InProcessChannel { tx: a_tx, rx: a_rx },
        InProcessChannel { tx: b_tx, rx: b_rx },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shm::ShmFrameBuffer;
    use atelier_protocol::{HostToModule, ModuleManifest, ModuleToHost};

    #[tokio::test]
    async fn local_ipc_round_trip_with_session_token() {
        let endpoint = generate_endpoint_name("atelier-test");
        let token = generate_session_token();
        let server = LocalIpcServer::bind(endpoint.clone()).expect("bind server");

        let client_ep = endpoint.clone();
        let client_tok = token.clone();
        let client_task = tokio::spawn(async move {
            let mut client = LocalIpcClient::connect(&client_ep).await.expect("connect");
            let hello = client.recv().await.expect("recv handshake");
            let msg: HostToModule = hello.decode_payload().expect("decode handshake");
            match msg {
                HostToModule::Handshake { session_token, .. } => {
                    assert_eq!(session_token, client_tok);
                }
                other => panic!("unexpected msg: {other:?}"),
            }
            let reg = IpcFrame::control(&ModuleToHost::Register {
                session_token: client_tok,
                manifest: ModuleManifest {
                    id: "mod-test".into(),
                    name: "Test".into(),
                    version: "0.1.0".into(),
                    description: "test".into(),
                    host_api_major: 1,
                    host_api_minor: 0,
                    capabilities: 0,
                    permissions: vec![],
                },
            })
            .unwrap();
            client.send(&reg).await.expect("send register");
        });

        let mut conn = server.accept().await.expect("accept");
        let hs = IpcFrame::control(&HostToModule::Handshake {
            session_token: token.clone(),
            host_api_major: 1,
            host_api_minor: 0,
            capabilities: atelier_protocol::capabilities::ALL_V1,
            data_dir: ".".into(),
            locale: "zh-CN".into(),
        })
        .unwrap();
        conn.send(&hs).await.expect("send handshake");

        let reg_frame = conn.recv().await.expect("recv register");
        let reg_msg: ModuleToHost = reg_frame.decode_payload().expect("decode register");
        match reg_msg {
            ModuleToHost::Register {
                session_token,
                manifest,
            } => {
                assert_eq!(session_token, token);
                assert_eq!(manifest.id, "mod-test");
            }
            other => panic!("unexpected: {other:?}"),
        }
        client_task.await.unwrap();
    }

    #[test]
    fn shm_double_buffer_atomic_flip_and_read() {
        let mut path = std::env::temp_dir();
        path.push(format!("atelier-shm-test-{}.shm", Uuid::new_v4().simple()));
        let mut writer = ShmFrameBuffer::create(&path, 64, 32).expect("create shm");
        let reader = ShmFrameBuffer::open(&path).expect("open shm");

        let seq1 = writer.write_frame(|buf, w, h| {
            assert_eq!((w, h), (64, 32));
            for px in buf.as_chunks_mut::<4>().0 {
                px.copy_from_slice(&[10, 20, 30, 255]);
            }
        });
        assert_eq!(seq1, 1);

        let mut out = Vec::new();
        assert_eq!(reader.read_latest_rgba(0, &mut out), Some(1));
        assert_eq!(out.len(), 64 * 32 * 4);
        assert_eq!(&out[0..4], &[10, 20, 30, 255]);
        assert_eq!(reader.read_latest_rgba(1, &mut out), None);

        let seq2 = writer.write_frame(|buf, _, _| {
            for px in buf.as_chunks_mut::<4>().0 {
                px.copy_from_slice(&[99, 88, 77, 255]);
            }
        });
        assert_eq!(seq2, 2);
        assert_eq!(reader.read_latest_rgba(1, &mut out), Some(2));
        assert_eq!(&out[0..4], &[99, 88, 77, 255]);
    }
}
