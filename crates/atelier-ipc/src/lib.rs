//! RFC-01: Cross-platform local IPC (`atelier-ipc`), Shared Memory double-buffered
//! framebuffer (`ShmFrameBuffer`), OS orphan-process guard (Windows Job Object /
//! macOS parent-death stdin pipe), and development-mode `InProcessTransport`.

pub mod framing;
pub mod process_guard;
pub mod shm;
pub mod transport;

pub use framing::{IpcFrame, MAX_FRAME_PAYLOAD, read_frame, write_frame};
pub use process_guard::SidecarProcessGuard;
pub use shm::{ShmFrameBuffer, ShmHeader};
pub use transport::{
    ENV_IPC_ENDPOINT, ENV_SESSION_TOKEN, InProcessChannel, LocalIpcClient, LocalIpcReader,
    LocalIpcServer, LocalIpcStream, LocalIpcWriter, generate_endpoint_name,
    generate_session_token, in_process_pair,
};
