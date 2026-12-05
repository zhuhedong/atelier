//! `atelier-host-core` — Shared microkernel Host engine driving `atelier-desktop`
//! (and the Phase 0 PoCs `poc-cpui` / `poc-gpui`).

pub mod devtools;
pub mod engine;
pub mod metrics;
pub mod platform;
pub mod search;

pub use engine::{HostEngine, HostMetricsSnapshot, IpcConnectionMode, ShmFrameSnapshot, WorkspaceTab};
pub use metrics::current_process_rss_mb;
pub use platform::{
    AppPaths, HostConfig, NetworkProfile, ProjectInfo, TaskCenter, TaskRecord, TaskStatus,
    WorkspacePreset,
};
pub use search::{SearchHit, Stage1SearchIndex};
