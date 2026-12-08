//! `atelier-host-core` — Shared microkernel Host engine driving `atelier-desktop`
//! (and the Phase 0 PoCs `poc-cpui` / `poc-gpui`).

pub mod devtools;
pub mod engine;
pub mod http_probe;
pub mod metrics;
pub mod platform;
pub mod search;

pub use engine::{
    EngineMode, HostEngine, HostMetricsSnapshot, IpcConnectionMode, ManagedModuleStatus,
    ShmFrameSnapshot, WorkspaceTab,
};
pub use http_probe::{
    HttpProbeRequest, HttpProbeResponse, format_curl_command, format_curl_command_with_redaction,
    is_sensitive_header, redact_header_value, send_http_probe,
};
pub use metrics::{current_process_rss_mb, process_rss_mb};
pub use platform::{
    AiRoleRouting, AppPaths, HostConfig, McpSettings, NetworkProfile, ProjectInfo, SyncProfile,
    TaskCenter, TaskRecord, TaskStatus, WindowLayoutState, WorkspacePreset, parse_project_tags,
    project_matches, suggest_project_id, validate_project_id,
};
pub use search::{SearchHit, Stage1SearchIndex};
