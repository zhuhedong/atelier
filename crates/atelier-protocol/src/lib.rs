//! RFC-01: Atelier microkernel protocol definitions (`atelier-protocol`).
//!
//! Defines versioned Host <-> Sidecar RPC messages (encoded via named-field MessagePack),
//! the 8-byte multiplexed binary frame header, the 18-primitive `SchemaUI` dialect,
//! Tier-2 high-frequency Surface channels, and cross-module catalog/action contracts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Current Host API major version (incompatible changes bump major).
pub const HOST_API_MAJOR: u16 = 1;
/// Current Host API minor version (additive capabilities bump minor).
pub const HOST_API_MINOR: u16 = 0;

/// Bitflags for optional Host/Module capability negotiation during Handshake.
pub mod capabilities {
    pub const EDITOR_HIGHLIGHTS: u64 = 1 << 0;
    pub const TERMINAL_HIGHLIGHT_RULES: u64 = 1 << 1;
    pub const TERMINAL_BROADCAST: u64 = 1 << 2;
    pub const SHM_FRAMEBUFFER: u64 = 1 << 3;
    pub const GRAPH_SURFACE: u64 = 1 << 4;

    pub const ALL_V1: u64 = EDITOR_HIGHLIGHTS
        | TERMINAL_HIGHLIGHT_RULES
        | TERMINAL_BROADCAST
        | SHM_FRAMEBUFFER
        | GRAPH_SURFACE;
}

/// Frame flag bits in the 8-byte multiplexed IPC header.
pub mod frame_flags {
    pub const NONE: u8 = 0;
    /// High-priority control/interrupt frame (e.g. Ctrl+C, CancelQuery, Heartbeat).
    pub const HIGH_PRIORITY: u8 = 1 << 0;
    /// Reserved for optional zstd compression on large control payloads.
    pub const COMPRESSED: u8 = 1 << 1;
}

/// Logical channel multiplexed over a single local IPC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChannelKind {
    /// Named-field MessagePack RPC control messages (`HostToModule` / `ModuleToHost`).
    Control = 0x01,
    /// Raw binary stream bytes (e.g. SSH/PTY bytes with credit-based flow control).
    BinaryStream = 0x02,
    /// Compact 32-byte Shared Memory framebuffer dirty-rect ready signals.
    FrameSignal = 0x03,
}

impl TryFrom<u8> for ChannelKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::BinaryStream),
            0x03 => Ok(Self::FrameSignal),
            other => Err(ProtocolError::UnknownChannel(other)),
        }
    }
}

/// Fixed 8-byte multiplexed IPC frame header:
/// `[payload_len: u32 LE][flags: u8][channel: u8][stream_id: u16 LE]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub payload_len: u32,
    pub flags: u8,
    pub channel: ChannelKind,
    pub stream_id: u16,
}

impl FrameHeader {
    pub const SIZE: usize = 8;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..4].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[4] = self.flags;
        buf[5] = self.channel as u8;
        buf[6..8].copy_from_slice(&self.stream_id.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; Self::SIZE]) -> Result<Self, ProtocolError> {
        let payload_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let flags = buf[4];
        let channel = ChannelKind::try_from(buf[5])?;
        let stream_id = u16::from_le_bytes([buf[6], buf[7]]);
        Ok(Self {
            payload_len,
            flags,
            channel,
            stream_id,
        })
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unknown IPC channel kind: 0x{0:02x}")]
    UnknownChannel(u8),
    #[error("messagepack encode error: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("messagepack decode error: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
}

/// Serialize a control message using named-field MessagePack so newer/older peers
/// can safely add optional fields without breaking binary compatibility.
pub fn encode_control<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    Ok(rmp_serde::to_vec_named(msg)?)
}

/// Deserialize a named-field MessagePack control message.
pub fn decode_control<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, ProtocolError> {
    Ok(rmp_serde::from_slice(bytes)?)
}

/// Stable identifier for a logical mounted view (tab or pop-out window).
pub type ViewId = String;
/// Stable identifier for a `SchemaUI` node.
pub type NodeId = String;

/// Environment severity level shared across all modules (RFC-06 taxonomy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentLevel {
    #[default]
    Dev,
    Staging,
    Prod,
}

impl EnvironmentLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dev => "DEV",
            Self::Staging => "STAGING",
            Self::Prod => "PROD",
        }
    }
}

/// Semantic category for Stage-1 unified launcher search items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogKind {
    App,
    Knowledge,
    Runbook,
    SshHost,
    Database,
    RdpHost,
    Command,
}

impl CatalogKind {
    pub fn badge(self) -> &'static str {
        match self {
            Self::App => "APP",
            Self::Knowledge => "NOTE",
            Self::Runbook => "RUNBOOK",
            Self::SshHost => "SSH",
            Self::Database => "DB",
            Self::RdpHost => "RDP",
            Self::Command => "CMD",
        }
    }

    pub fn prefix_char(self) -> Option<char> {
        match self {
            Self::Knowledge | Self::Runbook => Some('/'),
            Self::SshHost | Self::RdpHost => Some('@'),
            Self::Database => Some('#'),
            Self::Command => Some('>'),
            Self::App => None,
        }
    }
}

/// Lightweight entry cached in Host Stage-1 search index for <10ms zero-IPC search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSearchEntry {
    pub id: String,
    pub module_id: String,
    pub kind: CatalogKind,
    pub title: String,
    pub subtitle: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub env: EnvironmentLevel,
    #[serde(default)]
    pub action_route: String,
}

/// Permission scopes requested by a Sidecar module during registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionScope {
    VaultSsh,
    VaultDb,
    VaultRdp,
    RemoteAi,
    NetworkOutbound,
    KnowledgeDir,
    LocalShm,
}

/// Module self-description returned after Handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub host_api_major: u16,
    pub host_api_minor: u16,
    #[serde(default)]
    pub capabilities: u64,
    #[serde(default)]
    pub permissions: Vec<PermissionScope>,
}

/// Dirty rectangle coordinates (logical/pixel space) for Shared Memory RDP frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Compact signal notifying Host that a new frame has been published to Shared Memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameReadySignal {
    pub surface_id: String,
    pub frame_seq: u64,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub dirty_rects: Vec<DirtyRect>,
}

/// Cross-module dispatch actions routed via Host Action Broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkbenchAction {
    OpenApp {
        module_id: String,
        route: String,
    },
    PopoutView {
        view_id: ViewId,
        title: String,
    },
    RunInSsh {
        host_id: String,
        command: String,
        auto_execute: bool,
    },
    OpenInDb {
        connection_id: String,
        sql: String,
    },
    OpenKnowledgeDoc {
        doc_id: String,
        line: Option<u32>,
    },
}

/// Semantic tone tokens for `SchemaUI` (no raw pixel CSS over IPC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    #[default]
    Default,
    Primary,
    Muted,
    Success,
    Warning,
    Danger,
}

/// Tier-2 high-frequency Host-managed native surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SurfaceKind {
    Editor {
        language: String,
        read_only: bool,
    },
    Terminal {
        stream_id: u16,
        cols: u16,
        rows: u16,
    },
    DataGrid {
        query_id: String,
        total_rows: u64,
        columns: Vec<String>,
        editable: bool,
    },
    CanvasFrame {
        shm_path: String,
        width: u32,
        height: u32,
    },
    Graph,
}

/// Minimal semantic `SchemaUI` node (RFC-01 Tier-1 primitives).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiNode {
    pub id: NodeId,
    pub kind: UiNodeKind,
    #[serde(default)]
    pub children: Vec<UiNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "widget", rename_all = "snake_case")]
pub enum UiNodeKind {
    Split { horizontal: bool, ratio: f32 },
    Stack { horizontal: bool, gap: u16 },
    Tabs { active: String, items: Vec<(String, String)> },
    ScrollArea,
    Panel { title: String },
    Tree { selected: Option<String> },
    List { total_items: usize },
    Text { content: String, tone: Tone },
    Badge { label: String, tone: Tone },
    MarkdownBlock { markdown: String },
    KeyValue { pairs: Vec<(String, String)> },
    Button { label: String, tone: Tone, disabled: bool },
    TextInput { value: String, placeholder: String },
    Select { selected: String, options: Vec<(String, String)> },
    Toggle { checked: bool, label: String },
    Toolbar,
    Form { submit_label: String },
    Dialog { title: String, message: String, danger: bool },
    SurfaceSlot { surface_id: String, surface: SurfaceKind },
}

/// Incremental UI tree patch operations sent from Sidecar -> Host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UiPatchOp {
    ReplaceRoot { root: UiNode },
    ReplaceNode { target: NodeId, node: UiNode },
    UpdateProps { target: NodeId, props: BTreeMap<String, serde_json::Value> },
    UpdateChildren { target: NodeId, ops: Vec<ChildDiffOp> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "diff", rename_all = "snake_case")]
pub enum ChildDiffOp {
    Append { nodes: Vec<UiNode> },
    Insert { index: usize, node: UiNode },
    Remove { node_id: NodeId },
    Clear,
}

/// Tier-1 UI interaction events sent Host -> Sidecar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum UiEventKind {
    Click,
    Select { value: String },
    Expand { node_id: String },
    InputChange { value: String },
    FormSubmit { values: BTreeMap<String, String> },
}

/// Tier-2 high-frequency Surface inputs sent Host -> Sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "input", rename_all = "snake_case")]
pub enum SurfaceInputKind {
    /// Return flow-control credit bytes to Sidecar PTY producer.
    PtyCredit { stream_id: u16, bytes: u32 },
    /// Terminal viewport resize.
    PtyResize { stream_id: u16, cols: u16, rows: u16 },
    /// Request a virtual window slice of rows from a large DB result set.
    DataGridFetchWindow {
        req_id: u64,
        query_id: String,
        offset: u64,
        limit: u32,
    },
    /// Toggle paused state on demo/RDP framebuffer stream.
    CanvasSetPaused { paused: bool },
}

/// Tier-2 high-frequency Surface updates sent Sidecar -> Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "update", rename_all = "snake_case")]
pub enum SurfaceUpdateKind {
    /// Virtualized DB table window response.
    DataGridRows {
        req_id: u64,
        query_id: String,
        offset: u64,
        total_rows: u64,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    /// Attach or resize a Shared Memory framebuffer backing store.
    CanvasAttach {
        shm_path: String,
        width: u32,
        height: u32,
    },
}

/// Top-level RPC messages sent from Host -> Sidecar on `ChannelKind::Control`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum HostToModule {
    Handshake {
        session_token: String,
        host_api_major: u16,
        host_api_minor: u16,
        capabilities: u64,
        data_dir: String,
        locale: String,
    },
    Heartbeat {
        seq: u64,
        sent_at_us: u64,
    },
    OpenView {
        view_id: ViewId,
        route: String,
        #[serde(default)]
        params: serde_json::Value,
    },
    CloseView {
        view_id: ViewId,
    },
    UiEvent {
        view_id: ViewId,
        node_id: NodeId,
        event: UiEventKind,
    },
    SurfaceInput {
        view_id: ViewId,
        surface_id: String,
        input: SurfaceInputKind,
    },
    SearchQuery {
        req_id: u64,
        query: String,
        limit: usize,
    },
    InvokeAction {
        req_id: u64,
        action: WorkbenchAction,
    },
    Shutdown,
}

/// Top-level RPC messages sent from Sidecar -> Host on `ChannelKind::Control`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ModuleToHost {
    Register {
        session_token: String,
        manifest: ModuleManifest,
    },
    HeartbeatAck {
        seq: u64,
        echo_sent_at_us: u64,
    },
    UpsertSearchCatalog {
        items: Vec<CatalogSearchEntry>,
        #[serde(default)]
        removed_ids: Vec<String>,
    },
    UiPatch {
        view_id: ViewId,
        ops: Vec<UiPatchOp>,
    },
    SurfaceUpdate {
        view_id: ViewId,
        surface_id: String,
        update: SurfaceUpdateKind,
    },
    SearchResults {
        req_id: u64,
        items: Vec<CatalogSearchEntry>,
    },
    LogLine {
        level: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_round_trip() {
        let header = FrameHeader {
            payload_len: 123_456,
            flags: frame_flags::HIGH_PRIORITY,
            channel: ChannelKind::BinaryStream,
            stream_id: 42,
        };
        let bytes = header.encode();
        let decoded = FrameHeader::decode(&bytes).expect("decode header");
        assert_eq!(header, decoded);
    }

    #[test]
    fn frame_header_rejects_unknown_channel() {
        let bad = [1, 0, 0, 0, 0, 0xFF, 0, 0];
        assert!(FrameHeader::decode(&bad).is_err());
    }

    #[test]
    fn control_message_named_msgpack_round_trip() {
        let msg = ModuleToHost::UpsertSearchCatalog {
            items: vec![CatalogSearchEntry {
                id: "ssh_1".into(),
                module_id: "mod-demo".into(),
                kind: CatalogKind::SshHost,
                title: "prod-trade-01 (4A UGate)".into(),
                subtitle: "10.20.30.41 · production/ugate-hz".into(),
                tags: vec!["prod".into(), "nginx".into()],
                project_id: Some("trade-core".into()),
                env: EnvironmentLevel::Prod,
                action_route: "ssh/host/ssh_1".into(),
            }],
            removed_ids: vec![],
        };
        let encoded = encode_control(&msg).expect("encode");
        let decoded: ModuleToHost = decode_control(&encoded).expect("decode");
        assert_eq!(msg, decoded);
    }

    #[test]
    fn named_msgpack_is_forward_compatible_with_extra_fields() {
        #[derive(Serialize)]
        struct FutureEntry {
            id: String,
            module_id: String,
            kind: CatalogKind,
            title: String,
            subtitle: String,
            future_experimental_score: f64,
        }

        let future = FutureEntry {
            id: "k1".into(),
            module_id: "mod-knowledge".into(),
            kind: CatalogKind::Knowledge,
            title: "未来字段兼容测试".into(),
            subtitle: "notes/test.md".into(),
            future_experimental_score: 0.99,
        };
        let encoded = encode_control(&future).expect("encode future");
        let decoded: CatalogSearchEntry = decode_control(&encoded).expect("forward decode");
        assert_eq!(decoded.id, "k1");
        assert_eq!(decoded.title, "未来字段兼容测试");
        assert!(decoded.tags.is_empty());
    }
}
