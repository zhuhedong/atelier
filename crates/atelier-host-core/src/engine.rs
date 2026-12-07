//! Background Tokio microkernel host runtime shared by `poc-cpui` and `poc-gpui`.
//!
//! Spawns `mod-demo` as a real isolated Sidecar child process over Named Pipe / UDS IPC
//! (with automatic fallback to an embedded local-IPC loopback if the `mod-demo` binary
//! has not been built adjacent to the PoC executable yet).

use crate::metrics::{FpsCounter, current_process_rss_mb, process_rss_mb};
use crate::search::{SearchHit, Stage1SearchIndex};
use atelier_ipc::{
    ENV_IPC_ENDPOINT, ENV_SESSION_TOKEN, IpcFrame, LocalIpcClient, LocalIpcServer, ShmFrameBuffer,
    SidecarProcessGuard, generate_endpoint_name, generate_session_token,
};
use atelier_protocol::{
    ChannelKind, FrameReadySignal, HOST_API_MAJOR, HOST_API_MINOR, HostToModule, ModuleManifest,
    ModuleToHost, SurfaceInputKind, SurfaceUpdateKind, capabilities,
};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, mpsc};

const PAGE_SIZE: u64 = 200;
const MAX_PTY_LINES: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceTab {
    Launcher,
    DataGrid,
    RdpCanvas,
    Terminal,
    ImeEditor,
}

impl WorkspaceTab {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Launcher, "启动台 (10k 搜索)"),
        (Self::DataGrid, "虚拟大表 (50k×20)"),
        (Self::RdpCanvas, "RDP 帧流 (30fps SHM)"),
        (Self::Terminal, "终端流控 (PTY)"),
        (Self::ImeEditor, "中文 IME & 编辑"),
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcConnectionMode {
    Connecting,
    RealSidecar { pid: u32 },
    EmbeddedLoopbackIpc,
    Disconnected(String),
}

impl IpcConnectionMode {
    pub fn label(&self) -> String {
        match self {
            Self::Connecting => "连接 Sidecar 中...".into(),
            Self::RealSidecar { pid } => format!("真实 Sidecar IPC (PID {pid})"),
            Self::EmbeddedLoopbackIpc => "同进程 Local-IPC 回环 (未找到独立 mod-demo)".into(),
            Self::Disconnected(err) => format!("已断开: {err}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    Connecting,
    ExternalSidecar,
    EmbeddedLoopback,
    Stopped,
}

impl EngineMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Connecting => "连接中",
            Self::ExternalSidecar => "独立 Sidecar 进程",
            Self::EmbeddedLoopback => "进程内 Local-IPC 回环",
            Self::Stopped => "已停止",
        }
    }
}

/// Live runtime status of a Sidecar module managed by [`HostEngine`],
/// exposed to the desktop Diagnostics screen for monitoring & lifecycle control.
#[derive(Debug, Clone, PartialEq)]
pub struct ManagedModuleStatus {
    pub id: String,
    pub mode_label: String,
    pub pid: Option<u32>,
    pub rss_mb: f64,
    pub alive: bool,
    pub idle_secs: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone)]
pub struct HostMetricsSnapshot {
    pub mode: IpcConnectionMode,
    pub manifest: Option<ModuleManifest>,
    pub catalog_count: usize,
    pub ipc_rtt_us: u64,
    pub shm_fps: f32,
    pub shm_frame_seq: u64,
    pub shm_dimensions: (u32, u32),
    pub canvas_paused: bool,
    pub pty_bytes_received: u64,
    pub pty_lines_count: usize,
    pub db_total_rows: u64,
    pub db_cached_pages: usize,
    pub host_rss_mb: f64,
    pub uptime_ms: u64,
}

#[derive(Clone)]
pub struct ShmFrameSnapshot {
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub rgba: Arc<[u8]>,
}

enum HostCommand {
    FetchDbPage(u64),
    SetCanvasPaused(bool),
    Shutdown,
}

struct SharedState {
    started_at: Instant,
    last_activity_at: Instant,
    mode: IpcConnectionMode,
    manifest: Option<ModuleManifest>,
    search_index: Stage1SearchIndex,
    ipc_rtt_us: u64,
    shm_fps: FpsCounter,
    latest_frame: Option<ShmFrameSnapshot>,
    canvas_paused: bool,
    pty_lines: VecDeque<String>,
    pty_partial: String,
    pty_bytes_received: u64,
    db_columns: Vec<String>,
    db_total_rows: u64,
    db_pages: HashMap<u64, Vec<Vec<String>>>,
    db_inflight: HashMap<u64, Instant>,
    last_search_us: u64,
}

impl SharedState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            last_activity_at: now,
            mode: IpcConnectionMode::Connecting,
            manifest: None,
            search_index: Stage1SearchIndex::default(),
            ipc_rtt_us: 0,
            shm_fps: FpsCounter::default(),
            latest_frame: None,
            canvas_paused: false,
            pty_lines: VecDeque::with_capacity(MAX_PTY_LINES),
            pty_partial: String::new(),
            pty_bytes_received: 0,
            db_columns: mod_demo::demo_db_columns(),
            db_total_rows: mod_demo::DEMO_DB_TOTAL_ROWS,
            db_pages: HashMap::new(),
            db_inflight: HashMap::new(),
            last_search_us: 0,
        }
    }
}

type WakeCallback = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

/// Thread-safe handle owned by `poc-cpui` or `poc-gpui`.
#[derive(Clone)]
pub struct HostEngine {
    state: Arc<RwLock<SharedState>>,
    cmd_tx: mpsc::UnboundedSender<HostCommand>,
    wake_cb: WakeCallback,
    started_shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

impl HostEngine {
    /// Starts the background Tokio microkernel runtime and connects to `mod-demo`.
    pub fn start() -> Self {
        let state = Arc::new(RwLock::new(SharedState::new()));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let wake_cb: WakeCallback = Arc::new(Mutex::new(None));
        let started_shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let bg_state = state.clone();
        let bg_wake = wake_cb.clone();
        let bg_shutdown_flag = started_shutdown.clone();
        let bg_shutdown_notify = shutdown_notify.clone();
        std::thread::Builder::new()
            .name("atelier-host-runtime".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("build atelier host tokio runtime");
                rt.block_on(run_host_loop(
                    bg_state,
                    cmd_rx,
                    bg_wake,
                    bg_shutdown_flag,
                    bg_shutdown_notify,
                ));
            })
            .expect("spawn atelier-host-runtime thread");

        let engine = Self {
            state,
            cmd_tx,
            wake_cb,
            started_shutdown,
            shutdown_notify,
        };
        // Pre-warm page 0 of the 50k virtual table
        engine.request_db_page(0);
        engine
    }

    /// Registers a UI wake callback (e.g. `cpui::Waker` or GPUI async notification).
    pub fn set_wake_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.wake_cb.lock() {
            *guard = Some(cb);
        }
    }

    pub fn metrics(&self) -> HostMetricsSnapshot {
        let s = self.state.read().expect("read state");
        let (shm_frame_seq, shm_dimensions) = s
            .latest_frame
            .as_ref()
            .map(|f| (f.seq, (f.width, f.height)))
            .unwrap_or((0, (mod_demo::DEMO_FRAME_WIDTH, mod_demo::DEMO_FRAME_HEIGHT)));
        HostMetricsSnapshot {
            mode: s.mode.clone(),
            manifest: s.manifest.clone(),
            catalog_count: s.search_index.len(),
            ipc_rtt_us: s.ipc_rtt_us,
            shm_fps: s.shm_fps.current(),
            shm_frame_seq,
            shm_dimensions,
            canvas_paused: s.canvas_paused,
            pty_bytes_received: s.pty_bytes_received,
            pty_lines_count: s.pty_lines.len(),
            db_total_rows: s.db_total_rows,
            db_cached_pages: s.db_pages.len(),
            host_rss_mb: current_process_rss_mb(),
            uptime_ms: s.started_at.elapsed().as_millis() as u64,
        }
    }

    pub fn query_catalog(&self, query: &str, limit: usize) -> (Vec<SearchHit>, Duration) {
        let (hits, dur) = {
            let s = self.state.read().expect("read state");
            s.search_index.query(query, limit)
        };
        if let Ok(mut s) = self.state.write() {
            s.last_search_us = dur.as_micros() as u64;
            s.last_activity_at = Instant::now();
        }
        (hits, dur)
    }

    pub fn db_columns(&self) -> Vec<String> {
        self.state.read().expect("read state").db_columns.clone()
    }

    pub fn db_total_rows(&self) -> u64 {
        self.state.read().expect("read state").db_total_rows
    }

    /// Returns a row from the 50,000-row virtual DB result set. If its 200-row page is not yet
    /// cached from `mod-demo`, triggers an async IPC `DataGridFetchWindow` and returns `None`
    /// while loading (UI shows placeholder until woken).
    pub fn get_db_row(&self, row_idx: u64) -> Option<Vec<String>> {
        let page_idx = row_idx / PAGE_SIZE;
        let offset_in_page = (row_idx % PAGE_SIZE) as usize;
        {
            let s = self.state.read().expect("read state");
            if let Some(page) = s.db_pages.get(&page_idx) {
                return page.get(offset_in_page).cloned();
            }
        }
        self.request_db_page(page_idx);
        // Prefetch next page smoothly when scrolling down
        if (page_idx + 1) * PAGE_SIZE < mod_demo::DEMO_DB_TOTAL_ROWS {
            self.request_db_page(page_idx + 1);
        }
        None
    }

    fn request_db_page(&self, page_idx: u64) {
        let should_send = {
            let mut s = self.state.write().expect("write state");
            if s.db_pages.contains_key(&page_idx) {
                false
            } else if let Some(sent_at) = s.db_inflight.get(&page_idx) {
                sent_at.elapsed() > Duration::from_secs(2)
            } else {
                s.db_inflight.insert(page_idx, Instant::now());
                true
            }
        };
        if should_send {
            let _ = self.cmd_tx.send(HostCommand::FetchDbPage(page_idx));
        }
    }

    pub fn latest_shm_frame(&self) -> Option<ShmFrameSnapshot> {
        self.state.read().expect("read state").latest_frame.clone()
    }

    pub fn toggle_canvas_paused(&self) -> bool {
        let next = {
            let mut s = self.state.write().expect("write state");
            s.canvas_paused = !s.canvas_paused;
            s.last_activity_at = Instant::now();
            s.canvas_paused
        };
        let _ = self.cmd_tx.send(HostCommand::SetCanvasPaused(next));
        next
    }

    pub fn pty_lines_snapshot(&self) -> Vec<String> {
        self.state
            .read()
            .expect("read state")
            .pty_lines
            .iter()
            .cloned()
            .collect()
    }

    /// Returns the high-level runtime mode of the managed Sidecar engine.
    pub fn runtime_mode(&self) -> EngineMode {
        let s = self.state.read().expect("read state");
        match &s.mode {
            IpcConnectionMode::Connecting => EngineMode::Connecting,
            IpcConnectionMode::RealSidecar { .. } => EngineMode::ExternalSidecar,
            IpcConnectionMode::EmbeddedLoopbackIpc => EngineMode::EmbeddedLoopback,
            IpcConnectionMode::Disconnected(_) => EngineMode::Stopped,
        }
    }

    /// Updates the last-activity timestamp (resets idle time reported in Diagnostics).
    pub fn touch_activity(&self) {
        if let Ok(mut s) = self.state.write() {
            s.last_activity_at = Instant::now();
        }
    }

    /// Returns live runtime statuses for all managed Sidecar modules.
    pub fn managed_module_statuses(&self) -> Vec<ManagedModuleStatus> {
        let s = self.state.read().expect("read state");
        let id = s
            .manifest
            .as_ref()
            .map(|m| m.id.clone())
            .unwrap_or_else(|| "mod-demo".to_owned());
        let mode_label = s.mode.label();
        let (pid, rss_mb, alive) = match &s.mode {
            IpcConnectionMode::RealSidecar { pid } => (Some(*pid), process_rss_mb(*pid), true),
            IpcConnectionMode::EmbeddedLoopbackIpc => (None, 0.0, true),
            IpcConnectionMode::Connecting | IpcConnectionMode::Disconnected(_) => (None, 0.0, false),
        };
        let uptime_secs = if alive {
            s.started_at.elapsed().as_secs()
        } else {
            0
        };
        let idle_secs = s.last_activity_at.elapsed().as_secs();
        vec![ManagedModuleStatus {
            id,
            mode_label,
            pid,
            rss_mb,
            alive,
            idle_secs,
            uptime_secs,
        }]
    }

    /// Stops the managed Sidecar runtime if it is currently connecting or alive.
    /// Returns `true` if a running Sidecar was signaled to stop, or `false` if already stopped.
    pub fn stop_sidecar_if_running(&self) -> bool {
        let was_running = {
            let mut s = self.state.write().expect("write state");
            let running = !matches!(s.mode, IpcConnectionMode::Disconnected(_));
            if running {
                s.mode = IpcConnectionMode::Disconnected("已手动停止".into());
            }
            running
        };
        if !self.started_shutdown.swap(true, Ordering::SeqCst) {
            let _ = self.cmd_tx.send(HostCommand::Shutdown);
            self.shutdown_notify.notify_waiters();
        }
        if was_running {
            trigger_wake(&self.wake_cb);
        }
        was_running
    }

    pub fn shutdown(&self) {
        let _ = self.stop_sidecar_if_running();
    }
}

fn trigger_wake(wake_cb: &WakeCallback) {
    if let Ok(guard) = wake_cb.lock()
        && let Some(cb) = guard.as_ref()
    {
        cb();
    }
}

fn locate_mod_demo_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "mod-demo.exe"
    } else {
        "mod-demo"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
        // When running under `target/debug/deps` (tests), check parent `target/debug`
        if let Some(parent) = dir.parent() {
            let up = parent.join(bin_name);
            if up.is_file() {
                return Some(up);
            }
        }
    }
    None
}

async fn run_host_loop(
    state: Arc<RwLock<SharedState>>,
    mut cmd_rx: mpsc::UnboundedReceiver<HostCommand>,
    wake_cb: WakeCallback,
    started_shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    if started_shutdown.load(Ordering::SeqCst) {
        return;
    }

    let endpoint = generate_endpoint_name("atelier-phase0");
    let token = generate_session_token();
    let server = match LocalIpcServer::bind(endpoint.clone()) {
        Ok(s) => s,
        Err(err) => {
            if let Ok(mut s) = state.write() {
                s.mode = IpcConnectionMode::Disconnected(err.to_string());
            }
            trigger_wake(&wake_cb);
            return;
        }
    };

    // Launch real `mod-demo` sidecar if compiled adjacent to exe; otherwise spin up an embedded
    // loopback client still communicating over real Named Pipe / Unix Domain Socket!
    let mut _guard: Option<SidecarProcessGuard> = None;
    let mut embedded_task = None;

    if let Some(bin_path) = locate_mod_demo_binary() {
        let mut cmd = Command::new(&bin_path);
        cmd.env(ENV_IPC_ENDPOINT, &endpoint)
            .env(ENV_SESSION_TOKEN, &token)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        match cmd.spawn() {
            Ok(child) => {
                let guard = SidecarProcessGuard::attach(child);
                let pid = guard.pid();
                if !started_shutdown.load(Ordering::SeqCst)
                    && let Ok(mut s) = state.write()
                {
                    s.mode = IpcConnectionMode::RealSidecar { pid };
                }
                _guard = Some(guard);
            }
            Err(err) => {
                tracing::warn!("Failed to spawn {}: {err}; falling back to embedded IPC", bin_path.display());
            }
        }
    }

    if _guard.is_none() {
        let ep = endpoint.clone();
        let tok = token.clone();
        embedded_task = Some(tokio::spawn(async move {
            if let Ok(stream) = LocalIpcClient::connect(&ep).await {
                let (r, w) = stream.into_split();
                let _ = mod_demo::run_sidecar_session(r, w, tok).await;
            }
        }));
        if !started_shutdown.load(Ordering::SeqCst)
            && let Ok(mut s) = state.write()
        {
            s.mode = IpcConnectionMode::EmbeddedLoopbackIpc;
        }
    }
    trigger_wake(&wake_cb);

    let stream = tokio::select! {
        _ = shutdown_notify.notified() => {
            if let Some(t) = embedded_task {
                t.abort();
            }
            return;
        }
        accept_res = tokio::time::timeout(Duration::from_secs(10), server.accept()) => {
            match accept_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    if let Ok(mut s) = state.write() {
                        s.mode = IpcConnectionMode::Disconnected(e.to_string());
                    }
                    trigger_wake(&wake_cb);
                    return;
                }
                Err(_) => {
                    if let Ok(mut s) = state.write() {
                        s.mode = IpcConnectionMode::Disconnected("Sidecar handshake timeout".into());
                    }
                    trigger_wake(&wake_cb);
                    return;
                }
            }
        }
    };

    let (mut reader, mut writer) = stream.into_split();

    // Send Handshake
    let hs = IpcFrame::control(&HostToModule::Handshake {
        session_token: token.clone(),
        host_api_major: HOST_API_MAJOR,
        host_api_minor: HOST_API_MINOR,
        capabilities: capabilities::ALL_V1,
        data_dir: std::env::temp_dir().to_string_lossy().into_owned(),
        locale: "zh-CN".into(),
    })
    .expect("encode handshake");
    if writer.send(&hs).await.is_err() {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<IpcFrame>(256);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if writer.send(&frame).await.is_err() {
                break;
            }
        }
    });

    // Periodic 1s high-priority heartbeat to measure live IPC RTT
    let hb_tx = out_tx.clone();
    let hb_task = tokio::spawn(async move {
        let mut seq: u64 = 1;
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            let now_us = now_epoch_us();
            if let Ok(frame) = IpcFrame::control_high_priority(&HostToModule::Heartbeat {
                seq,
                sent_at_us: now_us,
            }) && hb_tx.send(frame).await.is_err()
            {
                break;
            }
            seq += 1;
        }
    });

    // Forward UI HostCommands -> Sidecar IPC
    let cmd_out = out_tx.clone();
    let req_seq = Arc::new(AtomicU64::new(1));
    let cmd_req_seq = req_seq.clone();
    let cmd_task = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                HostCommand::FetchDbPage(page_idx) => {
                    let req_id = cmd_req_seq.fetch_add(1, Ordering::Relaxed);
                    if let Ok(frame) = IpcFrame::control(&HostToModule::SurfaceInput {
                        view_id: "db-demo".into(),
                        surface_id: "grid-db".into(),
                        input: SurfaceInputKind::DataGridFetchWindow {
                            req_id,
                            query_id: "demo-50k".into(),
                            offset: page_idx * PAGE_SIZE,
                            limit: PAGE_SIZE as u32,
                        },
                    }) {
                        let _ = cmd_out.send(frame).await;
                    }
                }
                HostCommand::SetCanvasPaused(paused) => {
                    if let Ok(frame) = IpcFrame::control(&HostToModule::SurfaceInput {
                        view_id: "rdp-demo".into(),
                        surface_id: "canvas-rdp".into(),
                        input: SurfaceInputKind::CanvasSetPaused { paused },
                    }) {
                        let _ = cmd_out.send(frame).await;
                    }
                }
                HostCommand::Shutdown => {
                    if let Ok(frame) = IpcFrame::control_high_priority(&HostToModule::Shutdown) {
                        let _ = cmd_out.send(frame).await;
                    }
                    break;
                }
            }
        }
    });

    // Main receive loop
    let mut shm_reader: Option<ShmFrameBuffer> = None;
    let mut last_shm_seq: u64 = 0;
    let mut frame_scratch: Vec<u8> = Vec::new();
    let mut uncredited_pty_bytes: u32 = 0;

    loop {
        let frame = tokio::select! {
            _ = shutdown_notify.notified() => {
                tokio::time::sleep(Duration::from_millis(30)).await;
                break;
            }
            recv_res = reader.recv() => {
                match recv_res {
                    Ok(f) => f,
                    Err(_) => break,
                }
            }
        };
        match frame.channel {
            ChannelKind::Control => {
                let Ok(msg) = frame.decode_payload::<ModuleToHost>() else {
                    continue;
                };
                match msg {
                    ModuleToHost::Register {
                        session_token,
                        manifest,
                    } => {
                        if session_token != token {
                            tracing::error!("Rejected Sidecar with invalid session_token");
                            break;
                        }
                        if let Ok(mut s) = state.write() {
                            s.manifest = Some(manifest);
                        }
                        trigger_wake(&wake_cb);
                    }
                    ModuleToHost::HeartbeatAck {
                        echo_sent_at_us, ..
                    } => {
                        let rtt = now_epoch_us().saturating_sub(echo_sent_at_us);
                        if let Ok(mut s) = state.write() {
                            s.ipc_rtt_us = rtt;
                        }
                        trigger_wake(&wake_cb);
                    }
                    ModuleToHost::UpsertSearchCatalog { items, removed_ids } => {
                        if let Ok(mut s) = state.write() {
                            s.search_index.upsert_batch(items, &removed_ids);
                        }
                        trigger_wake(&wake_cb);
                    }
                    ModuleToHost::SurfaceUpdate { update, .. } => match update {
                        SurfaceUpdateKind::DataGridRows {
                            offset,
                            total_rows,
                            columns,
                            rows,
                            ..
                        } => {
                            let page_idx = offset / PAGE_SIZE;
                            if let Ok(mut s) = state.write() {
                                s.db_total_rows = total_rows;
                                s.db_columns = columns;
                                s.db_pages.insert(page_idx, rows);
                                s.db_inflight.remove(&page_idx);
                            }
                            trigger_wake(&wake_cb);
                        }
                        SurfaceUpdateKind::CanvasAttach { shm_path, .. } => {
                            match ShmFrameBuffer::open(&shm_path) {
                                Ok(buf) => {
                                    shm_reader = Some(buf);
                                }
                                Err(err) => {
                                    tracing::error!("Failed to open shm {shm_path}: {err}");
                                }
                            }
                        }
                    },
                    _ => {}
                }
            }
            ChannelKind::FrameSignal => {
                let Ok(sig) = frame.decode_payload::<FrameReadySignal>() else {
                    continue;
                };
                if let Some(shm) = shm_reader.as_ref()
                    && let Some(new_seq) = shm.read_latest_rgba(last_shm_seq, &mut frame_scratch)
                {
                    last_shm_seq = new_seq;
                    let rgba: Arc<[u8]> = Arc::from(frame_scratch.as_slice());
                    if let Ok(mut s) = state.write() {
                        s.shm_fps.tick();
                        s.latest_frame = Some(ShmFrameSnapshot {
                            seq: new_seq,
                            width: sig.width,
                            height: sig.height,
                            rgba,
                        });
                    }
                    trigger_wake(&wake_cb);
                }
            }
            ChannelKind::BinaryStream => {
                let len = frame.payload.len() as u32;
                let text = String::from_utf8_lossy(&frame.payload);
                if let Ok(mut s) = state.write() {
                    s.pty_bytes_received += u64::from(len);
                    s.pty_partial.push_str(&text);
                    while let Some(pos) = s.pty_partial.find('\n') {
                        let line: String = s.pty_partial.drain(..=pos).collect();
                        let clean = line.trim_end_matches(['\r', '\n']).to_owned();
                        if s.pty_lines.len() >= MAX_PTY_LINES {
                            s.pty_lines.pop_front();
                        }
                        s.pty_lines.push_back(clean);
                    }
                }
                uncredited_pty_bytes += len;
                // Return credit in 8 KiB batches to test RFC-01 credit-based backpressure
                if uncredited_pty_bytes >= 8 * 1024 {
                    let credit = std::mem::take(&mut uncredited_pty_bytes);
                    if let Ok(cframe) = IpcFrame::control(&HostToModule::SurfaceInput {
                        view_id: "ssh-demo".into(),
                        surface_id: "term-ssh".into(),
                        input: SurfaceInputKind::PtyCredit {
                            stream_id: frame.stream_id,
                            bytes: credit,
                        },
                    }) {
                        let _ = out_tx.try_send(cframe);
                    }
                }
                trigger_wake(&wake_cb);
            }
        }
    }

    hb_task.abort();
    cmd_task.abort();
    drop(out_tx);
    let _ = writer_task.await;
    if let Some(t) = embedded_task {
        t.abort();
    }
    if let Ok(mut s) = state.write()
        && !matches!(s.mode, IpcConnectionMode::Disconnected(_))
    {
        s.mode = IpcConnectionMode::Disconnected("Sidecar 已退出".into());
    }
    trigger_wake(&wake_cb);
}

fn now_epoch_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_engine_receives_catalog_db_shm_and_pty_over_ipc() {
        let engine = HostEngine::start();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let m = engine.metrics();
            if m.catalog_count == 10_000
                && m.shm_frame_seq >= 2
                && m.pty_lines_count >= 1
                && engine.get_db_row(0).is_some()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for mod-demo IPC probes; metrics={m:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        let row0 = engine.get_db_row(0).expect("row 0 loaded");
        assert_eq!(row0.len(), 20);
        assert_eq!(row0[0], "1");

        let (hits, dur) = engine.query_catalog("nginx 502", 10);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].entry.id, "runbook-nginx-502");
        assert!(dur.as_millis() < 100);

        // Verify diagnostics runtime APIs
        assert!(matches!(
            engine.runtime_mode(),
            EngineMode::ExternalSidecar | EngineMode::EmbeddedLoopback
        ));
        engine.touch_activity();
        let statuses = engine.managed_module_statuses();
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].alive);
        assert_eq!(statuses[0].idle_secs, 0);

        // Stopping sidecar transitions cleanly to Stopped and is idempotent
        assert!(engine.stop_sidecar_if_running());
        assert!(!engine.stop_sidecar_if_running());
        assert_eq!(engine.runtime_mode(), EngineMode::Stopped);
        let stopped_statuses = engine.managed_module_statuses();
        assert!(!stopped_statuses[0].alive);
        assert_eq!(stopped_statuses[0].uptime_secs, 0);

        engine.shutdown();
    }
}
