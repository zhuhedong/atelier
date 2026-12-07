//! `DriverHub`: locate / hot-install / spawn `drv-*` Sidecars under `SidecarProcessGuard`,
//! handshake, strict serial request/response over stdio, timeouts and cancel-by-kill, credential
//! and tunnel injection, capability pre-checks, `HubError` and `codes`. Plan §2.1–2.3 and §3.2.2.

use crate::connections::validate_entry;
use crate::dialect::supports_staged_edits;
use crate::error::DbError;
use crate::safety::audit::redact_sql_secrets;
use crate::secrets::{
    MaterializedConfig, SECRET_REF_SUFFIX, SealedRequest, SecretSource, request_config,
};
use atelier_vault::SecretValue;
use atelier_db_proto::{
    ConnectionConfig, DbDriverRequest, DbDriverResponse, DriverCapabilities, KvEntryDetail,
    QueryResultPage, SessionProcessInfo, StagedRowEdit, TableSchema, read_driver_msg,
    write_driver_msg,
};
use atelier_ipc::SidecarProcessGuard;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream};
use tokio::sync::{Mutex, watch};

/// `DbDriverResponse::Error.code` values (plan §2.3; mirrors `drv_common::codes`).
pub mod codes {
    pub const UNSUPPORTED: &str = "unsupported";
    pub const INVALID_REQUEST: &str = "invalid_request";
    pub const CONNECTION_FAILED: &str = "connection_failed";
    pub const AUTH_FAILED: &str = "auth_failed";
    pub const QUERY_FAILED: &str = "query_failed";
    pub const READ_ONLY_VIOLATION: &str = "read_only_violation";
    pub const BLOCKED_BY_POLICY: &str = "blocked_by_policy";
    pub const CONFLICT: &str = "conflict";
    pub const NOT_FOUND: &str = "not_found";
    pub const FRAME_TOO_LARGE: &str = "frame_too_large";
    pub const INTERNAL: &str = "internal";

    pub const ALL: [&str; 11] = [
        UNSUPPORTED,
        INVALID_REQUEST,
        CONNECTION_FAILED,
        AUTH_FAILED,
        QUERY_FAILED,
        READ_ONLY_VIOLATION,
        BLOCKED_BY_POLICY,
        CONFLICT,
        NOT_FOUND,
        FRAME_TOO_LARGE,
        INTERNAL,
    ];
}

/// Extra driver search path(s), split with `std::env::split_paths`.
pub const ENV_DRIVER_DIR: &str = "ATELIER_DRIVER_DIR";
/// Set to `1` for every spawned driver.
pub const ENV_DRIVER_PROTO: &str = "ATELIER_DRIVER_PROTO";
/// Driver log level (stderr); inherited when set, `warn` otherwise.
pub const ENV_DRIVER_LOG: &str = "ATELIER_DRIVER_LOG";

#[derive(Clone, Debug)]
pub struct DriverHubConfig {
    /// Exact binary per driver id (tests / development). Checked first and trusted as-is.
    pub overrides: BTreeMap<String, PathBuf>,
    pub search_dirs: Vec<PathBuf>,
    /// Also look next to `current_exe()` and one directory up (`target/debug/deps`).
    pub include_exe_dir: bool,
    pub handshake_timeout: Duration,
    pub default_request_timeout: Duration,
    pub idle_shutdown_after: Option<Duration>,
    pub stderr_tail_lines: usize,
}

impl Default for DriverHubConfig {
    fn default() -> Self {
        Self {
            overrides: BTreeMap::new(),
            search_dirs: Vec::new(),
            include_exe_dir: true,
            handshake_timeout: Duration::from_secs(5),
            default_request_timeout: Duration::from_secs(60),
            idle_shutdown_after: Some(Duration::from_secs(600)),
            stderr_tail_lines: 200,
        }
    }
}

/// Hot install hook (Track D implements it with `atelier-modman`).
pub trait DriverInstaller: Send + Sync {
    fn installed_path(&self, driver_id: &str) -> Option<PathBuf>;
    fn install(&self, driver_id: &str) -> BoxFuture<'static, anyhow::Result<PathBuf>>;
}

/// SSH local-forward hook (Track D implements it with `mod_ssh::TunnelBroker`). Returns the
/// local `(host, port)` to connect to instead of `(host, port)`.
pub trait TunnelProvider: Send + Sync {
    fn open(
        &self,
        ssh_host_id: &str,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, anyhow::Result<(String, u16)>>;
}

/// Process creation seam: [`ProcessSpawner`] by default, [`InMemorySpawner`] in tests.
pub trait DriverSpawner: Send + Sync {
    fn spawn(&self, driver_id: &str, path: &Path) -> std::io::Result<SpawnedDriver>;
}

pub struct SpawnedDriver {
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
    pub stderr: Option<Box<dyn AsyncRead + Send + Unpin>>,
    pub guard: Option<SidecarProcessGuard>,
}

/// Spawns the real driver binary with piped stdio, owned by a `SidecarProcessGuard`.
pub struct ProcessSpawner;

impl DriverSpawner for ProcessSpawner {
    fn spawn(&self, _driver_id: &str, path: &Path) -> std::io::Result<SpawnedDriver> {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env(ENV_DRIVER_PROTO, "1");
        if std::env::var_os(ENV_DRIVER_LOG).is_none() {
            cmd.env(ENV_DRIVER_LOG, "warn");
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let guard = SidecarProcessGuard::attach(child);
        let (Some(stdin), Some(stdout)) = (stdin, stdout) else {
            return Err(std::io::Error::other("driver stdio not captured"));
        };
        let writer = tokio::process::ChildStdin::from_std(stdin)?;
        let reader = tokio::process::ChildStdout::from_std(stdout)?;
        let stderr = match stderr {
            Some(s) => Some(Box::new(tokio::process::ChildStderr::from_std(s)?)
                as Box<dyn AsyncRead + Send + Unpin>),
            None => None,
        };
        Ok(SpawnedDriver {
            reader: Box::new(reader),
            writer: Box::new(writer),
            stderr,
            guard: Some(guard),
        })
    }
}

type DriverFactory = dyn Fn(&str, DuplexStream) + Send + Sync;

/// Test / development spawner: each spawn creates a `tokio::io::duplex` pair and hands the
/// driver end to `factory`, which is expected to `tokio::spawn` an in-process fake driver.
pub struct InMemorySpawner {
    factory: Box<DriverFactory>,
    spawns: AtomicU64,
}

impl InMemorySpawner {
    pub fn new(factory: impl Fn(&str, DuplexStream) + Send + Sync + 'static) -> Self {
        Self {
            factory: Box::new(factory),
            spawns: AtomicU64::new(0),
        }
    }

    pub fn spawn_count(&self) -> u64 {
        self.spawns.load(Ordering::SeqCst)
    }
}

impl DriverSpawner for InMemorySpawner {
    fn spawn(&self, driver_id: &str, _path: &Path) -> std::io::Result<SpawnedDriver> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let (client, server) = tokio::io::duplex(1 << 20);
        (self.factory)(driver_id, server);
        let (r, w) = tokio::io::split(client);
        Ok(SpawnedDriver {
            reader: Box::new(r),
            writer: Box::new(w),
            stderr: None,
            guard: None,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HubError {
    #[error("driver `{driver_id}` is not installed")]
    DriverMissing { driver_id: String },
    #[error("installing driver `{driver_id}` failed: {reason}")]
    Install { driver_id: String, reason: String },
    #[error("failed to spawn driver `{driver_id}`: {source}")]
    Spawn {
        driver_id: String,
        #[source]
        source: std::io::Error,
    },
    #[error("driver `{driver_id}` handshake failed: {reason}")]
    Handshake { driver_id: String, reason: String },
    #[error("driver `{driver_id}` timed out after {after:?}")]
    Timeout { driver_id: String, after: Duration },
    #[error("request to driver `{driver_id}` was cancelled")]
    Cancelled { driver_id: String },
    #[error("driver `{driver_id}` exited unexpectedly")]
    DriverExited {
        driver_id: String,
        stderr_tail: String,
    },
    #[error("driver `{driver_id}` does not support `{op}`")]
    Unsupported { driver_id: String, op: &'static str },
    #[error("{code}: {message}")]
    Driver { code: String, message: String },
    #[error("driver protocol error: {0}")]
    Protocol(String),
    #[error("secret error: {0}")]
    Secret(String),
    #[error("SSH tunnel error: {0}")]
    Tunnel(String),
}

impl HubError {
    /// Stable machine code (the driver's code for `Driver`).
    pub fn code(&self) -> &str {
        match self {
            Self::DriverMissing { .. } => "driver_missing",
            Self::Install { .. } => "install_failed",
            Self::Spawn { .. } => "spawn_failed",
            Self::Handshake { .. } => "handshake_failed",
            Self::Timeout { .. } => "timeout",
            Self::Cancelled { .. } => "cancelled",
            Self::DriverExited { .. } => "driver_exited",
            Self::Unsupported { .. } => codes::UNSUPPORTED,
            Self::Driver { code, .. } => code,
            Self::Protocol(_) => "protocol",
            Self::Secret(_) => "secret",
            Self::Tunnel(_) => "tunnel",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub limit: usize,
    pub offset: usize,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            limit: 500,
            offset: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RequestOptions {
    pub timeout: Option<Duration>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaSnapshot {
    pub databases: Vec<String>,
    pub tables: Vec<TableSchema>,
}

#[derive(Clone, Debug)]
pub struct DriverProcessInfo {
    pub driver_id: String,
    pub pid: Option<u32>,
    pub path: PathBuf,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub requests: u64,
    pub stderr_tail: Vec<String>,
}

type StderrTail = Arc<StdMutex<VecDeque<String>>>;

struct ProcInfo {
    pid: Option<u32>,
    path: PathBuf,
    started_at: chrono::DateTime<chrono::Utc>,
    stderr: StderrTail,
}

#[derive(Default)]
struct SlotStats {
    process: Option<ProcInfo>,
    requests: u64,
}

struct DriverConn {
    reader: Box<dyn AsyncRead + Send + Unpin>,
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    _guard: Option<SidecarProcessGuard>,
    stderr: StderrTail,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
    /// Set while a request is in flight; a dropped request future leaves it set so the next
    /// request discards the (desynchronised) process.
    poisoned: bool,
    last_used: Instant,
    /// `demo_seed` configs initialised by a write-capable `TestConnection` in this process.
    demo_ready: std::collections::HashSet<u64>,
}

impl Drop for DriverConn {
    fn drop(&mut self) {
        if let Some(t) = self.stderr_task.take() {
            t.abort();
        }
    }
}

struct DriverSlot {
    driver_id: String,
    conn: Arc<Mutex<Option<DriverConn>>>,
    cancel: watch::Sender<u64>,
    stats: StdMutex<SlotStats>,
}

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl DriverSlot {
    fn clear(&self, conn: &mut Option<DriverConn>) {
        *conn = None;
        lock(&self.stats).process = None;
    }
}

pub(crate) fn op_name(req: &DbDriverRequest) -> &'static str {
    use DbDriverRequest::*;
    match req {
        Capabilities => "capabilities",
        TestConnection { .. } => "test_connection",
        ListSchemas { .. } => "list_schemas",
        DescribeTable { .. } => "describe_table",
        ExecuteQuery { .. } => "execute_query",
        ApplyStagedEdits { .. } => "apply_staged_edits",
        InspectSessions { .. } => "inspect_sessions",
        KillSession { .. } => "kill_session",
        ScanKeys { .. } => "scan_keys",
        GetKeyDetail { .. } => "get_key_detail",
        FindDocuments { .. } => "find_documents",
        AggregatePipeline { .. } => "aggregate_pipeline",
        Shutdown => "shutdown",
    }
}

fn response_kind(resp: &DbDriverResponse) -> &'static str {
    use DbDriverResponse::*;
    match resp {
        Capabilities(_) => "capabilities",
        Ok { .. } => "ok",
        Schemas { .. } => "schemas",
        TableDetail(_) => "table_detail",
        QueryResult(_) => "query_result",
        StagedSqlPreview { .. } => "staged_sql_preview",
        Sessions { .. } => "sessions",
        KeysPage { .. } => "keys_page",
        KeyDetail(_) => "key_detail",
        Error { .. } => "error",
    }
}

fn valid_driver_id(id: &str) -> bool {
    id.strip_prefix("drv-").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Longest stderr line kept (bytes); the rest of a longer line is dropped while reading.
const STDERR_LINE_MAX: usize = 4096;

/// Reads driver stderr in fixed-size chunks (a line never grows past [`STDERR_LINE_MAX`]) and
/// stores each line redacted, so `running()` never returns credential text.
async fn read_stderr(mut stderr: Box<dyn AsyncRead + Send + Unpin>, tail: StderrTail, cap: usize) {
    let push = |line: &mut Vec<u8>, truncated: &mut bool| {
        while line.last() == Some(&b'\r') {
            line.pop();
        }
        // Losing the suffix also loses quote and URI boundaries used by redaction.
        let text = if *truncated {
            "[redacted] [truncated]".into()
        } else {
            redact_sql_secrets(&String::from_utf8_lossy(line))
        };
        line.clear();
        *truncated = false;
        let mut t = lock(&tail);
        if t.len() >= cap.max(1) {
            t.pop_front();
        }
        t.push_back(text);
    };
    let mut buf = [0u8; 8192];
    let mut line: Vec<u8> = Vec::with_capacity(256);
    let mut truncated = false;
    loop {
        let n = match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &buf[..n] {
            if b == b'\n' {
                push(&mut line, &mut truncated);
            } else if line.len() < STDERR_LINE_MAX {
                line.push(b);
            } else {
                truncated = true;
            }
        }
    }
    if !line.is_empty() || truncated {
        push(&mut line, &mut truncated);
    }
}

/// `demo_seed` configs (drv-sqlite creates and seeds the demo database only for write-capable
/// requests) get one write-capable `TestConnection` before their first other request, so
/// read-only requests never create or write the demo file. Read-only configs are never seeded.
fn demo_init_key(cfg: &ConnectionConfig, req: &DbDriverRequest) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let seed = cfg
        .params
        .get("demo_seed")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if cfg.driver_id != "drv-sqlite"
        || cfg.id != crate::connections::DEMO_CONNECTION_ID
        || !seed
        || cfg.read_only
        || matches!(req, DbDriverRequest::TestConnection { .. })
    {
        return None;
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    cfg.id.hash(&mut h);
    cfg.params.hash(&mut h);
    Some(h.finish())
}

async fn graceful_shutdown(conn: &mut DriverConn) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        write_driver_msg(&mut conn.writer, &DbDriverRequest::Shutdown).await?;
        read_driver_msg::<_, DbDriverResponse>(&mut conn.reader).await
    })
    .await;
}

pub struct DriverHub {
    cfg: DriverHubConfig,
    spawner: Arc<dyn DriverSpawner>,
    secrets: Arc<dyn SecretSource>,
    installer: Option<Arc<dyn DriverInstaller>>,
    tunnels: Option<Arc<dyn TunnelProvider>>,
    slots: Arc<StdMutex<HashMap<String, Arc<DriverSlot>>>>,
    caps: StdMutex<HashMap<String, DriverCapabilities>>,
    installed: StdMutex<HashMap<String, PathBuf>>,
    install_lock: Mutex<()>,
    reaper_started: AtomicBool,
    total_requests: AtomicU64,
}

/// Pins both the driver slot and the resolved connection configuration for a SQLite rebuild.
pub(crate) struct RebuildLease<'a> {
    hub: &'a DriverHub,
    slot: Arc<DriverSlot>,
    guard: tokio::sync::OwnedMutexGuard<Option<DriverConn>>,
    cancel: watch::Receiver<u64>,
    config: MaterializedConfig,
    clean: bool,
}

impl RebuildLease<'_> {
    pub(crate) fn is_live(&self) -> bool {
        self.guard.is_some() && !self.cancel.has_changed().unwrap_or(true)
    }

    /// Release a process only after restoring its connection state.
    pub(crate) fn finish(mut self) {
        self.clean = true;
    }

    pub(crate) async fn execute(
        &mut self,
        sql: &str,
        page: Page,
    ) -> Result<QueryResultPage, HubError> {
        if !self.is_live() {
            return Err(HubError::Cancelled {
                driver_id: self.slot.driver_id.clone(),
            });
        }
        let req = SealedRequest(DbDriverRequest::ExecuteQuery {
            config: self.config.config().clone(),
            sql: sql.into(),
            limit: page.limit,
            offset: page.offset,
            read_only: false,
        });
        match self
            .hub
            .exchange(
                &self.slot,
                &mut self.guard,
                &req,
                self.hub.cfg.default_request_timeout,
                &mut self.cancel,
            )
            .await?
        {
            DbDriverResponse::QueryResult(p) => Ok(p),
            resp => Err(DriverHub::fail(&self.slot.driver_id, "execute_query", resp)),
        }
    }
}

impl Drop for RebuildLease<'_> {
    fn drop(&mut self) {
        if !self.clean {
            self.slot.clear(&mut self.guard);
        }
    }
}

enum IoFailure {
    Write,
    Read(anyhow::Error),
}

impl DriverHub {
    pub fn new(cfg: DriverHubConfig, secrets: Arc<dyn SecretSource>) -> Self {
        Self {
            cfg,
            spawner: Arc::new(ProcessSpawner),
            secrets,
            installer: None,
            tunnels: None,
            slots: Arc::new(StdMutex::new(HashMap::new())),
            caps: StdMutex::new(HashMap::new()),
            installed: StdMutex::new(HashMap::new()),
            install_lock: Mutex::new(()),
            reaper_started: AtomicBool::new(false),
            total_requests: AtomicU64::new(0),
        }
    }

    pub fn with_installer(mut self, i: Arc<dyn DriverInstaller>) -> Self {
        self.installer = Some(i);
        self
    }

    pub fn with_tunnels(mut self, t: Arc<dyn TunnelProvider>) -> Self {
        self.tunnels = Some(t);
        self
    }

    pub fn with_spawner(mut self, s: Arc<dyn DriverSpawner>) -> Self {
        self.spawner = s;
        self
    }

    pub fn config(&self) -> &DriverHubConfig {
        &self.cfg
    }

    /// Number of requests written to any driver (handshakes excluded).
    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::SeqCst)
    }

    /// Capabilities already obtained by a handshake (no spawn).
    pub fn cached_capabilities(&self, driver_id: &str) -> Option<DriverCapabilities> {
        lock(&self.caps).get(driver_id).cloned()
    }

    /// Drops cached executable paths and capabilities for `driver_id` so subsequent lookups
    /// reflect installs, upgrades, rollbacks, or uninstalls immediately.
    pub fn invalidate_driver_cache(&self, driver_id: &str) {
        lock(&self.installed).remove(driver_id);
        lock(&self.caps).remove(driver_id);
    }

    /// Gracefully stops any running sidecar for `driver_id` and invalidates its cached paths/caps.
    pub async fn reload_driver(&self, driver_id: &str) {
        self.invalidate_driver_cache(driver_id);
        let slot = lock(&self.slots).get(driver_id).cloned();
        if let Some(slot) = slot {
            slot.cancel.send_modify(|v| *v = v.wrapping_add(1));
            let mut g = slot.conn.lock().await;
            if let Some(c) = g.as_mut() {
                graceful_shutdown(c).await;
            }
            slot.clear(&mut g);
        }
    }

    /// Lookup order: overrides → `ATELIER_DRIVER_DIR` → `search_dirs` → exe dir (+ parent) →
    /// hot-installed paths / `DriverInstaller::installed_path`.
    pub fn locate(&self, driver_id: &str) -> Result<PathBuf, HubError> {
        let missing = || HubError::DriverMissing {
            driver_id: driver_id.to_string(),
        };
        if let Some(p) = self.cfg.overrides.get(driver_id) {
            return Ok(p.clone());
        }
        if !valid_driver_id(driver_id) {
            return Err(missing());
        }
        let file = format!("{driver_id}{}", std::env::consts::EXE_SUFFIX);
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(v) = std::env::var_os(ENV_DRIVER_DIR) {
            dirs.extend(std::env::split_paths(&v));
        }
        dirs.extend(self.cfg.search_dirs.iter().cloned());
        if self.cfg.include_exe_dir
            && let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            dirs.push(dir.to_path_buf());
            dirs.extend(dir.parent().map(Path::to_path_buf));
        }
        if let Some(found) = dirs.iter().map(|d| d.join(&file)).find(|c| c.is_file()) {
            return Ok(found);
        }
        if let Some(p) = lock(&self.installed).get(driver_id).filter(|p| p.is_file()) {
            return Ok(p.clone());
        }
        self.installer
            .as_ref()
            .and_then(|i| i.installed_path(driver_id))
            .filter(|p| p.is_file())
            .ok_or_else(missing)
    }

    /// `locate`, falling back to `DriverInstaller::install` (serialised; installs once).
    pub async fn ensure_installed(&self, driver_id: &str) -> Result<PathBuf, HubError> {
        match self.locate(driver_id) {
            Err(HubError::DriverMissing { .. }) if valid_driver_id(driver_id) => {}
            other => return other,
        }
        let _g = self.install_lock.lock().await;
        if let Ok(p) = self.locate(driver_id) {
            return Ok(p);
        }
        let Some(installer) = self.installer.clone() else {
            return Err(HubError::DriverMissing {
                driver_id: driver_id.into(),
            });
        };
        let path = installer
            .install(driver_id)
            .await
            .map_err(|e| HubError::Install {
                driver_id: driver_id.into(),
                reason: e.to_string(),
            })?;
        lock(&self.installed).insert(driver_id.into(), path.clone());
        Ok(path)
    }

    fn slot(&self, driver_id: &str) -> Arc<DriverSlot> {
        lock(&self.slots)
            .entry(driver_id.to_string())
            .or_insert_with(|| {
                Arc::new(DriverSlot {
                    driver_id: driver_id.to_string(),
                    conn: Arc::new(Mutex::new(None)),
                    cancel: watch::channel(0).0,
                    stats: StdMutex::new(SlotStats::default()),
                })
            })
            .clone()
    }

    fn start_reaper(&self) {
        let Some(idle) = self.cfg.idle_shutdown_after else {
            return;
        };
        if self.reaper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(&self.slots);
        let tick = (idle / 2).clamp(Duration::from_millis(10), Duration::from_secs(30));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(slots) = weak.upgrade() else { break };
                let list: Vec<Arc<DriverSlot>> = lock(&slots).values().cloned().collect();
                drop(slots);
                for slot in list {
                    let Ok(mut g) = slot.conn.try_lock() else {
                        continue;
                    };
                    if g.as_ref().is_some_and(|c| c.last_used.elapsed() >= idle) {
                        if let Some(c) = g.as_mut() {
                            graceful_shutdown(c).await;
                        }
                        slot.clear(&mut g);
                    }
                }
            }
        });
    }

    async fn stderr_tail(conn: &mut DriverConn) -> String {
        if let Some(t) = conn.stderr_task.as_mut() {
            let _ = tokio::time::timeout(Duration::from_millis(100), t).await;
            conn.stderr_task = None;
        }
        let tail = lock(&conn.stderr);
        let lines: Vec<&str> = tail.iter().rev().take(20).map(String::as_str).collect();
        redact_sql_secrets(&lines.into_iter().rev().collect::<Vec<_>>().join("\n"))
    }

    /// Spawns + handshakes when the slot has no live process.
    async fn ensure_conn(
        &self,
        slot: &DriverSlot,
        g: &mut Option<DriverConn>,
    ) -> Result<(), HubError> {
        if g.as_ref().is_some_and(|c| c.poisoned) {
            slot.clear(g);
        }
        if g.is_some() {
            return Ok(());
        }
        let id = slot.driver_id.as_str();
        let path = self.locate(id)?;
        let spawned = self
            .spawner
            .spawn(id, &path)
            .map_err(|source| HubError::Spawn {
                driver_id: id.into(),
                source,
            })?;
        let stderr: StderrTail = Arc::new(StdMutex::new(VecDeque::new()));
        let stderr_task = spawned
            .stderr
            .map(|s| tokio::spawn(read_stderr(s, stderr.clone(), self.cfg.stderr_tail_lines)));
        let pid = spawned.guard.as_ref().map(SidecarProcessGuard::pid);
        let mut conn = DriverConn {
            reader: spawned.reader,
            writer: spawned.writer,
            _guard: spawned.guard,
            stderr: stderr.clone(),
            stderr_task,
            poisoned: false,
            last_used: Instant::now(),
            demo_ready: Default::default(),
        };
        let handshake = tokio::time::timeout(self.cfg.handshake_timeout, async {
            write_driver_msg(&mut conn.writer, &DbDriverRequest::Capabilities).await?;
            read_driver_msg::<_, DbDriverResponse>(&mut conn.reader).await
        })
        .await;
        let fail = |reason: String| HubError::Handshake {
            driver_id: id.into(),
            reason,
        };
        let caps = match handshake {
            Err(_) => {
                return Err(fail(format!(
                    "no capabilities reply within {:?}",
                    self.cfg.handshake_timeout
                )));
            }
            Ok(Err(e)) => return Err(fail(format!("{e:#}"))),
            Ok(Ok(None)) => {
                let tail = Self::stderr_tail(&mut conn).await;
                return Err(fail(format!("driver exited before handshake: {tail}")));
            }
            Ok(Ok(Some(DbDriverResponse::Capabilities(c)))) if c.driver_id == id => c,
            Ok(Ok(Some(DbDriverResponse::Capabilities(c)))) => {
                return Err(fail(format!("driver reported id `{}`", c.driver_id)));
            }
            Ok(Ok(Some(other))) => {
                return Err(fail(format!(
                    "unexpected `{}` reply",
                    response_kind(&other)
                )));
            }
        };
        lock(&self.caps).insert(id.into(), caps);
        lock(&slot.stats).process = Some(ProcInfo {
            pid,
            path,
            started_at: chrono::Utc::now(),
            stderr,
        });
        *g = Some(conn);
        self.start_reaper();
        Ok(())
    }

    /// Handshake capabilities (cached after the first spawn).
    pub async fn capabilities(&self, driver_id: &str) -> Result<DriverCapabilities, HubError> {
        if let Some(c) = self.cached_capabilities(driver_id) {
            return Ok(c);
        }
        let slot = self.slot(driver_id);
        let mut g = slot.conn.lock().await;
        self.ensure_conn(&slot, &mut g).await?;
        self.cached_capabilities(driver_id)
            .ok_or_else(|| HubError::Protocol("capabilities missing after handshake".into()))
    }

    /// One serial exchange. `init` is a write-capable `TestConnection` sent first, once per driver
    /// process, for a `demo_seed` config (see [`demo_init_key`]); a non-`Ok` reply to it is
    /// returned as the reply to `req`.
    async fn roundtrip(
        &self,
        slot: &DriverSlot,
        req: &SealedRequest,
        init: Option<(u64, &SealedRequest)>,
        timeout: Duration,
    ) -> Result<DbDriverResponse, HubError> {
        let id = slot.driver_id.clone();
        let mut cancel_rx = slot.cancel.subscribe();
        let mut g = tokio::select! {
            g = slot.conn.lock() => g,
            _ = cancel_rx.changed() => return Err(HubError::Cancelled { driver_id: id }),
        };
        self.ensure_conn(slot, &mut g).await?;
        if let Some((key, init_req)) = init
            && !g.as_ref().is_some_and(|c| c.demo_ready.contains(&key))
        {
            match self
                .exchange(slot, &mut g, init_req, timeout, &mut cancel_rx)
                .await?
            {
                DbDriverResponse::Ok { .. } => {
                    if let Some(c) = g.as_mut() {
                        c.demo_ready.insert(key);
                    }
                }
                other => return Ok(other),
            }
        }
        self.exchange(slot, &mut g, req, timeout, &mut cancel_rx)
            .await
    }

    async fn exchange(
        &self,
        slot: &DriverSlot,
        g: &mut Option<DriverConn>,
        req: &SealedRequest,
        timeout: Duration,
        cancel_rx: &mut watch::Receiver<u64>,
    ) -> Result<DbDriverResponse, HubError> {
        let id = slot.driver_id.clone();
        self.total_requests.fetch_add(1, Ordering::SeqCst);
        lock(&slot.stats).requests += 1;
        let outcome = {
            let conn = g.as_mut().expect("connection ensured above");
            conn.poisoned = true;
            let io = async {
                write_driver_msg(&mut conn.writer, &req.0)
                    .await
                    .map_err(|_| IoFailure::Write)?;
                read_driver_msg::<_, DbDriverResponse>(&mut conn.reader)
                    .await
                    .map_err(IoFailure::Read)
            };
            tokio::select! {
                r = tokio::time::timeout(timeout, io) => Some(r),
                _ = cancel_rx.changed() => None,
            }
        };
        let conn = g.as_mut().expect("connection ensured above");
        let err = match outcome {
            Some(Ok(Ok(Some(resp)))) => {
                conn.poisoned = false;
                conn.last_used = Instant::now();
                return Ok(resp);
            }
            None => HubError::Cancelled { driver_id: id },
            Some(Err(_)) => HubError::Timeout {
                driver_id: id,
                after: timeout,
            },
            Some(Ok(Err(IoFailure::Read(e)))) if e.downcast_ref::<std::io::Error>().is_none() => {
                HubError::Protocol(format!("{e:#}"))
            }
            Some(Ok(Ok(None) | Err(_))) => HubError::DriverExited {
                driver_id: id,
                stderr_tail: Self::stderr_tail(conn).await,
            },
        };
        slot.clear(g);
        Err(err)
    }

    fn precheck(caps: &DriverCapabilities, req: &DbDriverRequest) -> Result<(), HubError> {
        use DbDriverRequest::*;
        let ok = match req {
            InspectSessions { .. } | KillSession { .. } => caps.supports_process_monitor,
            ScanKeys { .. } | GetKeyDetail { .. } => caps.supports_kv_browser,
            FindDocuments { .. } | AggregatePipeline { .. } => caps.supports_document_view,
            ApplyStagedEdits { .. } => supports_staged_edits(&caps.driver_id),
            _ => true,
        };
        if !ok {
            return Err(HubError::Unsupported {
                driver_id: caps.driver_id.clone(),
                op: op_name(req),
            });
        }
        if let KillSession { config, .. } = req
            && config.read_only
        {
            return Err(HubError::Driver {
                code: codes::READ_ONLY_VIOLATION.into(),
                message: "KillSession is not allowed on a read-only connection".into(),
            });
        }
        Ok(())
    }

    async fn apply_tunnel(
        &self,
        caps: &DriverCapabilities,
        mat: &mut MaterializedConfig,
    ) -> Result<(), HubError> {
        let Some(host_id) = mat
            .config()
            .ssh_tunnel_host_id
            .clone()
            .filter(|h| !h.trim().is_empty())
        else {
            return Ok(());
        };
        let Some(tunnels) = self.tunnels.clone() else {
            return Err(HubError::Tunnel("no SSH tunnel provider configured".into()));
        };
        let field_default = |key: &str| {
            caps.connection_fields
                .iter()
                .find(|f| f.key == key)
                .and_then(|f| f.default_value.clone())
        };
        let params = &mat.config().params;
        let host = params
            .get("host")
            .filter(|h| !h.is_empty())
            .cloned()
            .or_else(|| field_default("host"))
            .ok_or_else(|| HubError::Tunnel("connection has no host/port to tunnel".into()))?;
        let port: u16 = params
            .get("port")
            .filter(|p| !p.is_empty())
            .cloned()
            .or_else(|| field_default("port"))
            .ok_or_else(|| HubError::Tunnel("connection has no port to tunnel".into()))?
            .parse()
            .map_err(|_| HubError::Tunnel("invalid port".into()))?;
        let (local_host, local_port) = tunnels
            .open(&host_id, &host, port)
            .await
            .map_err(|e| HubError::Tunnel(e.to_string()))?;
        let params = &mut mat.config_mut().params;
        params.insert("host".into(), local_host);
        params.insert("port".into(), local_port.to_string());
        Ok(())
    }

    pub(crate) async fn sqlite_rebuild_lease(
        &self,
        cfg: &ConnectionConfig,
    ) -> Result<RebuildLease<'_>, HubError> {
        if cfg.driver_id != "drv-sqlite" || cfg.read_only {
            return Err(HubError::Protocol(
                "rebuild requires writable SQLite".into(),
            ));
        }
        let caps = self.capabilities(&cfg.driver_id).await?;
        let keys: Vec<_> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.clone())
            .collect();
        validate_entry(cfg, &keys).map_err(|e| HubError::Secret(e.to_string()))?;
        let mut config = MaterializedConfig::materialize(cfg, &*self.secrets)
            .map_err(|e| HubError::Secret(e.to_string()))?;
        self.apply_tunnel(&caps, &mut config).await?;
        let slot = self.slot(&cfg.driver_id);
        let mut cancel = slot.cancel.subscribe();
        let mut guard = tokio::select! {
            guard = slot.conn.clone().lock_owned() => guard,
            _ = cancel.changed() => return Err(HubError::Cancelled { driver_id: cfg.driver_id.clone() }),
        };
        self.ensure_conn(&slot, &mut guard).await?;
        Ok(RebuildLease {
            hub: self,
            slot,
            guard,
            cancel,
            config,
            clean: false,
        })
    }

    /// Raw channel: validates the config, pre-checks capabilities, materialises credentials and
    /// the SSH tunnel, then performs one serial round trip. Driver `Error` replies are returned
    /// as-is (typed helpers map them to `HubError`).
    pub async fn request(
        &self,
        req: DbDriverRequest,
        opts: RequestOptions,
    ) -> Result<DbDriverResponse, HubError> {
        self.request_with_ephemeral_secret(req, opts, None).await
    }

    async fn request_with_ephemeral_secret(
        &self,
        req: DbDriverRequest,
        opts: RequestOptions,
        ephemeral: Option<(&str, SecretValue)>,
    ) -> Result<DbDriverResponse, HubError> {
        let Some(cfg) = request_config(&req) else {
            return Err(HubError::Protocol(
                "request without connection config; use capabilities() / shutdown_all()".into(),
            ));
        };
        let driver_id = cfg.driver_id.clone();
        validate_entry(cfg, &[]).map_err(|e| HubError::Secret(e.to_string()))?;
        let caps = self.capabilities(&driver_id).await?;
        let secret_keys: Vec<String> = caps
            .connection_fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.key.clone())
            .collect();
        validate_entry(cfg, &secret_keys).map_err(|e| HubError::Secret(e.to_string()))?;
        Self::precheck(&caps, &req)?;
        let mut cfg_for_mat = cfg.clone();
        if let Some((key, ref secret)) = ephemeral
            && !key.trim().is_empty()
            && !secret.expose().is_empty()
        {
            cfg_for_mat
                .params
                .remove(&format!("{key}{SECRET_REF_SUFFIX}"));
        }
        let mut mat = MaterializedConfig::materialize(&cfg_for_mat, &*self.secrets).map_err(
            |e| match e {
                DbError::Secret(m) => HubError::Secret(m),
                other => HubError::Secret(other.to_string()),
            },
        )?;
        if let Some((key, secret)) = ephemeral {
            mat.inject_secret(key, &secret);
        }
        self.apply_tunnel(&caps, &mut mat).await?;
        let init = demo_init_key(cfg, &req).map(|key| {
            let config = mat.config().clone();
            (
                key,
                SealedRequest(DbDriverRequest::TestConnection { config }),
            )
        });
        let sealed = mat.seal(req);
        let slot = self.slot(&driver_id);
        let timeout = opts.timeout.unwrap_or(self.cfg.default_request_timeout);
        self.roundtrip(&slot, &sealed, init.as_ref().map(|(k, r)| (*k, r)), timeout)
            .await
    }

    fn fail(driver_id: &str, op: &'static str, resp: DbDriverResponse) -> HubError {
        match resp {
            DbDriverResponse::Error { code, .. } if code == codes::UNSUPPORTED => {
                HubError::Unsupported {
                    driver_id: driver_id.into(),
                    op,
                }
            }
            DbDriverResponse::Error { code, message } => HubError::Driver {
                code,
                message: redact_sql_secrets(&message),
            },
            other => HubError::Protocol(format!(
                "unexpected `{}` response to `{op}`",
                response_kind(&other)
            )),
        }
    }

    async fn call<T>(
        &self,
        req: DbDriverRequest,
        opts: RequestOptions,
        pick: impl FnOnce(DbDriverResponse) -> Option<T>,
    ) -> Result<T, HubError> {
        let op = op_name(&req);
        let driver_id = request_config(&req)
            .map(|c| c.driver_id.clone())
            .unwrap_or_default();
        let resp = self.request(req, opts).await?;
        if matches!(resp, DbDriverResponse::Error { .. }) {
            return Err(Self::fail(&driver_id, op, resp));
        }
        let kind = response_kind(&resp);
        pick(resp)
            .ok_or_else(|| HubError::Protocol(format!("unexpected `{kind}` response to `{op}`")))
    }

    /// `(message, latency_ms)`.
    pub async fn test_connection(&self, c: &ConnectionConfig) -> Result<(String, u64), HubError> {
        self.test_connection_with_ephemeral_secret(c, "password", None)
            .await
    }

    /// Tests a connection with an optional in-memory ephemeral secret (e.g. a newly typed
    /// password in the connection drawer before saving to Vault). The secret is injected only
    /// into the sealed request and zeroized on drop without touching disk or Vault.
    pub async fn test_connection_with_ephemeral_secret(
        &self,
        c: &ConnectionConfig,
        secret_key: &str,
        secret: Option<SecretValue>,
    ) -> Result<(String, u64), HubError> {
        let req = DbDriverRequest::TestConnection { config: c.clone() };
        let op = op_name(&req);
        let driver_id = c.driver_id.clone();
        let resp = self
            .request_with_ephemeral_secret(
                req,
                RequestOptions::default(),
                secret.map(|s| (secret_key, s)),
            )
            .await?;
        if matches!(resp, DbDriverResponse::Error { .. }) {
            return Err(Self::fail(&driver_id, op, resp));
        }
        match resp {
            DbDriverResponse::Ok {
                message,
                latency_ms,
            } => Ok((message, latency_ms)),
            other => Err(HubError::Protocol(format!(
                "unexpected `{}` response to `{op}`",
                response_kind(&other)
            ))),
        }
    }

    pub async fn list_schemas(&self, c: &ConnectionConfig) -> Result<SchemaSnapshot, HubError> {
        let req = DbDriverRequest::ListSchemas { config: c.clone() };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::Schemas { databases, tables } => {
                Some(SchemaSnapshot { databases, tables })
            }
            _ => None,
        })
        .await
    }

    pub async fn describe_table(
        &self,
        c: &ConnectionConfig,
        table: &str,
    ) -> Result<TableSchema, HubError> {
        let req = DbDriverRequest::DescribeTable {
            config: c.clone(),
            table: table.into(),
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::TableDetail(t) => Some(t),
            _ => None,
        })
        .await
    }

    pub async fn execute(
        &self,
        c: &ConnectionConfig,
        sql: &str,
        page: Page,
        read_only: bool,
        o: RequestOptions,
    ) -> Result<QueryResultPage, HubError> {
        let req = DbDriverRequest::ExecuteQuery {
            config: c.clone(),
            sql: sql.into(),
            limit: page.limit,
            offset: page.offset,
            read_only,
        };
        self.call(req, o, |r| match r {
            DbDriverResponse::QueryResult(p) => Some(p),
            _ => None,
        })
        .await
    }

    /// `(statements, applied, affected_rows)`.
    pub async fn apply_staged(
        &self,
        c: &ConnectionConfig,
        edits: Vec<StagedRowEdit>,
        dry_run: bool,
    ) -> Result<(Vec<String>, bool, u64), HubError> {
        let req = DbDriverRequest::ApplyStagedEdits {
            config: c.clone(),
            edits,
            dry_run,
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::StagedSqlPreview {
                statements,
                applied,
                affected_rows,
            } => Some((statements, applied, affected_rows)),
            _ => None,
        })
        .await
    }

    pub async fn sessions(
        &self,
        c: &ConnectionConfig,
    ) -> Result<Vec<SessionProcessInfo>, HubError> {
        let req = DbDriverRequest::InspectSessions { config: c.clone() };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::Sessions { sessions } => Some(sessions),
            _ => None,
        })
        .await
    }

    pub async fn kill_session(&self, c: &ConnectionConfig, id: &str) -> Result<String, HubError> {
        let req = DbDriverRequest::KillSession {
            config: c.clone(),
            session_id: id.into(),
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::Ok { message, .. } => Some(message),
            _ => None,
        })
        .await
    }

    /// `(next_cursor, keys)`.
    pub async fn scan_keys(
        &self,
        c: &ConnectionConfig,
        pattern: &str,
        cursor: u64,
        count: usize,
    ) -> Result<(u64, Vec<String>), HubError> {
        let req = DbDriverRequest::ScanKeys {
            config: c.clone(),
            pattern: pattern.into(),
            cursor,
            count,
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::KeysPage { next_cursor, keys } => Some((next_cursor, keys)),
            _ => None,
        })
        .await
    }

    pub async fn key_detail(
        &self,
        c: &ConnectionConfig,
        key: &str,
    ) -> Result<KvEntryDetail, HubError> {
        let req = DbDriverRequest::GetKeyDetail {
            config: c.clone(),
            key: key.into(),
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::KeyDetail(d) => Some(d),
            _ => None,
        })
        .await
    }

    pub async fn find_documents(
        &self,
        c: &ConnectionConfig,
        coll: &str,
        filter_json: &str,
        limit: usize,
    ) -> Result<QueryResultPage, HubError> {
        let req = DbDriverRequest::FindDocuments {
            config: c.clone(),
            collection: coll.into(),
            filter_json: filter_json.into(),
            limit,
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::QueryResult(p) => Some(p),
            _ => None,
        })
        .await
    }

    pub async fn aggregate(
        &self,
        c: &ConnectionConfig,
        coll: &str,
        pipeline_json: &str,
    ) -> Result<QueryResultPage, HubError> {
        let req = DbDriverRequest::AggregatePipeline {
            config: c.clone(),
            collection: coll.into(),
            pipeline_json: pipeline_json.into(),
        };
        self.call(req, RequestOptions::default(), |r| match r {
            DbDriverResponse::QueryResult(p) => Some(p),
            _ => None,
        })
        .await
    }

    /// Kills the driver process: an in-flight request returns `Cancelled`; an idle process is
    /// reaped. Returns `false` when nothing was running. The next request respawns.
    pub async fn cancel(&self, driver_id: &str) -> bool {
        let Some(slot) = lock(&self.slots).get(driver_id).cloned() else {
            return false;
        };
        match slot.conn.try_lock() {
            Ok(mut g) => {
                let had = g.is_some();
                slot.clear(&mut g);
                had
            }
            Err(_) => {
                slot.cancel.send_modify(|g| *g = g.wrapping_add(1));
                true
            }
        }
    }

    pub async fn running(&self) -> Vec<DriverProcessInfo> {
        let slots: Vec<Arc<DriverSlot>> = lock(&self.slots).values().cloned().collect();
        let mut out: Vec<DriverProcessInfo> = slots
            .iter()
            .filter_map(|s| {
                let st = lock(&s.stats);
                st.process.as_ref().map(|p| DriverProcessInfo {
                    driver_id: s.driver_id.clone(),
                    pid: p.pid,
                    path: p.path.clone(),
                    started_at: p.started_at,
                    requests: st.requests,
                    stderr_tail: lock(&p.stderr).iter().cloned().collect(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.driver_id.cmp(&b.driver_id));
        out
    }

    /// Cancels in-flight requests, sends `Shutdown` to every driver and reaps the processes.
    pub async fn shutdown_all(&self) {
        let slots: Vec<Arc<DriverSlot>> = lock(&self.slots).values().cloned().collect();
        for slot in slots {
            slot.cancel.send_modify(|g| *g = g.wrapping_add(1));
            let mut g = slot.conn.lock().await;
            if let Some(c) = g.as_mut()
                && !c.poisoned
            {
                graceful_shutdown(c).await;
            }
            slot.clear(&mut g);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::connections::tests::config;
    use crate::secrets::NoSecrets;
    use crate::secrets::tests::MapSecrets;
    use atelier_db_proto::{ConnectionFieldSchema, DbValue, EngineFamily, QueryColumn};

    pub(crate) type Recorded = Arc<StdMutex<Vec<DbDriverRequest>>>;

    pub(crate) fn caps(driver_id: &str) -> DriverCapabilities {
        let sql = !matches!(driver_id, "drv-redis" | "drv-mongodb");
        let field = |key: &str, secret: bool, default: Option<&str>| ConnectionFieldSchema {
            key: key.into(),
            label: key.into(),
            required: false,
            secret,
            default_value: default.map(Into::into),
            placeholder: String::new(),
        };
        DriverCapabilities {
            driver_id: driver_id.into(),
            display_name: driver_id.into(),
            version: "0.1.0".into(),
            engine_family: if sql {
                EngineFamily::Relational
            } else {
                EngineFamily::KeyValue
            },
            supports_sql: sql,
            supports_table_designer: sql,
            supports_structure_diff: sql,
            supports_transactions: sql,
            supports_streaming_cursor: sql,
            supports_explain: sql,
            supports_foreign_keys: sql,
            supports_process_monitor: driver_id != "drv-sqlite",
            supports_kv_browser: driver_id == "drv-redis",
            supports_document_view: driver_id == "drv-mongodb",
            supports_local_files: driver_id == "drv-sqlite",
            connection_fields: vec![
                field("host", false, Some("127.0.0.1")),
                field("port", false, Some("5432")),
                field("password", true, None),
            ],
        }
    }

    /// Scriptable fake driver. `ExecuteQuery` SQL drives the behaviour:
    /// `SLEEP` hangs, `EXIT` closes the stream, `FAIL` errors, `WEIRD` returns `Ok`,
    /// `ROWS <n>` returns `n` rows; anything else echoes one row.
    pub(crate) fn fake_driver(stream: DuplexStream, caps: DriverCapabilities, rec: Recorded) {
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(stream);
            while let Ok(Some(req)) = read_driver_msg::<_, DbDriverRequest>(&mut r).await {
                lock(&rec).push(req.clone());
                let resp = match &req {
                    DbDriverRequest::Capabilities => DbDriverResponse::Capabilities(caps.clone()),
                    DbDriverRequest::Shutdown => {
                        let _ = write_driver_msg(
                            &mut w,
                            &DbDriverResponse::Ok {
                                message: "bye".into(),
                                latency_ms: 0,
                            },
                        )
                        .await;
                        return;
                    }
                    DbDriverRequest::TestConnection { .. } => DbDriverResponse::Ok {
                        message: "ok".into(),
                        latency_ms: 3,
                    },
                    DbDriverRequest::ListSchemas { .. } => DbDriverResponse::Schemas {
                        databases: vec!["main".into()],
                        tables: vec![],
                    },
                    DbDriverRequest::InspectSessions { .. } => DbDriverResponse::Sessions {
                        sessions: ["7", "9"]
                            .iter()
                            .map(|id| SessionProcessInfo {
                                id: (*id).into(),
                                user: "app".into(),
                                host: "127.0.0.1".into(),
                                database: "main".into(),
                                state: "active".into(),
                                duration_ms: 10,
                                blocked_by: (*id == "9").then(|| "7".into()),
                                query_preview: "UPDATE t SET a = 1".into(),
                            })
                            .collect(),
                    },
                    DbDriverRequest::KillSession { session_id, .. }
                        if session_id.starts_with("ok_") =>
                    {
                        DbDriverResponse::Ok {
                            message: format!("killed {session_id}"),
                            latency_ms: 1,
                        }
                    }
                    DbDriverRequest::GetKeyDetail { key, .. } => {
                        DbDriverResponse::KeyDetail(KvEntryDetail {
                            key: key.clone(),
                            key_type: "string".into(),
                            ttl_secs: 60,
                            memory_bytes: Some(32),
                            value_preview: r#"{"email":"alice@corp.io","name":"Alice"}"#.into(),
                        })
                    }
                    DbDriverRequest::FindDocuments { collection, .. }
                    | DbDriverRequest::AggregatePipeline { collection, .. } => {
                        DbDriverResponse::QueryResult(QueryResultPage {
                            columns: vec![QueryColumn {
                                name: "document".into(),
                                type_name: "JSON".into(),
                                comment: None,
                            }],
                            rows: vec![vec![DbValue::Json(
                                r#"{"_id":"1","email":"bob@corp.io","phone":"13812345678","name":"Bob"}"#
                                    .into(),
                            )]],
                            affected_rows: 0,
                            elapsed_ms: 2,
                            has_more: false,
                            executed_sql: collection.clone(),
                        })
                    }
                    DbDriverRequest::ExecuteQuery { sql, limit, .. }
                        if sql.starts_with("SELECT email") =>
                    {
                        // Over-delivers (`limit + 5` rows) so callers' truncation is observable.
                        DbDriverResponse::QueryResult(QueryResultPage {
                            columns: ["id", "email", "note"]
                                .iter()
                                .map(|n| QueryColumn {
                                    name: (*n).into(),
                                    type_name: "TEXT".into(),
                                    comment: None,
                                })
                                .collect(),
                            rows: (0..*limit as i64 + 5)
                                .map(|i| {
                                    vec![
                                        DbValue::Int64(i),
                                        DbValue::Text(format!("user{i}@corp.io")),
                                        DbValue::Text("call 13800001111".into()),
                                    ]
                                })
                                .collect(),
                            affected_rows: 0,
                            elapsed_ms: 1,
                            has_more: true,
                            executed_sql: sql.clone(),
                        })
                    }
                    DbDriverRequest::ExecuteQuery { sql, .. } => match sql.as_str() {
                        "SLEEP" => {
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            continue;
                        }
                        "EXIT" => return,
                        "FAIL" => DbDriverResponse::Error {
                            code: codes::QUERY_FAILED.into(),
                            message: "boom password=hunter2".into(),
                        },
                        s if s.starts_with("FAIL ") => DbDriverResponse::Error {
                            code: codes::QUERY_FAILED.into(),
                            message: format!("syntax error at or near: {s}"),
                        },
                        "WEIRD" => DbDriverResponse::Ok {
                            message: "?".into(),
                            latency_ms: 0,
                        },
                        s => {
                            let n = s
                                .strip_prefix("ROWS ")
                                .and_then(|n| n.parse().ok())
                                .unwrap_or(1);
                            DbDriverResponse::QueryResult(QueryResultPage {
                                columns: vec![QueryColumn {
                                    name: "v".into(),
                                    type_name: "TEXT".into(),
                                    comment: None,
                                }],
                                rows: (0..n).map(|i| vec![DbValue::Int64(i)]).collect(),
                                affected_rows: 0,
                                elapsed_ms: 1,
                                has_more: false,
                                executed_sql: s.into(),
                            })
                        }
                    },
                    other => DbDriverResponse::Error {
                        code: codes::UNSUPPORTED.into(),
                        message: op_name(other).into(),
                    },
                };
                if write_driver_msg(&mut w, &resp).await.is_err() {
                    return;
                }
            }
        });
    }

    pub(crate) fn test_cfg() -> DriverHubConfig {
        let mut cfg = DriverHubConfig {
            include_exe_dir: false,
            idle_shutdown_after: None,
            handshake_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        for d in [
            "drv-sqlite",
            "drv-postgres",
            "drv-redis",
            "drv-mongodb",
            "drv-mysql",
            "drv-clickhouse",
        ] {
            cfg.overrides
                .insert(d.into(), PathBuf::from(format!("/fake/{d}")));
        }
        cfg
    }

    pub(crate) fn fake_hub_with(
        cfg: DriverHubConfig,
        secrets: Arc<dyn SecretSource>,
    ) -> (DriverHub, Arc<InMemorySpawner>, Recorded) {
        let rec: Recorded = Arc::default();
        let r2 = rec.clone();
        let spawner = Arc::new(InMemorySpawner::new(move |id, s| {
            fake_driver(s, caps(id), r2.clone())
        }));
        let hub = DriverHub::new(cfg, secrets).with_spawner(spawner.clone());
        (hub, spawner, rec)
    }

    pub(crate) fn fake_hub() -> (DriverHub, Arc<InMemorySpawner>, Recorded) {
        fake_hub_with(test_cfg(), Arc::new(NoSecrets))
    }

    fn count(rec: &Recorded, pred: impl Fn(&DbDriverRequest) -> bool) -> usize {
        lock(rec).iter().filter(|r| pred(r)).count()
    }

    #[tokio::test]
    async fn rebuild_lease_excludes_other_calls_and_discards_unfinished_process() {
        let (hub, spawner, _) = fake_hub();
        let cfg = config("c", "drv-sqlite", "dev");
        let mut lease = hub.sqlite_rebuild_lease(&cfg).await.unwrap();
        lease.execute("BEGIN", Page::default()).await.unwrap();
        let other = hub.test_connection(&cfg);
        tokio::pin!(other);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut other)
                .await
                .is_err()
        );
        assert_eq!(hub.total_requests(), 1);
        drop(lease);
        other.await.unwrap();
        assert_eq!(spawner.spawn_count(), 2);
    }

    #[test]
    fn codes_match_contract() {
        assert_eq!(codes::ALL.len(), 11);
        assert!(
            codes::ALL
                .iter()
                .all(|c| c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'))
        );
    }

    #[tokio::test]
    async fn handshake_caches_capabilities_and_executes() {
        let (hub, spawner, rec) = fake_hub();
        let c = config("c", "drv-sqlite", "dev");
        let caps = hub.capabilities("drv-sqlite").await.unwrap();
        assert_eq!(caps.driver_id, "drv-sqlite");
        assert_eq!(hub.test_connection(&c).await.unwrap(), ("ok".into(), 3));
        let page = hub
            .execute(
                &c,
                "ROWS 3",
                Page::default(),
                true,
                RequestOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 3);
        assert_eq!(spawner.spawn_count(), 1);
        assert_eq!(
            count(&rec, |r| matches!(r, DbDriverRequest::Capabilities)),
            1
        );
        let running = hub.running().await;
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].requests, 2);
        assert_eq!(hub.total_requests(), 2);
        assert_eq!(running[0].path, PathBuf::from("/fake/drv-sqlite"));
    }

    #[tokio::test]
    async fn handshake_rejects_wrong_driver_id_and_silence() {
        let spawner = Arc::new(InMemorySpawner::new(|id, s| {
            let mut c = caps(id);
            c.driver_id = "drv-impostor".into();
            fake_driver(s, c, Arc::default())
        }));
        let hub = DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner);
        let err = hub.capabilities("drv-sqlite").await.unwrap_err();
        assert!(
            matches!(&err, HubError::Handshake { reason, .. } if reason.contains("drv-impostor")),
            "{err}"
        );
        assert!(hub.running().await.is_empty());

        let silent = Arc::new(InMemorySpawner::new(|_, s| {
            tokio::spawn(async move {
                let _keep = s;
                tokio::time::sleep(Duration::from_secs(3600)).await;
            });
        }));
        let mut cfg = test_cfg();
        cfg.handshake_timeout = Duration::from_millis(100);
        let hub = DriverHub::new(cfg, Arc::new(NoSecrets)).with_spawner(silent);
        assert!(matches!(
            hub.capabilities("drv-sqlite").await,
            Err(HubError::Handshake { .. })
        ));
    }

    #[tokio::test]
    async fn timeout_kills_and_next_request_respawns() {
        let (hub, spawner, _) = fake_hub();
        let c = config("c", "drv-sqlite", "dev");
        let err = hub
            .execute(
                &c,
                "SLEEP",
                Page::default(),
                true,
                RequestOptions {
                    timeout: Some(Duration::from_millis(100)),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HubError::Timeout { .. }), "{err}");
        assert!(hub.running().await.is_empty());
        assert_eq!(spawner.spawn_count(), 1);
        hub.execute(
            &c,
            "SELECT 1",
            Page::default(),
            true,
            RequestOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(spawner.spawn_count(), 2);
    }

    #[tokio::test]
    async fn cancel_interrupts_in_flight_request() {
        let (hub, spawner, _) = fake_hub();
        let hub = Arc::new(hub);
        let c = config("c", "drv-sqlite", "dev");
        hub.capabilities("drv-sqlite").await.unwrap();
        let h2 = hub.clone();
        let c2 = c.clone();
        let task = tokio::spawn(async move {
            h2.execute(
                &c2,
                "SLEEP",
                Page::default(),
                true,
                RequestOptions::default(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        assert!(hub.cancel("drv-sqlite").await);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(res, Err(HubError::Cancelled { .. })), "{res:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        // Idle cancel reaps the process; nothing left to cancel afterwards.
        hub.execute(
            &c,
            "SELECT 1",
            Page::default(),
            true,
            RequestOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(spawner.spawn_count(), 2);
        assert!(hub.cancel("drv-sqlite").await);
        assert!(!hub.cancel("drv-sqlite").await);
        assert!(!hub.cancel("drv-unknown").await);
    }

    #[tokio::test]
    async fn dropped_request_future_poisons_connection() {
        let (hub, spawner, _) = fake_hub();
        let c = config("c", "drv-sqlite", "dev");
        let fut = hub.execute(
            &c,
            "SLEEP",
            Page::default(),
            true,
            RequestOptions::default(),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), fut)
                .await
                .is_err()
        );
        hub.execute(
            &c,
            "SELECT 1",
            Page::default(),
            true,
            RequestOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            spawner.spawn_count(),
            2,
            "desynchronised process must be replaced"
        );
    }

    #[tokio::test]
    async fn error_mapping() {
        let (hub, spawner, _) = fake_hub();
        let c = config("c", "drv-sqlite", "dev");
        let ro = RequestOptions::default();
        match hub
            .execute(&c, "FAIL", Page::default(), true, ro)
            .await
            .unwrap_err()
        {
            HubError::Driver { code, message } => {
                assert_eq!(code, codes::QUERY_FAILED);
                assert!(!message.contains("hunter2"), "{message}");
            }
            other => panic!("{other}"),
        }
        assert!(matches!(
            hub.execute(&c, "WEIRD", Page::default(), true, ro).await,
            Err(HubError::Protocol(_))
        ));
        assert!(matches!(
            hub.describe_table(&c, "t").await,
            Err(HubError::Unsupported {
                op: "describe_table",
                ..
            })
        ));
        assert!(matches!(
            hub.execute(&c, "EXIT", Page::default(), true, ro).await,
            Err(HubError::DriverExited { .. })
        ));
        assert!(hub.running().await.is_empty());
        hub.list_schemas(&c).await.unwrap();
        assert_eq!(spawner.spawn_count(), 2);
        assert!(matches!(
            hub.request(DbDriverRequest::Shutdown, ro).await,
            Err(HubError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn sessions_decode_over_frames() {
        let (hub, _, rec) = fake_hub();
        let pg = config("p", "drv-postgres", "dev");
        let sessions = hub.sessions(&pg).await.unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].blocked_by, None);
        assert_eq!(sessions[1].blocked_by.as_deref(), Some("7"));
        assert_eq!(
            count(&rec, |r| matches!(
                r,
                DbDriverRequest::InspectSessions { .. }
            )),
            1
        );
        assert_eq!(hub.test_connection(&pg).await.unwrap(), ("ok".into(), 3));
    }

    #[tokio::test]
    async fn stderr_is_redacted_and_bounded_per_line() {
        let mut input =
            b"ok line\r\nconnect postgres://app:hunter2@db failed\npassword=hunter2 x\n".to_vec();
        input.extend(std::iter::repeat_n(b'a', 1 << 20));
        input.extend(b" password=hunter2\nlast");
        let tail: StderrTail = Arc::default();
        read_stderr(Box::new(std::io::Cursor::new(input)), tail.clone(), 10).await;
        let lines: Vec<String> = lock(&tail).iter().cloned().collect();
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0], "ok line");
        assert!(lines.iter().all(|l| !l.contains("hunter2")), "{lines:?}");
        assert!(lines[3].len() <= STDERR_LINE_MAX + 20);
        assert!(lines[3].ends_with("[truncated]"));
        assert_eq!(lines[4], "last");
    }

    struct StderrSpawner(InMemorySpawner, Vec<u8>);

    impl DriverSpawner for StderrSpawner {
        fn spawn(&self, driver_id: &str, path: &Path) -> std::io::Result<SpawnedDriver> {
            let mut d = self.0.spawn(driver_id, path)?;
            d.stderr = Some(Box::new(std::io::Cursor::new(self.1.clone())));
            Ok(d)
        }
    }

    #[tokio::test]
    async fn running_never_returns_raw_stderr() {
        let rec: Recorded = Arc::default();
        let r2 = rec.clone();
        let spawner = Arc::new(StderrSpawner(
            InMemorySpawner::new(move |id, s| fake_driver(s, caps(id), r2.clone())),
            format!(
                "warn: auth failed for password=hunter2\nAUTH default hunter2\nPASSWORD 'hunter2{}",
                "x".repeat(STDERR_LINE_MAX)
            )
            .into_bytes(),
        ));
        let hub = DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_spawner(spawner);
        hub.test_connection(&config("p", "drv-postgres", "dev"))
            .await
            .unwrap();
        let mut tail = Vec::new();
        for _ in 0..50 {
            tail = hub.running().await[0].stderr_tail.clone();
            if tail.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[2], "[redacted] [truncated]");
        assert!(tail.iter().all(|l| !l.contains("hunter2")));
    }

    #[tokio::test]
    async fn request_refuses_plaintext_credentials_before_spawning() {
        let (hub, spawner, rec) = fake_hub();
        let mut c = config("p", "drv-postgres", "dev");
        c.params.insert("password".into(), "hunter2-hub".into());
        let req = DbDriverRequest::TestConnection { config: c.clone() };
        let err = hub
            .request(req, RequestOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, HubError::Secret(ref m) if !m.contains("hunter2")),
            "{err:?}"
        );
        assert_eq!(spawner.spawn_count(), 0);
        let mut m = config("m", "drv-mongodb", "dev");
        m.params.insert(
            "uri".into(),
            "mongodb://h/?tlsCertificateKeyFilePassword=hunter2-uri".into(),
        );
        assert!(matches!(
            hub.test_connection(&m).await,
            Err(HubError::Secret(_))
        ));
        assert!(lock(&rec).is_empty(), "nothing reached a driver");
    }

    #[tokio::test]
    async fn demo_configs_are_initialised_write_capable_once_per_process() {
        let (hub, spawner, rec) = fake_hub();
        let mut demo = config(crate::connections::DEMO_CONNECTION_ID, "drv-sqlite", "dev");
        demo.params.insert("path".into(), "/tmp/demo.sqlite".into());
        demo.params.insert("demo_seed".into(), "true".into());
        let ops = |rec: &Recorded| -> Vec<&'static str> {
            lock(rec)
                .iter()
                .filter(|r| !matches!(r, DbDriverRequest::Capabilities))
                .map(op_name)
                .collect()
        };
        let read = || {
            hub.execute(
                &demo,
                "ROWS 1",
                Page::default(),
                true,
                RequestOptions::default(),
            )
        };
        read().await.unwrap();
        read().await.unwrap();
        assert_eq!(
            ops(&rec),
            ["test_connection", "execute_query", "execute_query"]
        );
        assert!(lock(&rec).iter().all(|r| match r {
            DbDriverRequest::TestConnection { config } => !config.read_only,
            _ => true,
        }));

        hub.shutdown_all().await;
        lock(&rec).clear();
        read().await.unwrap();
        assert_eq!(spawner.spawn_count(), 2);
        assert_eq!(
            ops(&rec),
            ["test_connection", "execute_query"],
            "new process, new init"
        );

        lock(&rec).clear();
        let mut ro = demo.clone();
        ro.read_only = true;
        hub.execute(
            &ro,
            "ROWS 1",
            Page::default(),
            true,
            RequestOptions::default(),
        )
        .await
        .unwrap();
        let mut plain = demo.clone();
        plain.id = "other".into();
        hub.list_schemas(&plain).await.unwrap();
        assert_eq!(
            ops(&rec),
            ["execute_query", "list_schemas"],
            "writable initialization is reserved for the built-in SQLite demo"
        );
    }

    #[tokio::test]
    async fn kill_session_refused_on_read_only_connections() {
        let (hub, _, rec) = fake_hub();
        let mut pg = config("p", "drv-postgres", "prod");
        pg.read_only = true;
        let err = hub.kill_session(&pg, "42").await.unwrap_err();
        assert!(
            matches!(err, HubError::Driver { ref code, .. } if code == codes::READ_ONLY_VIOLATION),
            "{err:?}"
        );
        assert_eq!(
            count(&rec, |r| matches!(r, DbDriverRequest::KillSession { .. })),
            0
        );
        pg.read_only = false;
        assert!(matches!(
            hub.kill_session(&pg, "42").await,
            Err(HubError::Unsupported { .. })
        ));
        assert_eq!(
            count(&rec, |r| matches!(r, DbDriverRequest::KillSession { .. })),
            1
        );
    }

    #[tokio::test]
    async fn capability_precheck_sends_nothing() {
        let (hub, _, rec) = fake_hub();
        let sqlite = config("s", "drv-sqlite", "dev");
        assert!(matches!(
            hub.sessions(&sqlite).await,
            Err(HubError::Unsupported {
                op: "inspect_sessions",
                ..
            })
        ));
        assert!(matches!(
            hub.kill_session(&sqlite, "1").await,
            Err(HubError::Unsupported { .. })
        ));
        let pg = config("p", "drv-postgres", "dev");
        assert!(matches!(
            hub.scan_keys(&pg, "*", 0, 10).await,
            Err(HubError::Unsupported {
                op: "scan_keys",
                ..
            })
        ));
        assert!(matches!(
            hub.find_documents(&pg, "c", "{}", 10).await,
            Err(HubError::Unsupported { .. })
        ));
        let mongo = config("m", "drv-mongodb", "dev");
        assert!(matches!(
            hub.apply_staged(&mongo, vec![], true).await,
            Err(HubError::Unsupported { .. })
        ));
        assert_eq!(
            count(&rec, |r| !matches!(r, DbDriverRequest::Capabilities)),
            0
        );
        // Supported ops do reach the driver.
        assert!(matches!(
            hub.kill_session(&pg, "1").await,
            Err(HubError::Unsupported {
                op: "kill_session",
                ..
            })
        ));
        assert_eq!(
            count(&rec, |r| matches!(r, DbDriverRequest::KillSession { .. })),
            1
        );
    }

    #[tokio::test]
    async fn credentials_are_injected_and_private_keys_stripped() {
        let secrets = Arc::new(MapSecrets(HashMap::from([(
            "sec_pg".into(),
            "hunter2".into(),
        )])));
        let (hub, _, rec) = fake_hub_with(test_cfg(), secrets);
        let mut c = config("p", "drv-postgres", "prod");
        c.params
            .insert("password_secret_id".into(), "sec_pg".into());
        c.params.insert("atelier.group".into(), "x".into());
        hub.test_connection(&c).await.unwrap();
        let sent = lock(&rec)
            .iter()
            .find_map(|r| match r {
                DbDriverRequest::TestConnection { config } => Some(config.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(sent.params["password"], "hunter2");
        assert!(!sent.params.contains_key("password_secret_id"));
        assert!(!sent.params.contains_key("atelier.group"));
        assert_eq!(
            c.params["password_secret_id"], "sec_pg",
            "caller's config untouched"
        );

        // Sidecar mode: no secret channel.
        let (hub, _, rec) = fake_hub();
        let err = hub.test_connection(&c).await.unwrap_err();
        assert!(
            matches!(&err, HubError::Secret(m) if m.contains("sidecar")),
            "{err}"
        );
        assert_eq!(
            count(&rec, |r| matches!(
                r,
                DbDriverRequest::TestConnection { .. }
            )),
            0
        );

        // URI with embedded credentials never leaves the hub.
        let mut m = config("m", "drv-mongodb", "dev");
        m.params.insert("uri".into(), "mongodb://u:pw@h".into());
        let err = hub.test_connection(&m).await.unwrap_err();
        assert!(matches!(err, HubError::Secret(_)) && !err.to_string().contains("pw@"));
    }

    struct FixedTunnel;
    impl TunnelProvider for FixedTunnel {
        fn open(
            &self,
            host_id: &str,
            host: &str,
            port: u16,
        ) -> BoxFuture<'static, anyhow::Result<(String, u16)>> {
            let ok = host_id == "bastion" && host == "10.0.0.5" && port == 5432;
            Box::pin(async move {
                anyhow::ensure!(ok, "unexpected tunnel target");
                Ok(("127.0.0.1".to_string(), 40_000))
            })
        }
    }

    #[tokio::test]
    async fn tunnel_rewrites_host_and_port() {
        let (hub, _, rec) = fake_hub();
        let mut c = config("p", "drv-postgres", "dev");
        c.ssh_tunnel_host_id = Some("bastion".into());
        c.params.insert("host".into(), "10.0.0.5".into());
        assert!(matches!(
            hub.test_connection(&c).await,
            Err(HubError::Tunnel(_))
        ));
        let hub = hub.with_tunnels(Arc::new(FixedTunnel));
        hub.test_connection(&c).await.unwrap();
        let sent = lock(&rec)
            .iter()
            .rev()
            .find_map(|r| match r {
                DbDriverRequest::TestConnection { config } => Some(config.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            (sent.params["host"].as_str(), sent.params["port"].as_str()),
            ("127.0.0.1", "40000")
        );
    }

    struct FakeInstaller {
        path: PathBuf,
        calls: AtomicU64,
    }
    impl DriverInstaller for FakeInstaller {
        fn installed_path(&self, _: &str) -> Option<PathBuf> {
            None
        }
        fn install(&self, _: &str) -> BoxFuture<'static, anyhow::Result<PathBuf>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let p = self.path.clone();
            Box::pin(async move { Ok(p) })
        }
    }

    #[tokio::test]
    async fn locate_search_dirs_and_install_once() {
        let dir = crate::connections::tests::temp_dir();
        let bin = dir.join(format!("drv-fake{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&bin, b"").unwrap();
        let mut cfg = test_cfg();
        let hub = DriverHub::new(cfg.clone(), Arc::new(NoSecrets));
        assert!(matches!(
            hub.locate("drv-fake"),
            Err(HubError::DriverMissing { .. })
        ));
        assert!(matches!(
            hub.locate("../etc/passwd"),
            Err(HubError::DriverMissing { .. })
        ));
        assert_eq!(
            hub.locate("drv-sqlite").unwrap(),
            PathBuf::from("/fake/drv-sqlite")
        );
        cfg.search_dirs.push(dir.clone());
        let hub = DriverHub::new(cfg.clone(), Arc::new(NoSecrets));
        assert_eq!(hub.locate("drv-fake").unwrap(), bin);

        let installed = dir.join("installed-drv");
        std::fs::write(&installed, b"").unwrap();
        let installer = Arc::new(FakeInstaller {
            path: installed.clone(),
            calls: AtomicU64::new(0),
        });
        let hub = DriverHub::new(test_cfg(), Arc::new(NoSecrets)).with_installer(installer.clone());
        assert!(matches!(
            hub.locate("drv-nonexistent"),
            Err(HubError::DriverMissing { .. })
        ));
        assert_eq!(
            hub.ensure_installed("drv-nonexistent").await.unwrap(),
            installed
        );
        assert_eq!(
            hub.ensure_installed("drv-nonexistent").await.unwrap(),
            installed
        );
        assert_eq!(hub.locate("drv-nonexistent").unwrap(), installed);
        assert_eq!(installer.calls.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn idle_reaper_and_shutdown_all() {
        let mut cfg = test_cfg();
        cfg.idle_shutdown_after = Some(Duration::from_millis(100));
        let (hub, _, rec) = fake_hub_with(cfg, Arc::new(NoSecrets));
        let c = config("c", "drv-sqlite", "dev");
        hub.test_connection(&c).await.unwrap();
        assert_eq!(hub.running().await.len(), 1);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(hub.running().await.is_empty());
        assert_eq!(count(&rec, |r| matches!(r, DbDriverRequest::Shutdown)), 1);

        let (hub, _, rec) = fake_hub();
        hub.test_connection(&c).await.unwrap();
        hub.test_connection(&config("p", "drv-postgres", "dev"))
            .await
            .unwrap();
        assert_eq!(hub.running().await.len(), 2);
        hub.shutdown_all().await;
        assert!(hub.running().await.is_empty());
        assert_eq!(count(&rec, |r| matches!(r, DbDriverRequest::Shutdown)), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_spawner_guards_real_child() {
        // `cat` echoes our request frame back, which is not a valid response: the handshake
        // must fail and the guarded child must be reaped.
        let Some(cat) = ["/bin/cat", "/usr/bin/cat"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        else {
            return;
        };
        let mut cfg = test_cfg();
        cfg.overrides.insert("drv-cat".into(), cat);
        let hub = DriverHub::new(cfg, Arc::new(NoSecrets));
        let err = hub.capabilities("drv-cat").await.unwrap_err();
        assert!(matches!(err, HubError::Handshake { .. }), "{err}");
        assert!(hub.running().await.is_empty());
    }

    #[tokio::test]
    async fn test_connection_with_ephemeral_secret_injects_without_vault_lookup() {
        let (hub, _, rec) = fake_hub_with(test_cfg(), Arc::new(NoSecrets));
        let mut c = config("new-pg", "drv-postgres", "dev");
        c.params
            .insert("password_secret_id".into(), "unreachable_vault_id".into());
        let (msg, _) = hub
            .test_connection_with_ephemeral_secret(
                &c,
                "password",
                Some(SecretValue::new("ephemeral_pw")),
            )
            .await
            .unwrap();
        assert_eq!(msg, "ok");
        let sent_pw = rec.lock().unwrap().iter().find_map(|r| match r {
            DbDriverRequest::TestConnection { config } => config.params.get("password").cloned(),
            _ => None,
        });
        assert_eq!(sent_pw.as_deref(), Some("ephemeral_pw"));
    }
}
