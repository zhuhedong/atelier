//! Track D: Formal GPUI Database Studio view (`views/database.rs`) backed by real `mod-db`.
//!
//! Architecture & Security Red-Lines (RFC-04 + PLAN.md Track D):
//! - Zero heavy DB drivers linked into `atelier-desktop`: all engine access flows through
//!   `mod_db::DbWorkbench` -> `mod_db::DriverHub` -> external `drv-*` Sidecar binaries.
//! - Credentials are stored exclusively in `atelier-vault` (`SecretScope::Db`, fetched via
//!   `VaultSecretSource` with `PermissionScope::VaultDb`); plaintext secrets never hit disk.
//! - Optional SSH tunnel routing implements `mod_db::TunnelProvider` via `mod_ssh::TunnelBroker`.
//! - Prod guardrails: 2px red indicator, one-click Read-Only lock, Demo Masking toggle,
//!   static blocking of unbounded DML / destructive DDL, two-step confirmation for Prod writes.
//! - Pencil-draft UX (v3 design): SQL dispatched from Knowledge Runbooks or AI SQL Assistant
//!   appears with a brass draft indicator & provenance label and NEVER auto-executes.

use crate::app::{
    AtelierApp, MainSection, RecentActivityItem, RecentActivityTarget, ResizeTarget, SettingsTab,
};
use crate::icons::{Icon, icon_12, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, format_thousands, mono_font_family};
use crate::ui::{
    BtnKind, DropdownItem, bare_input_slot, bare_textarea, browse_icon_btn, env_badge,
    icon_btn_tip, kbd_on_pri, pencil_label, pick_file_for, pick_save_file_for, prod_tick,
    read_selected_text, resize_divider_h, resize_divider_v, seg_container, seg_item,
    sidebar_filter_box, sidebar_project_filter_row, sidebar_row, tip, toggle_switch, toolbar,
    v3_btn, v3_btn_state, v3_input, v3_input_sm, v3_select, v3_textarea, with_context_menu,
};
use atelier_ai::RemoteAiClient;
use atelier_db_proto::{
    ColumnDef, ConnectionConfig, DbValue, QueryResultPage, SessionProcessInfo, StagedRowEdit,
    TableSchema,
};
use atelier_host_core::{AppPaths, TaskStatus, project_matches};
use atelier_modman::{ModManConfig, ModuleManager};
use atelier_protocol::{EnvironmentLevel, PermissionScope};
use atelier_vault::{SecretScope, SecretValue, VaultManager};
use futures_util::future::BoxFuture;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::menu::PopupMenuItem;
use gpui_component::notification::NotificationType;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{RopeExt as _, h_flex, v_flex};
use mod_db::ai_sql::{AiSqlAnswer, AiSqlContext, AiSqlOptions, ask as ask_ai_sql, build_chat_request};
use mod_db::connections::{AiSampleMode, DEMO_CONNECTION_ID, DbConnectionEntry, env_level};
use mod_db::devkit::codegen::{CodegenOptions, CodegenTarget, generate_entity};
use mod_db::devkit::er::{ErGraph, build_er_graph};
use mod_db::devkit::export::{ExportFormat, Exporter, copy_as_in_list, copy_as_insert};
use mod_db::devkit::faker::{FakerLocale, FakerSpec, generate_rows};
use mod_db::driver_hub::{
    DriverHub, DriverHubConfig, DriverInstaller, Page, SchemaSnapshot, TunnelProvider,
};
use mod_db::kv_browser::KeyTree;
use mod_db::safety::audit::{AuditEntry, AuditOutcome};
use mod_db::safety::guard::SafetyReason;
use mod_db::safety::inspector::{DecodedView, InspectorField};
use mod_db::safety::masking::MaskingPolicy;
use mod_db::safety::splitter::split_sql;
use mod_db::schema_diff::data_diff::{
    DataDiff, DataDiffOptions, diff_table_data, plan_data_sync,
};
use mod_db::schema_diff::ddl::create_table_sql;
use mod_db::schema_diff::structure::{
    DiffOptions, SchemaDiff, SyncPlan, TableDiff, diff_schemas, plan_structure_sync,
};
use mod_db::schema_diff::transfer::{
    TransferJob, TransferMode, TransferProgress, TransferReport,
};
use mod_db::secrets::VaultSecretSource;
use mod_db::workbench::{DbWorkbench, ObjectHit, RunOptions, ScriptRun, StagedPreview, StatementOutcome};
use mod_db::Dialect;
use mod_ssh::{AuthMethod, LiveSshSession, SshAssetStore, SshAuthSecret, TunnelBroker};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use tokio::sync::Notify;
use zeroize::Zeroizing;

/// Supported external dynamic driver Sidecars (`crates/drivers/drv-*`).
pub const SUPPORTED_DRIVERS: &[(&str, &str)] = &[
    ("drv-sqlite", "SQLite"),
    ("drv-postgres", "PostgreSQL"),
    ("drv-mysql", "MySQL"),
    ("drv-redis", "Redis"),
    ("drv-clickhouse", "ClickHouse"),
    ("drv-mongodb", "MongoDB"),
];

/// Supported PostgreSQL `sslmode` choices.
pub const PG_SSL_MODES: &[&str] = &["disable", "prefer", "require", "verify-ca", "verify-full"];

/// Supported MySQL `ssl_mode` choices.
pub const MYSQL_SSL_MODES: &[&str] = &["disabled", "preferred", "required"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbSubTab {
    Query,
    Designer,
    StructureDiff,
    DataDiff,
    DataTransfer,
    ErDiagram,
    Codegen,
    FakerExport,
    Audit,
    AiSql,
    SessionsKv,
}

impl DbSubTab {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Query, "查询"),
        (Self::Designer, "表设计"),
        (Self::StructureDiff, "结构对比"),
        (Self::DataDiff, "数据对比"),
        (Self::DataTransfer, "数据迁移"),
        (Self::ErDiagram, "ER 图"),
        (Self::Codegen, "实体代码"),
        (Self::FakerExport, "测试数据与导出"),
        (Self::Audit, "历史"),
        (Self::AiSql, "AI 助手"),
        (Self::SessionsKv, "会话与键值"),
    ];

    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(t, _)| *t == self)
            .map(|(_, l)| *l)
            .unwrap_or("查询")
    }
}

#[derive(Debug, Clone)]
pub struct SqlQueryTab {
    pub id: String,
    pub title: String,
    pub sql: String,
    pub draft_source: Option<String>,
    pub last_result: Option<QueryResultPage>,
    pub dirty: bool,
}

#[derive(Debug, Clone)]
pub struct PendingDbConfirm {
    pub conn_id: String,
    pub tab_id: String,
    pub sql: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionsKvSubView {
    Primary,
    Sessions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlCompletionItem {
    pub label: String,
    pub detail: String,
    pub is_table: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlHighlightKind {
    Keyword,
    StringLit,
    Number,
    Comment,
    Ident,
    Punct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Like,
    IsNull,
    IsNotNull,
}

impl FilterOp {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Eq, "="),
        (Self::Ne, "!="),
        (Self::Gt, ">"),
        (Self::Lt, "<"),
        (Self::Like, "LIKE"),
        (Self::IsNull, "IS NULL"),
        (Self::IsNotNull, "IS NOT NULL"),
    ];

    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(op, _)| *op == self)
            .map(|(_, l)| *l)
            .unwrap_or("=")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormatChoice {
    Csv,
    Json,
    Jsonl,
    SqlInsert,
    Markdown,
}

impl ExportFormatChoice {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Csv, "CSV"),
        (Self::Json, "JSON"),
        (Self::Jsonl, "JSONL"),
        (Self::SqlInsert, "SQL INSERT"),
        (Self::Markdown, "Markdown"),
    ];
}

/// Bridges `mod-db`'s `DriverInstaller` trait to `atelier-modman` installed modules dir.
struct ModManDriverInstaller {
    modules_dir: PathBuf,
    modman_cfg: ModManConfig,
}

impl DriverInstaller for ModManDriverInstaller {
    fn installed_path(&self, driver_id: &str) -> Option<PathBuf> {
        let mgr = ModuleManager::open(&self.modules_dir, self.modman_cfg.clone()).ok()?;
        let rec = mgr.get_installed(driver_id)?;
        rec.binary_path.is_file().then(|| rec.binary_path.clone())
    }

    fn install(&self, driver_id: &str) -> BoxFuture<'static, anyhow::Result<PathBuf>> {
        let label = driver_short_label(driver_id);
        Box::pin(async move {
            anyhow::bail!("尚未安装 {label} 驱动，请前往「设置 → 模块」安装")
        })
    }
}

/// Active SSH tunnel cache implementing `mod_db::TunnelProvider` via `mod_ssh::TunnelBroker`.
struct SshTunnelBridge {
    ssh_assets_path: PathBuf,
    vault: Arc<Mutex<VaultManager>>,
    /// Keeps active `(ssh_host_id, target_host, target_port) -> (local_port, broker, session)` alive.
    #[allow(clippy::type_complexity)]
    active: Arc<Mutex<HashMap<(String, String, u16), (u16, Arc<TunnelBroker>, LiveSshSession)>>>,
}

impl SshTunnelBridge {
    fn new(ssh_assets_path: PathBuf, vault: Arc<Mutex<VaultManager>>) -> Self {
        Self {
            ssh_assets_path,
            vault,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Evicts any cached tunnel associated with `ssh_host_id` and reclaims its local listener.
    fn evict_for_host(&self, ssh_host_id: &str, runtime: &tokio::runtime::Runtime) {
        let removed: Vec<Arc<TunnelBroker>> = if let Ok(mut map) = self.active.lock() {
            let keys: Vec<_> = map
                .keys()
                .filter(|(hid, _, _)| hid == ssh_host_id)
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|(_, broker, _)| broker))
                .collect()
        } else {
            Vec::new()
        };
        if !removed.is_empty() {
            runtime.spawn(async move {
                for broker in removed {
                    let _ = broker.reclaim_for_module("mod-db").await;
                }
            });
        }
    }
}

impl TunnelProvider for SshTunnelBridge {
    fn open(
        &self,
        ssh_host_id: &str,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, anyhow::Result<(String, u16)>> {
        let ssh_id = ssh_host_id.to_owned();
        let target_host = host.to_owned();
        let assets_path = self.ssh_assets_path.clone();
        let vault = self.vault.clone();
        let active = self.active.clone();

        Box::pin(async move {
            let cache_key = (ssh_id.clone(), target_host.clone(), port);
            let cached = active.lock().ok().and_then(|map| {
                map.get(&cache_key)
                    .map(|(lp, broker, sess)| (*lp, broker.clone(), sess.handle()))
            });
            if let Some((local_port, broker, handle)) = cached {
                let alive = !handle.is_closed() && !broker.list_tunnels().await.is_empty();
                if alive {
                    return Ok(("127.0.0.1".into(), local_port));
                }
                // Evict stale/dead tunnel and reclaim its local TCP listener before reconnecting.
                if let Ok(mut map) = active.lock() {
                    map.remove(&cache_key);
                }
                let _ = broker.reclaim_for_module("mod-db").await;
            }

            let store = SshAssetStore::load_or_starter(&assets_path)
                .unwrap_or_else(|_| SshAssetStore::starter_assets());
            let ssh_host = store
                .hosts
                .iter()
                .find(|h| h.id == ssh_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("未找到指定的 SSH 跳板机资产"))?;
            let ssh_gateway = ssh_host
                .gateway_id
                .as_deref()
                .and_then(|gid| store.find_gateway(gid))
                .cloned();
            let ssh_profile = ssh_host
                .auth_profile_id
                .as_deref()
                .and_then(|aid| store.find_auth(aid));

            let secret_val = ssh_profile
                .and_then(|a| a.secret_id.as_deref())
                .and_then(|sid| {
                    vault.lock().ok().and_then(|mut v| {
                        let _ = v.check_idle_lock();
                        if v.is_locked() {
                            let _ = v.try_auto_unlock_with_os_keyring();
                        }
                        v.get_secret_for_module(sid, &[PermissionScope::VaultSsh])
                            .ok()
                            .map(|sv| Zeroizing::new(sv.expose().to_owned()))
                    })
                });

            let ssh_auth = if matches!(ssh_profile.map(|p| p.method), Some(AuthMethod::SshAgent)) {
                SshAuthSecret::SshAgent
            } else if matches!(ssh_profile.map(|p| p.method), Some(AuthMethod::VaultKey)) {
                SshAuthSecret::PrivateKey {
                    pem: secret_val.unwrap_or_else(|| Zeroizing::new(String::new())),
                    passphrase: None,
                }
            } else if let Some(ref key_path) = ssh_host.identity_file
                && let Ok(pem) = std::fs::read_to_string(key_path)
            {
                SshAuthSecret::PrivateKey {
                    pem: Zeroizing::new(pem),
                    passphrase: secret_val,
                }
            } else {
                SshAuthSecret::Password(
                    secret_val.unwrap_or_else(|| Zeroizing::new(String::new())),
                )
            };

            let session = LiveSshSession::connect_host(
                &ssh_host,
                ssh_gateway.as_ref(),
                ssh_auth,
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("连接 SSH 跳板机失败：{e}"))?;

            let broker = Arc::new(TunnelBroker::default());
            let active_tun = broker
                .open_tunnel("mod-db", session.handle(), target_host, port)
                .await
                .map_err(|e| anyhow::anyhow!("建立 SSH 端口转发失败：{e}"))?;
            let local_port = active_tun
                .local_bind
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .ok_or_else(|| anyhow::anyhow!("无法解析本地转发端口：{}", active_tun.local_bind))?;
            if let Ok(mut map) = active.lock() {
                map.insert(cache_key, (local_port, broker, session));
            }
            Ok(("127.0.0.1".into(), local_port))
        })
    }
}

pub enum DbAsyncEvent {
    TestConnectionDone {
        conn_id: String,
        display_name: String,
        result: Result<(String, u64), (bool, String)>,
    },
    SchemaLoaded {
        conn_id: String,
        result: Result<SchemaSnapshot, (bool, String)>,
    },
    ScriptFinished {
        conn_id: String,
        tab_id: String,
        sql: String,
        page: Page,
        fetched_masked: bool,
        driver_id: String,
        result: Result<ScriptRun, (bool, bool, String)>,
    },
    ExplainFinished {
        conn_id: String,
        tab_id: String,
        sql: String,
        driver_id: String,
        result: Result<QueryResultPage, (bool, bool, String)>,
    },
    PageRefreshed {
        conn_id: String,
        tab_id: String,
        fetched_masked: bool,
        result: Result<QueryResultPage, String>,
    },
    QueryCancelled {
        driver_id: String,
        stopped: bool,
    },
    DataDiffFinished {
        result: Result<(DataDiff, SyncPlan), String>,
    },
    TransferProgressUpdate(TransferProgress),
    TransferFinished {
        target_conn_id: String,
        result: Result<TransferReport, (bool, String)>,
    },
    StagedPreviewReady {
        conn_id: String,
        result: Result<StagedPreview, String>,
    },
    StagedCommitted {
        conn_id: String,
        result: Result<StagedPreview, (bool, String)>,
    },
    SyncApplied {
        conn_id: String,
        result: Result<ScriptRun, String>,
    },
    AiContextReady {
        conn_id: String,
        result: Result<AiSqlContext, String>,
    },
    AiAnswered {
        conn_id: String,
        result: Result<AiSqlAnswer, String>,
    },
    SessionsLoaded {
        conn_id: String,
        result: Result<Vec<SessionProcessInfo>, String>,
    },
    SessionKilled {
        conn_id: String,
        session_id: String,
        result: Result<String, (bool, String)>,
    },
    RedisScanned {
        conn_id: String,
        pattern: String,
        reset: bool,
        keys: Vec<String>,
        next_cursor: u64,
        error: Option<String>,
    },
    RedisKeyDetail {
        conn_id: String,
        result: Result<atelier_db_proto::KvEntryDetail, String>,
    },
    MongoResult {
        conn_id: String,
        result: Result<QueryResultPage, String>,
    },
    FullExportFinished {
        path: String,
        rows: usize,
        bytes: usize,
        error: Option<String>,
    },
}

pub struct DatabaseViewState {
    pub workbench: Arc<DbWorkbench>,
    /// Persistent background Tokio runtime so `DriverHub`'s spawned `drv-*` stdio pipes stay alive.
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub wake_notify: Arc<Notify>,
    tunnel_bridge: Arc<SshTunnelBridge>,
    pub ssh_assets_path: PathBuf,

    // Connection list & selection
    pub connections: Vec<DbConnectionEntry>,
    pub selected_conn_id: String,
    pub active_subtab: DbSubTab,
    pub missing_driver_id: Option<String>,
    pub inflight_ops: usize,
    pub active_query_driver: Option<String>,
    pub status_msg: String,
    /// Inline SQL error / safety block banner (visible in both full view and Split view).
    pub last_sql_error: Option<(String, bool)>,
    /// Inline driver crash / unexpected exit retry banner `(driver_id, detail)`.
    pub driver_crash_msg: Option<(String, String)>,

    // Quiet v3 menus & editor density
    pub tools_menu_open: bool,
    pub more_menu_open: bool,
    pub confirm_delete_conn_id: Option<String>,
    pub editor_expanded: bool,

    // Schema tree & Find in DB
    pub schema_by_conn: HashMap<String, SchemaSnapshot>,
    pub selected_table_name: Option<String>,
    pub selected_table_schema_ns: Option<String>,
    pub collapsed_conns: HashSet<String>,
    pub expanded_conns: HashSet<String>,
    pub collapsed_schemas: HashSet<(String, String)>,
    pub expanded_tables: HashSet<(String, String)>,
    pub find_input: Entity<InputState>,
    pub find_hits: Vec<ObjectHit>,

    // New/Edit connection form drawer
    pub show_conn_form: bool,
    pub form_editing_conn_id: Option<String>,
    pub form_driver_id: String,
    pub form_env: String,
    pub form_project_id: Option<String>,
    pub form_read_only: bool,
    pub form_ai_exclude: bool,
    pub form_ai_samples: AiSampleMode,
    pub form_mcp_enabled: bool,
    pub form_ssh_tunnel_id: Option<String>,
    pub form_pg_sslmode: String,
    pub form_mysql_ssl_mode: String,
    pub form_redis_tls: bool,
    pub form_redis_tls_insecure: bool,
    pub form_tls_ca_input: Entity<InputState>,
    pub form_test_result: Option<Result<(String, u64), String>>,
    pub form_error: Option<String>,
    pub form_name_input: Entity<InputState>,
    pub form_host_input: Entity<InputState>,
    pub form_port_input: Entity<InputState>,
    pub form_user_input: Entity<InputState>,
    pub form_pass_input: Entity<InputState>,
    pub form_db_input: Entity<InputState>,

    // SQL Editor, Multi-Query Tabs & Pencil-draft provenance
    pub query_tabs: Vec<SqlQueryTab>,
    pub active_query_tab: usize,
    next_query_tab_seq: usize,
    pub show_sql_highlight_preview: bool,
    pub completion_selected_idx: usize,
    pub completion_dismissed: bool,
    pub sql_input: Entity<InputState>,
    pub sql_draft_source: Option<String>,
    pub current_page: Page,
    pub last_executed_sql: String,
    pub last_script_run: Option<ScriptRun>,
    pub current_result: Option<QueryResultPage>,
    pub result_fetched_masked: bool,
    pub pending_confirm: Option<PendingDbConfirm>,

    // Filter builder & Grid sorting
    pub show_filter_bar: bool,
    pub filter_col_idx: usize,
    pub filter_op: FilterOp,
    pub filter_val_input: Entity<InputState>,
    pub active_filters: Vec<String>,
    pub sort_col: Option<String>,
    pub sort_desc: bool,

    // Result grid selection, Row Inspector & Staged Edits
    pub selected_row_idx: Option<usize>,
    pub selected_col_idx: usize,
    pub grid_focus: FocusHandle,
    pub grid_scroll: UniformListScrollHandle,
    pub inline_edit_active: bool,
    pub show_inspector: bool,
    pub inspector_fields: Vec<InspectorField>,
    pub staged_conn_id: Option<String>,
    pub staged_edits: Vec<StagedRowEdit>,
    pub staged_edit_col: Option<String>,
    pub staged_edit_row_idx: Option<usize>,
    pub staged_edit_pk: Option<DbValue>,
    pub staged_edit_input: Entity<InputState>,
    pub staged_preview_sql: Vec<String>,
    pub staged_needs_confirm: bool,

    // Table Designer
    pub designer_table: Option<TableSchema>,
    pub designer_col_name_input: Entity<InputState>,
    pub designer_col_type_input: Entity<InputState>,
    pub designer_col_nullable: bool,
    pub designer_ddl_preview: String,

    // Structure Diff
    pub diff_source_conn_id: Option<String>,
    pub diff_target_conn_id: Option<String>,
    pub diff_result: Option<(SchemaDiff, SyncPlan)>,
    pub diff_missing_schemas: Vec<String>,
    pub diff_apply_needs_confirm: bool,
    pub diff_error: Option<String>,

    // Data Diff
    pub data_diff_source_conn_id: Option<String>,
    pub data_diff_target_conn_id: Option<String>,
    pub data_diff_source_table_input: Entity<InputState>,
    pub data_diff_target_table_input: Entity<InputState>,
    pub data_diff_allow_delete: bool,
    pub data_diff_result: Option<(DataDiff, SyncPlan)>,
    pub data_diff_error: Option<String>,

    // Cross-Engine Data Transfer
    pub transfer_source_conn_id: Option<String>,
    pub transfer_target_conn_id: Option<String>,
    pub transfer_source_table_input: Entity<InputState>,
    pub transfer_target_table_input: Entity<InputState>,
    pub transfer_mode: TransferMode,
    pub transfer_create_target: bool,
    pub transfer_cancel: Option<Arc<AtomicBool>>,
    pub transfer_progress: Option<TransferProgress>,
    pub transfer_report: Option<TransferReport>,
    pub transfer_error: Option<String>,
    pub transfer_needs_confirm: bool,

    // ER Diagram
    pub er_focus_table: Option<String>,
    pub er_depth: usize,
    pub er_graph: Option<ErGraph>,

    // Entity Codegen
    pub codegen_target: CodegenTarget,
    pub codegen_output: String,

    // Faker & Export
    pub faker_rows: usize,
    pub faker_locale: FakerLocale,
    pub faker_seed: u64,
    pub faker_sql_preview: String,
    pub export_format: ExportFormatChoice,
    pub export_path_input: Entity<InputState>,
    pub export_preview: String,
    pub export_preview_dirty: bool,
    pub export_full_busy: bool,
    pub export_overwrite_confirm_path: Option<String>,

    // Audit history
    pub audit_search_input: Entity<InputState>,
    pub audit_entries: Vec<AuditEntry>,

    // AI SQL Assistant
    pub ai_question_input: Entity<InputState>,
    pub ai_include_samples: bool,
    pub ai_show_ddl_preview: bool,
    pub ai_context: Option<AiSqlContext>,
    pub ai_answer: Option<AiSqlAnswer>,

    // Sessions / Redis KV / Mongo
    pub sessions_kv_subview: SessionsKvSubView,
    pub sessions: Vec<SessionProcessInfo>,
    pub pending_kill_session: Option<(String, String, String)>,
    pub redis_pattern_input: Entity<InputState>,
    pub redis_last_pattern: String,
    pub redis_tree: KeyTree,
    pub redis_prefix: String,
    pub redis_next_cursor: u64,
    pub redis_detail: Option<atelier_db_proto::KvEntryDetail>,
    pub mongo_collection_input: Entity<InputState>,
    pub mongo_query_input: Entity<InputState>,
    pub mongo_result: Option<QueryResultPage>,
    pub mongo_error: Option<String>,

    async_tx: mpsc::Sender<DbAsyncEvent>,
    async_rx: mpsc::Receiver<DbAsyncEvent>,
    _subscriptions: Vec<Subscription>,
}

impl DatabaseViewState {
    pub fn new(
        paths: &AppPaths,
        modman_cfg: ModManConfig,
        vault: Arc<Mutex<VaultManager>>,
        wake_notify: Arc<Notify>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("atelier-db-rt")
                .build()
                .expect("build db runtime"),
        );

        let ssh_assets_path = paths.data_dir.join("ssh_assets.toml");
        let hub_cfg = DriverHubConfig {
            search_dirs: vec![paths.modules_dir.clone()],
            include_exe_dir: true,
            ..DriverHubConfig::default()
        };
        let secrets = Arc::new(VaultSecretSource::new(vault.clone()));
        let installer = Arc::new(ModManDriverInstaller {
            modules_dir: paths.modules_dir.clone(),
            modman_cfg,
        });
        let tunnel_bridge = Arc::new(SshTunnelBridge::new(ssh_assets_path.clone(), vault));
        let hub = Arc::new(
            DriverHub::new(hub_cfg, secrets)
                .with_installer(installer)
                .with_tunnels(tunnel_bridge.clone()),
        );
        let workbench = Arc::new(
            DbWorkbench::open(&paths.data_dir, hub).expect("open mod-db workbench"),
        );

        let connections = workbench.connections();
        let selected_conn_id = connections
            .iter()
            .find(|c| c.config.id == DEMO_CONNECTION_ID)
            .or_else(|| connections.first())
            .map(|c| c.config.id.clone())
            .unwrap_or_else(|| DEMO_CONNECTION_ID.into());

        let audit_entries = workbench.audit().search("", None, 60).unwrap_or_default();

        let find_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("筛选连接和表")
        });
        let sql_input = cx.new(|cx| {
            InputState::new(window, cx)
                .code_editor("sql")
                .line_number(true)
                .default_value("SELECT * FROM customers LIMIT 50;")
                .placeholder("输入 SQL 查询")
        });
        let filter_val_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入筛选值")
        });
        let staged_edit_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入新值，填 NULL 置空")
        });
        let form_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("连接名称"));
        let form_host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("127.0.0.1")
                .placeholder("主机地址或文件路径")
        });
        let form_port_input = cx.new(|cx| InputState::new(window, cx).default_value("5432"));
        let form_user_input = cx.new(|cx| InputState::new(window, cx).placeholder("用户名"));
        let form_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("密码（加密保存）")
        });
        let form_db_input = cx.new(|cx| InputState::new(window, cx).placeholder("数据库名"));
        let form_tls_ca_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("CA 根证书路径（PEM，可选）")
        });
        let data_diff_source_table_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("源表名，如 customers")
        });
        let data_diff_target_table_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("目标表名（留空同源表）")
        });
        let transfer_source_table_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("源表名，如 customers")
        });
        let transfer_target_table_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("目标表名（留空同源表）")
        });
        let designer_col_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("列名"));
        let designer_col_type_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("TEXT")
                .placeholder("类型，如 VARCHAR(120)")
        });
        let export_path_input = cx.new(|cx| {
            InputState::new(window, cx).default_value(
                paths
                    .data_dir
                    .join("db")
                    .join("export.csv")
                    .to_string_lossy()
                    .into_owned(),
            )
        });
        let audit_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("筛选历史记录")
        });
        let ai_question_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value("统计每个客户的订单总金额，按金额降序取前 10")
                .placeholder("描述你想查询的数据")
        });
        let redis_pattern_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("*")
                .placeholder("键前缀模式")
        });
        let mongo_collection_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("orders")
                .placeholder("集合名称")
        });
        let mongo_query_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(r#"[{"$match": {}}, {"$limit": 20}]"#)
                .placeholder("过滤条件或聚合管道 JSON")
        });

        let sub_find = cx.subscribe(&find_input, |this, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                let q = input.read(cx).value().to_string();
                this.database.find_hits = this.database.workbench.find_in_db(&q, 40);
                cx.notify();
            }
        });
        let sub_audit = cx.subscribe(&audit_search_input, |this, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                let q = input.read(cx).value().to_string();
                this.database.audit_entries = this
                    .database
                    .workbench
                    .audit()
                    .search(&q, None, 80)
                    .unwrap_or_default();
                cx.notify();
            }
        });
        let sub_sql = cx.subscribe(&sql_input, |this, input, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                let val = input.read(cx).value().to_string();
                if let Some(tab) = this
                    .database
                    .query_tabs
                    .get_mut(this.database.active_query_tab)
                {
                    if tab.sql != val {
                        tab.dirty = true;
                    }
                    tab.sql = val.clone();
                }
                if let Some(pc) = &this.database.pending_confirm
                    && pc.sql != val
                {
                    this.database.pending_confirm = None;
                }
                this.database.completion_selected_idx = 0;
                this.database.completion_dismissed = false;
                cx.notify();
            }
        });
        let sub_form_enter = cx.subscribe_in(&form_name_input, window, |this, _, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Change if this.database.form_error.is_some() => {
                    this.database.form_error = None;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    this.db_save_new_connection(window, cx);
                }
                _ => {}
            }
        });
        let sub_form_host = cx.subscribe_in(&form_host_input, window, |this, _, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Change if this.database.form_error.is_some() => {
                    this.database.form_error = None;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    this.db_save_new_connection(window, cx);
                }
                _ => {}
            }
        });
        let sub_form_port = cx.subscribe_in(&form_port_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_save_new_connection(window, cx);
            }
        });
        let sub_form_user = cx.subscribe_in(&form_user_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_save_new_connection(window, cx);
            }
        });
        let sub_form_pass = cx.subscribe_in(&form_pass_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_save_new_connection(window, cx);
            }
        });
        let sub_form_db = cx.subscribe_in(&form_db_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_save_new_connection(window, cx);
            }
        });
        let sub_staged_enter = cx.subscribe_in(&staged_edit_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_stage_cell_edit(window, cx);
            }
        });
        let sub_filter_enter = cx.subscribe_in(&filter_val_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_apply_filter_bar(window, cx);
            }
        });
        let sub_designer_col_enter = cx.subscribe_in(&designer_col_name_input, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_add_designer_column(window, cx);
            }
        });
        let sub_redis_enter = cx.subscribe(&redis_pattern_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_run_redis_scan(cx);
            }
        });
        let sub_mongo_enter = cx.subscribe(&mongo_collection_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.db_run_mongo_query(cx);
            }
        });

        let (async_tx, async_rx) = mpsc::channel();
        let demo_located = workbench.hub().locate("drv-sqlite").is_ok();
        let status_msg = if demo_located {
            "就绪".into()
        } else {
            "未装驱动".into()
        };

        let default_sql = "SELECT * FROM customers LIMIT 50;".to_string();
        let initial_tab = SqlQueryTab {
            id: "qtab-1".into(),
            title: "查询 1".into(),
            sql: default_sql,
            draft_source: None,
            last_result: None,
            dirty: false,
        };
        let second_conn_id = connections
            .iter()
            .find(|c| c.config.id != selected_conn_id)
            .map(|c| c.config.id.clone())
            .unwrap_or_else(|| selected_conn_id.clone());

        let mut state = Self {
            workbench,
            runtime,
            wake_notify,
            tunnel_bridge,
            ssh_assets_path,
            connections,
            selected_conn_id: selected_conn_id.clone(),
            active_subtab: DbSubTab::Query,
            missing_driver_id: (!demo_located).then(|| "drv-sqlite".into()),
            inflight_ops: 0,
            active_query_driver: None,
            status_msg,
            last_sql_error: None,
            driver_crash_msg: None,
            tools_menu_open: false,
            more_menu_open: false,
            confirm_delete_conn_id: None,
            editor_expanded: false,
            schema_by_conn: HashMap::new(),
            selected_table_name: None,
            selected_table_schema_ns: None,
            collapsed_conns: HashSet::new(),
            expanded_conns: HashSet::from([selected_conn_id.clone()]),
            collapsed_schemas: HashSet::new(),
            expanded_tables: HashSet::new(),
            find_input,
            find_hits: Vec::new(),
            show_conn_form: false,
            form_editing_conn_id: None,
            form_driver_id: "drv-postgres".into(),
            form_env: "dev".into(),
            form_project_id: None,
            form_read_only: false,
            form_ai_exclude: false,
            form_ai_samples: AiSampleMode::MaskedSamples,
            form_mcp_enabled: false,
            form_ssh_tunnel_id: None,
            form_pg_sslmode: "disable".into(),
            form_mysql_ssl_mode: "disabled".into(),
            form_redis_tls: false,
            form_redis_tls_insecure: false,
            form_tls_ca_input,
            form_test_result: None,
            form_error: None,
            form_name_input,
            form_host_input,
            form_port_input,
            form_user_input,
            form_pass_input,
            form_db_input,
            query_tabs: vec![initial_tab],
            active_query_tab: 0,
            next_query_tab_seq: 2,
            show_sql_highlight_preview: false,
            completion_selected_idx: 0,
            completion_dismissed: false,
            sql_input,
            sql_draft_source: None,
            current_page: Page {
                limit: 100,
                offset: 0,
            },
            last_executed_sql: String::new(),
            last_script_run: None,
            current_result: None,
            result_fetched_masked: false,
            pending_confirm: None,
            show_filter_bar: false,
            filter_col_idx: 0,
            filter_op: FilterOp::Eq,
            filter_val_input,
            active_filters: Vec::new(),
            sort_col: None,
            sort_desc: false,
            selected_row_idx: None,
            selected_col_idx: 0,
            grid_focus: cx.focus_handle(),
            grid_scroll: UniformListScrollHandle::new(),
            inline_edit_active: false,
            show_inspector: false,
            inspector_fields: Vec::new(),
            staged_conn_id: None,
            staged_edits: Vec::new(),
            staged_edit_col: None,
            staged_edit_row_idx: None,
            staged_edit_pk: None,
            staged_edit_input,
            staged_preview_sql: Vec::new(),
            staged_needs_confirm: false,
            designer_table: None,
            designer_col_name_input,
            designer_col_type_input,
            designer_col_nullable: true,
            designer_ddl_preview: String::new(),
            diff_source_conn_id: Some(selected_conn_id.clone()),
            diff_target_conn_id: Some(second_conn_id.clone()),
            diff_result: None,
            diff_missing_schemas: Vec::new(),
            diff_apply_needs_confirm: false,
            diff_error: None,
            data_diff_source_conn_id: Some(selected_conn_id.clone()),
            data_diff_target_conn_id: Some(second_conn_id.clone()),
            data_diff_source_table_input,
            data_diff_target_table_input,
            data_diff_allow_delete: false,
            data_diff_result: None,
            data_diff_error: None,
            transfer_source_conn_id: Some(selected_conn_id),
            transfer_target_conn_id: Some(second_conn_id),
            transfer_source_table_input,
            transfer_target_table_input,
            transfer_mode: TransferMode::Append,
            transfer_create_target: false,
            transfer_cancel: None,
            transfer_progress: None,
            transfer_report: None,
            transfer_error: None,
            transfer_needs_confirm: false,
            er_focus_table: None,
            er_depth: 2,
            er_graph: None,
            codegen_target: CodegenTarget::RustSerde,
            codegen_output: String::new(),
            faker_rows: 10,
            faker_locale: FakerLocale::ZhCn,
            faker_seed: 2026,
            faker_sql_preview: String::new(),
            export_format: ExportFormatChoice::Csv,
            export_path_input,
            export_preview: String::new(),
            export_preview_dirty: true,
            export_full_busy: false,
            export_overwrite_confirm_path: None,
            audit_search_input,
            audit_entries,
            ai_question_input,
            ai_include_samples: true,
            ai_show_ddl_preview: false,
            ai_context: None,
            ai_answer: None,
            sessions_kv_subview: SessionsKvSubView::Primary,
            sessions: Vec::new(),
            pending_kill_session: None,
            redis_pattern_input,
            redis_last_pattern: "*".into(),
            redis_tree: KeyTree::new(':'),
            redis_prefix: String::new(),
            redis_next_cursor: 0,
            redis_detail: None,
            mongo_collection_input,
            mongo_query_input,
            mongo_result: None,
            mongo_error: None,
            async_tx,
            async_rx,
            _subscriptions: vec![
                sub_find,
                sub_audit,
                sub_sql,
                sub_form_enter,
                sub_form_host,
                sub_form_port,
                sub_form_user,
                sub_form_pass,
                sub_form_db,
                sub_staged_enter,
                sub_filter_enter,
                sub_designer_col_enter,
                sub_redis_enter,
                sub_mongo_enter,
            ],
        };
        if demo_located {
            state.spawn_load_schema(state.selected_conn_id.clone(), false);
        }
        state
    }

    pub fn is_busy(&self) -> bool {
        self.inflight_ops > 0
    }

    pub fn begin_op(&mut self) {
        self.inflight_ops = self.inflight_ops.saturating_add(1);
    }

    pub fn end_op(&mut self) {
        self.inflight_ops = self.inflight_ops.saturating_sub(1);
    }

    pub fn active_tab_id(&self) -> String {
        self.query_tabs
            .get(self.active_query_tab)
            .map(|t| t.id.clone())
            .unwrap_or_else(|| "qtab-1".into())
    }

    pub fn clear_sensitive_inputs(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.form_pass_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn close_conn_form(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.show_conn_form = false;
        self.form_editing_conn_id = None;
        self.form_test_result = None;
        self.form_error = None;
        self.clear_sensitive_inputs(window, cx);
    }

    pub fn cancel_staged_cell_edit(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.staged_edit_col = None;
        self.staged_edit_row_idx = None;
        self.staged_edit_pk = None;
        self.inline_edit_active = false;
        self.staged_edit_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn current_connection(&self) -> Option<&DbConnectionEntry> {
        self.connections
            .iter()
            .find(|c| c.config.id == self.selected_conn_id)
    }

    pub fn current_dialect(&self) -> Dialect {
        self.current_connection()
            .and_then(|c| Dialect::from_driver_id(&c.config.driver_id))
            .unwrap_or(Dialect::Sqlite)
    }

    pub fn effective_masking(&self) -> MaskingPolicy {
        MaskingPolicy {
            enabled: self
                .workbench
                .toggles(&self.selected_conn_id)
                .demo_masking,
            extra_patterns: Vec::new(),
        }
    }

    pub fn is_effective_read_only(&self) -> bool {
        let conn_ro = self
            .current_connection()
            .is_some_and(|c| c.config.read_only);
        conn_ro || self.workbench.toggles(&self.selected_conn_id).read_only_lock
    }

    pub fn current_schema(&self) -> Option<&SchemaSnapshot> {
        self.schema_by_conn.get(&self.selected_conn_id)
    }

    /// Returns the qualified table ref (`schema.table` when a non-default schema namespace is present).
    pub fn selected_table_ref(&self) -> Option<String> {
        let name = self.selected_table_name.as_deref()?;
        if let Some(ns) = self.selected_table_schema_ns.as_deref()
            && !ns.trim().is_empty()
            && !(self.current_dialect() == Dialect::Sqlite && ns.eq_ignore_ascii_case("main"))
        {
            return Some(format!("{ns}.{name}"));
        }
        Some(name.to_string())
    }

    pub fn current_table_schema(&self) -> Option<&TableSchema> {
        let name = self.selected_table_name.as_deref()?;
        let tables = &self.current_schema()?.tables;
        if let Some(ns) = self.selected_table_schema_ns.as_deref()
            && !ns.trim().is_empty()
            && let Some(exact) = tables
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(name) && t.database.eq_ignore_ascii_case(ns))
        {
            return Some(exact);
        }
        tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    /// Force-reloads the Table Designer draft from the current live table schema.
    pub fn reset_designer_to_current_table(&mut self) {
        self.designer_table = self.current_table_schema().cloned();
        self.rebuild_designer_ddl();
    }

    /// Loads SQL into the editor as a brass-framed pencil draft (NEVER auto-executes).
    pub fn load_sql_draft(
        &mut self,
        sql: &str,
        source_label: String,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if let Some(tab) = self.query_tabs.get_mut(self.active_query_tab) {
            tab.sql = sql.to_string();
            tab.draft_source = Some(source_label.clone());
            tab.dirty = true;
        }
        self.sql_input
            .update(cx, |inp, cx| inp.set_value(sql.to_string(), window, cx));
        self.sql_draft_source = Some(source_label.clone());
        self.pending_confirm = None;
        self.last_sql_error = None;
        self.active_subtab = DbSubTab::Query;
        self.status_msg = format!("已填入草稿（{source_label}），确认后点击「运行」执行");
    }

    pub fn spawn_load_schema(&mut self, conn_id: String, refresh: bool) {
        self.begin_op();
        self.status_msg = "正在拉取数据库结构".into();
        let wb = self.workbench.clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let res = wb.schema(&conn_id, refresh).await.map_err(|e| {
                let missing = matches!(
                    e,
                    mod_db::DbError::Hub(mod_db::HubError::DriverMissing { .. })
                );
                (missing, e.to_string())
            });
            let _ = tx.send(DbAsyncEvent::SchemaLoaded {
                conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
    }

    pub fn spawn_test_connection(&mut self, conn_id: String) {
        let Some(entry) = self.workbench.connection(&conn_id) else {
            return;
        };
        if let Some(ref ssh_id) = entry.config.ssh_tunnel_host_id {
            self.tunnel_bridge.evict_for_host(ssh_id, &self.runtime);
        }
        let display_name = entry.config.name.clone();
        self.spawn_test_config(conn_id, display_name, entry.config, None);
    }

    pub fn spawn_test_config(
        &mut self,
        conn_id: String,
        display_name: String,
        cfg: ConnectionConfig,
        ephemeral_password: Option<SecretValue>,
    ) {
        if let Some(ref ssh_id) = cfg.ssh_tunnel_host_id {
            self.tunnel_bridge.evict_for_host(ssh_id, &self.runtime);
        }
        self.begin_op();
        self.form_test_result = None;
        self.status_msg = format!("正在测试连接「{display_name}」");
        let wb = self.workbench.clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let res = wb
                .hub()
                .test_connection_with_ephemeral_secret(&cfg, "password", ephemeral_password)
                .await
                .map_err(|e| {
                    let missing = matches!(e, mod_db::HubError::DriverMissing { .. });
                    (missing, e.to_string())
                });
            let _ = tx.send(DbAsyncEvent::TestConnectionDone {
                conn_id,
                display_name,
                result: res,
            });
            wake.notify_waiters();
        });
    }

    pub fn spawn_explain_sql(&mut self, conn_id: String, explain_sql: String) {
        let driver_id = self
            .workbench
            .connection(&conn_id)
            .map(|c| c.config.driver_id)
            .unwrap_or_else(|| "drv-sqlite".into());
        let tab_id = self.active_tab_id();
        self.begin_op();
        self.active_query_driver = Some(driver_id.clone());
        self.last_sql_error = None;
        self.driver_crash_msg = None;
        self.status_msg = "正在获取执行计划（只读）".into();
        let wb = self.workbench.clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let res = wb
                .fetch_page(
                    &conn_id,
                    &explain_sql,
                    Page {
                        limit: 200,
                        offset: 0,
                    },
                )
                .await
                .map_err(|e| {
                    let missing = matches!(
                        e,
                        mod_db::DbError::Hub(mod_db::HubError::DriverMissing { .. })
                    );
                    let crashed = matches!(
                        e,
                        mod_db::DbError::Hub(
                            mod_db::HubError::DriverExited { .. } | mod_db::HubError::Timeout { .. }
                        )
                    );
                    (missing, crashed, e.to_string())
                });
            let _ = tx.send(DbAsyncEvent::ExplainFinished {
                conn_id,
                tab_id,
                sql: explain_sql,
                driver_id,
                result: res,
            });
            wake.notify_waiters();
        });
    }

    pub fn spawn_run_sql(&mut self, conn_id: String, sql: String, page: Page, confirmed: bool) {
        let driver_id = self
            .workbench
            .connection(&conn_id)
            .map(|c| c.config.driver_id)
            .unwrap_or_else(|| "drv-sqlite".into());
        let tab_id = self.active_tab_id();
        let fetched_masked = self.workbench.toggles(&conn_id).demo_masking;
        self.begin_op();
        self.active_query_driver = Some(driver_id.clone());
        self.pending_confirm = None;
        self.last_sql_error = None;
        self.driver_crash_msg = None;
        self.status_msg = "正在执行查询".into();
        let wb = self.workbench.clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let res = wb
                .run_script(
                    &conn_id,
                    &sql,
                    RunOptions {
                        page,
                        confirmed,
                        timeout: None,
                    },
                )
                .await
                .map_err(|e| {
                    let missing = matches!(
                        e,
                        mod_db::DbError::Hub(mod_db::HubError::DriverMissing { .. })
                    );
                    let crashed = matches!(
                        e,
                        mod_db::DbError::Hub(
                            mod_db::HubError::DriverExited { .. } | mod_db::HubError::Timeout { .. }
                        )
                    );
                    (missing, crashed, e.to_string())
                });
            let _ = tx.send(DbAsyncEvent::ScriptFinished {
                conn_id,
                tab_id,
                sql,
                page,
                fetched_masked,
                driver_id,
                result: res,
            });
            wake.notify_waiters();
        });
    }

    /// Re-fetches the current read-only page cleanly (e.g. when disabling demo masking on previously masked rows).
    pub fn spawn_refresh_current_page(&mut self) {
        let sql = self.last_executed_sql.trim().to_owned();
        if sql.is_empty() {
            return;
        }
        let conn_id = self.selected_conn_id.clone();
        let tab_id = self.active_tab_id();
        let page = self.current_page;
        let fetched_masked = self.workbench.toggles(&conn_id).demo_masking;
        self.begin_op();
        let wb = self.workbench.clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let res = wb
                .fetch_page(&conn_id, &sql, page)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(DbAsyncEvent::PageRefreshed {
                conn_id,
                tab_id,
                fetched_masked,
                result: res,
            });
            wake.notify_waiters();
        });
    }

    pub fn spawn_cancel_active_query(&mut self) {
        let Some(driver_id) = self.active_query_driver.clone() else {
            return;
        };
        self.status_msg = "正在停止查询…".into();
        let hub = self.workbench.hub().clone();
        let tx = self.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.runtime.spawn(async move {
            let stopped = hub.cancel(&driver_id).await;
            let _ = tx.send(DbAsyncEvent::QueryCancelled { driver_id, stopped });
            wake.notify_waiters();
        });
    }

    pub fn refresh_inspector(&mut self) {
        let Some(page) = &self.current_result else {
            self.inspector_fields.clear();
            return;
        };
        let Some(row_idx) = self.selected_row_idx else {
            self.inspector_fields.clear();
            return;
        };
        let Some(row) = page.rows.get(row_idx) else {
            self.inspector_fields.clear();
            return;
        };
        let table = self.current_table_schema().cloned();
        self.inspector_fields = self.workbench.inspect_row(
            &self.selected_conn_id,
            &page.columns,
            row,
            table.as_ref(),
        );
    }

    pub fn refresh_table_tools(&mut self) {
        let dialect = self.current_dialect();
        if let Some(tables) = self.current_schema().map(|s| s.tables.clone()) {
            self.er_graph = Some(build_er_graph(
                &tables,
                self.er_focus_table.as_deref(),
                self.er_depth,
            ));
        }
        if let Some(table) = self.current_table_schema().cloned() {
            if self
                .designer_table
                .as_ref()
                .is_none_or(|d| !d.name.eq_ignore_ascii_case(&table.name))
            {
                self.designer_table = Some(table.clone());
                self.rebuild_designer_ddl();
            }
            self.codegen_output = generate_entity(
                &table,
                dialect,
                self.codegen_target,
                &CodegenOptions::default(),
            );
        }
    }

    pub fn rebuild_designer_ddl(&mut self) {
        let dialect = self.current_dialect();
        let Some(draft) = self.designer_table.clone() else {
            self.designer_ddl_preview.clear();
            return;
        };
        if let Some(orig) = self.current_table_schema().cloned() {
            let diff = diff_schemas(
                std::slice::from_ref(&draft),
                std::slice::from_ref(&orig),
                &DiffOptions {
                    allow_drop_columns: true,
                    source_dialect: Some(dialect),
                    target_dialect: Some(dialect),
                    ..DiffOptions::default()
                },
            );
            if diff.tables.is_empty() && diff.errors.is_empty() {
                self.designer_ddl_preview =
                    create_table_sql(&draft, dialect, true).join(";\n") + ";";
            } else {
                let plan = plan_structure_sync(&diff, dialect);
                let mut lines = Vec::new();
                for err in &plan.errors {
                    lines.push(format!("-- ERROR: {err}"));
                }
                for w in &plan.warnings {
                    lines.push(format!("-- WARN: {w}"));
                }
                for s in &plan.statements {
                    lines.push(format!("{s};"));
                }
                self.designer_ddl_preview = lines.join("\n");
            }
        } else {
            self.designer_ddl_preview = create_table_sql(&draft, dialect, true).join(";\n") + ";";
        }
    }

    pub fn recompute_structure_diff(&mut self) {
        self.diff_apply_needs_confirm = false;
        self.diff_error = None;
        self.diff_missing_schemas.clear();
        let Some(src_id) = self.diff_source_conn_id.clone() else {
            self.diff_result = None;
            return;
        };
        let Some(tgt_id) = self.diff_target_conn_id.clone() else {
            self.diff_result = None;
            return;
        };
        let src_snap = self.schema_by_conn.get(&src_id);
        let tgt_snap = self.schema_by_conn.get(&tgt_id);
        if src_snap.is_none() {
            self.diff_missing_schemas.push(src_id.clone());
        }
        if tgt_snap.is_none() && tgt_id != src_id {
            self.diff_missing_schemas.push(tgt_id.clone());
        }
        if !self.diff_missing_schemas.is_empty() {
            self.diff_result = None;
            return;
        }
        let src_tables = src_snap.map(|s| s.tables.clone()).unwrap_or_default();
        let tgt_tables = tgt_snap.map(|s| s.tables.clone()).unwrap_or_default();
        let src_d = self
            .connections
            .iter()
            .find(|c| c.config.id == src_id)
            .and_then(|c| Dialect::from_driver_id(&c.config.driver_id))
            .unwrap_or(Dialect::Sqlite);
        let tgt_d = self
            .connections
            .iter()
            .find(|c| c.config.id == tgt_id)
            .and_then(|c| Dialect::from_driver_id(&c.config.driver_id))
            .unwrap_or(Dialect::Sqlite);

        let diff = diff_schemas(
            &src_tables,
            &tgt_tables,
            &DiffOptions::between(src_d, tgt_d),
        );
        let plan = plan_structure_sync(&diff, tgt_d);
        self.diff_result = Some((diff, plan));
    }

    pub fn refresh_export_preview(&mut self) {
        self.export_preview = self
            .build_export_text()
            .map(|t| t.chars().take(4000).collect())
            .unwrap_or_else(|e| format!("暂无结果可导出：{e}"));
        self.export_preview_dirty = false;
    }

    pub fn generate_faker_preview(&mut self) {
        let Some(table) = self.current_table_schema().cloned() else {
            self.faker_sql_preview = "-- 请先在左侧选择一张表".into();
            return;
        };
        let dialect = self.current_dialect();
        let spec = FakerSpec {
            table: &table,
            rows: self.faker_rows,
            seed: self.faker_seed,
            locale: self.faker_locale,
            fk_pools: BTreeMap::new(),
            skip_auto_pk: true,
        };
        let (cols, rows) = generate_rows(&spec, dialect);
        let target_ref = self.selected_table_ref().unwrap_or_else(|| table.name.clone());
        self.faker_sql_preview = copy_as_insert(dialect, &target_ref, &cols, &rows);
    }

    pub fn build_export_text(&self) -> Result<String, String> {
        let Some(page) = &self.current_result else {
            return Err("暂无可导出的查询结果".into());
        };
        let table = self
            .selected_table_ref()
            .unwrap_or_else(|| "query_result".into());
        let format = match self.export_format {
            ExportFormatChoice::Csv => ExportFormat::Csv,
            ExportFormatChoice::Json => ExportFormat::Json,
            ExportFormatChoice::Jsonl => ExportFormat::Jsonl,
            ExportFormatChoice::SqlInsert => ExportFormat::SqlInsert {
                dialect: self.current_dialect(),
                table,
                batch_rows: 100,
            },
            ExportFormatChoice::Markdown => ExportFormat::Markdown,
        };
        let masking = self.effective_masking();
        let mut buf = Vec::new();
        let mut exp = Exporter::new(format, &page.columns, &mut buf, Some(&masking))
            .map_err(|e| e.to_string())?;
        exp.write_rows(&page.rows).map_err(|e| e.to_string())?;
        let _ = exp.finish().map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    pub fn drain_async_events(&mut self, _window: &mut Window, _cx: &mut Context<AtelierApp>) -> bool {
        let mut changed = false;

        // Auto-detect when a previously missing driver has been hot-installed via Module Store.
        if let Some(drv) = self.missing_driver_id.clone()
            && self.workbench.hub().locate(&drv).is_ok()
        {
            self.missing_driver_id = None;
            self.status_msg = format!("{} 驱动已就绪，正在刷新表结构", driver_short_label(&drv));
            if !self.is_busy() {
                let cid = self.selected_conn_id.clone();
                self.spawn_load_schema(cid, true);
            }
            changed = true;
        }

        while let Ok(ev) = self.async_rx.try_recv() {
            changed = true;
            let consumes_op = !matches!(
                ev,
                DbAsyncEvent::TransferProgressUpdate(_)
                    | DbAsyncEvent::QueryCancelled { .. }
                    | DbAsyncEvent::FullExportFinished { .. }
            );
            if consumes_op {
                self.end_op();
            }
            match ev {
                DbAsyncEvent::QueryCancelled { driver_id, stopped } => {
                    if self.active_query_driver.as_deref() == Some(driver_id.as_str()) {
                        self.active_query_driver = None;
                    }
                    self.status_msg = if stopped {
                        "已停止当前查询".into()
                    } else {
                        "当前没有正在执行的查询".into()
                    };
                }
                DbAsyncEvent::TestConnectionDone {
                    conn_id,
                    display_name,
                    result,
                } => match result {
                    Ok((ver, ms)) => {
                        self.missing_driver_id = None;
                        self.form_test_result = Some(Ok((ver.clone(), ms)));
                        let label = self
                            .connections
                            .iter()
                            .find(|c| c.config.id == conn_id)
                            .map(|c| c.config.name.clone())
                            .unwrap_or(display_name);
                        self.status_msg = format!("连接「{label}」正常：{ver}（{ms} ms）");
                    }
                    Err((missing, msg)) => {
                        if missing {
                            self.missing_driver_id = self
                                .connections
                                .iter()
                                .find(|c| c.config.id == conn_id)
                                .map(|c| c.config.driver_id.clone())
                                .or_else(|| Some(self.form_driver_id.clone()));
                        }
                        self.form_test_result = Some(Err(msg.clone()));
                        self.status_msg = format!("连接测试失败：{msg}");
                    }
                },
                DbAsyncEvent::SchemaLoaded { conn_id, result } => match result {
                    Ok(snap) => {
                        self.missing_driver_id = None;
                        let n_tables = snap.tables.len();
                        let first_tbl = snap
                            .tables
                            .first()
                            .map(|t| (t.database.clone(), t.name.clone()));
                        self.schema_by_conn.insert(conn_id.clone(), snap);
                        if self.selected_conn_id == conn_id {
                            if self.selected_table_name.is_none()
                                && let Some((ns, name)) = first_tbl
                            {
                                self.selected_table_schema_ns = (!ns.is_empty()).then_some(ns);
                                self.selected_table_name = Some(name);
                            }
                            self.refresh_table_tools();
                        }
                        if self.active_subtab == DbSubTab::StructureDiff
                            && (self.diff_source_conn_id.as_deref() == Some(conn_id.as_str())
                                || self.diff_target_conn_id.as_deref() == Some(conn_id.as_str()))
                        {
                            self.recompute_structure_diff();
                        }
                        self.status_msg = format!("结构已刷新：共 {n_tables} 张表/视图");
                    }
                    Err((missing, msg)) => {
                        if missing {
                            self.missing_driver_id = self
                                .connections
                                .iter()
                                .find(|c| c.config.id == conn_id)
                                .map(|c| c.config.driver_id.clone());
                        }
                        self.status_msg = format!("加载结构失败：{msg}");
                    }
                },
                DbAsyncEvent::ScriptFinished {
                    conn_id,
                    tab_id,
                    sql,
                    page,
                    fetched_masked,
                    driver_id,
                    result,
                } => {
                    if self.active_query_driver.as_deref() == Some(driver_id.as_str()) {
                        self.active_query_driver = None;
                    }
                    self.audit_entries = self
                        .workbench
                        .audit()
                        .search("", None, 80)
                        .unwrap_or_default();
                    // Ignore stale responses from a previously selected connection to prevent cross-DB corruption.
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    let is_active_tab = tab_id == self.active_tab_id();
                    match result {
                        Ok(run) => {
                            self.missing_driver_id = None;
                            self.driver_crash_msg = None;

                            let mut needs_confirm = Vec::new();
                            let mut blocked = Vec::new();
                            let mut failed_msgs = Vec::new();
                            let mut last_rows = None;
                            let mut summary_parts = Vec::new();

                            for st in &run.runs {
                                match &st.outcome {
                                    StatementOutcome::Rows(p) => {
                                        summary_parts.push(format!(
                                            "返回 {} 行（{} ms）",
                                            p.rows.len(),
                                            p.elapsed_ms
                                        ));
                                        last_rows = Some(p.clone());
                                    }
                                    StatementOutcome::Affected { rows, elapsed_ms } => {
                                        summary_parts.push(format!(
                                            "影响 {rows} 行（{elapsed_ms} ms）"
                                        ));
                                    }
                                    StatementOutcome::Blocked(reasons) => {
                                        for r in reasons {
                                            blocked.push(format_safety_reason(r));
                                        }
                                    }
                                    StatementOutcome::NeedsConfirmation(reasons) => {
                                        for r in reasons {
                                            needs_confirm.push(format_safety_reason(r));
                                        }
                                    }
                                    StatementOutcome::Failed { code, message } => {
                                        let m = format!("错误 [{code}]：{message}");
                                        failed_msgs.push(m.clone());
                                        summary_parts.push(m);
                                    }
                                    StatementOutcome::Skipped => {}
                                }
                            }

                            if !blocked.is_empty() {
                                let msg = format!("安全拦截：{}", blocked.join("；"));
                                if is_active_tab {
                                    self.last_sql_error = Some((msg.clone(), true));
                                }
                                self.status_msg = msg;
                            } else if !needs_confirm.is_empty() {
                                if is_active_tab {
                                    self.pending_confirm = Some(PendingDbConfirm {
                                        conn_id: conn_id.clone(),
                                        tab_id: tab_id.clone(),
                                        sql: sql.clone(),
                                        reasons: needs_confirm.clone(),
                                    });
                                }
                                self.status_msg =
                                    format!("需二次确认：{}", needs_confirm.join("；"));
                            } else {
                                if let Some(tab) =
                                    self.query_tabs.iter_mut().find(|t| t.id == tab_id)
                                {
                                    tab.draft_source = None;
                                    tab.dirty = false;
                                    if let Some(ref p) = last_rows {
                                        tab.last_result = Some(p.clone());
                                    }
                                }
                                if is_active_tab {
                                    self.last_executed_sql = sql.clone();
                                    self.current_page = page;
                                    self.sql_draft_source = None;
                                    self.result_fetched_masked = fetched_masked;
                                    self.last_sql_error = if failed_msgs.is_empty() {
                                        None
                                    } else {
                                        Some((failed_msgs.join("\n"), false))
                                    };
                                    if let Some(p) = last_rows {
                                        self.selected_row_idx = (!p.rows.is_empty()).then_some(0);
                                        self.current_result = Some(p);
                                        self.export_preview_dirty = true;
                                        self.refresh_inspector();
                                    }
                                    self.last_script_run = Some(run.clone());
                                }
                                if summary_parts.is_empty() {
                                    self.status_msg = "执行完成".into();
                                } else {
                                    self.status_msg = summary_parts.join(" · ");
                                }
                                if run.runs.iter().any(|r| r.info.kind.is_ddl()) {
                                    self.spawn_load_schema(conn_id, true);
                                }
                            }
                        }
                        Err((missing, crashed, msg)) => {
                            if missing {
                                self.missing_driver_id = Some(driver_id.clone());
                            }
                            if crashed {
                                self.driver_crash_msg = Some((driver_id, msg.clone()));
                            }
                            let full = format!("执行失败：{msg}");
                            if is_active_tab {
                                self.last_sql_error = Some((full.clone(), false));
                            }
                            self.status_msg = full;
                        }
                    }
                }
                DbAsyncEvent::ExplainFinished {
                    conn_id,
                    tab_id,
                    sql,
                    driver_id,
                    result,
                } => {
                    if self.active_query_driver.as_deref() == Some(driver_id.as_str()) {
                        self.active_query_driver = None;
                    }
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    let is_active_tab = tab_id == self.active_tab_id();
                    match result {
                        Ok(p) => {
                            self.missing_driver_id = None;
                            self.driver_crash_msg = None;
                            if let Some(tab) = self.query_tabs.iter_mut().find(|t| t.id == tab_id) {
                                tab.last_result = Some(p.clone());
                            }
                            if is_active_tab {
                                self.last_executed_sql = sql;
                                self.current_page = Page {
                                    limit: 200,
                                    offset: 0,
                                };
                                self.last_sql_error = None;
                                self.selected_row_idx = (!p.rows.is_empty()).then_some(0);
                                self.status_msg = format!(
                                    "执行计划（只读）返回 {} 行（{} ms）",
                                    p.rows.len(),
                                    p.elapsed_ms
                                );
                                self.current_result = Some(p);
                                self.export_preview_dirty = true;
                                self.refresh_inspector();
                            }
                        }
                        Err((missing, crashed, msg)) => {
                            if missing {
                                self.missing_driver_id = Some(driver_id.clone());
                            }
                            if crashed {
                                self.driver_crash_msg = Some((driver_id, msg.clone()));
                            }
                            let full = format!("执行计划失败：{msg}");
                            if is_active_tab {
                                self.last_sql_error = Some((full.clone(), false));
                            }
                            self.status_msg = full;
                        }
                    }
                }
                DbAsyncEvent::PageRefreshed {
                    conn_id,
                    tab_id,
                    fetched_masked,
                    result,
                } => {
                    if conn_id != self.selected_conn_id || tab_id != self.active_tab_id() {
                        continue;
                    }
                    if let Ok(p) = result {
                        self.result_fetched_masked = fetched_masked;
                        if let Some(tab) = self.query_tabs.iter_mut().find(|t| t.id == tab_id) {
                            tab.last_result = Some(p.clone());
                        }
                        self.current_result = Some(p);
                        self.export_preview_dirty = true;
                        self.refresh_inspector();
                    }
                }
                DbAsyncEvent::DataDiffFinished { result } => match result {
                    Ok((diff, plan)) => {
                        self.data_diff_error = None;
                        self.status_msg = if diff.is_identical() {
                            format!("数据对比完成：{} 两侧完全一致（{} 行）", diff.table, diff.identical)
                        } else {
                            format!(
                                "数据对比完成：仅源 {} / 变更 {} / 仅目标 {}（同步语句 {} 条）",
                                diff.only_in_source.len(),
                                diff.changed.len(),
                                diff.only_in_target.len(),
                                plan.statements.len()
                            )
                        };
                        self.data_diff_result = Some((diff, plan));
                    }
                    Err(e) => {
                        self.data_diff_error = Some(e.clone());
                        self.status_msg = format!("数据对比失败：{e}");
                    }
                },
                DbAsyncEvent::TransferProgressUpdate(prog) => {
                    self.status_msg = format!(
                        "正在迁移：已读 {} 行 / 已写 {} 行（{} 批）",
                        prog.rows_read, prog.rows_written, prog.batches
                    );
                    self.transfer_progress = Some(prog);
                }
                DbAsyncEvent::TransferFinished {
                    target_conn_id,
                    result,
                } => {
                    self.transfer_cancel = None;
                    self.audit_entries = self
                        .workbench
                        .audit()
                        .search("", None, 80)
                        .unwrap_or_default();
                    match result {
                        Ok(report) => {
                            self.transfer_error = None;
                            self.transfer_needs_confirm = false;
                            self.transfer_progress = Some(report.progress.clone());
                            self.status_msg = format!(
                                "跨库迁移完成：写入 {} 行，共 {} 批（{} ms）",
                                report.progress.rows_written,
                                report.progress.batches,
                                report.progress.elapsed_ms
                            );
                            if report.created_table {
                                self.spawn_load_schema(target_conn_id, true);
                            }
                            self.transfer_report = Some(report);
                        }
                        Err((needs_confirm, msg)) => {
                            self.transfer_needs_confirm = needs_confirm;
                            self.transfer_error = Some(msg.clone());
                            self.status_msg = if needs_confirm {
                                format!("迁移需生产二次确认：{msg}")
                            } else {
                                format!("跨库迁移失败：{msg}")
                            };
                        }
                    }
                }
                DbAsyncEvent::StagedPreviewReady { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(prev) => {
                            self.staged_preview_sql = prev.statements;
                            self.status_msg = format!(
                                "已生成 {} 条暂存事务 SQL 预览",
                                self.staged_preview_sql.len()
                            );
                        }
                        Err(e) => self.status_msg = format!("预览暂存失败：{e}"),
                    }
                }
                DbAsyncEvent::StagedCommitted { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(prev) => {
                            self.staged_edits.clear();
                            self.staged_conn_id = None;
                            self.staged_preview_sql.clear();
                            self.staged_needs_confirm = false;
                            self.status_msg =
                                format!("暂存修改已提交，影响 {} 行", prev.affected_rows);
                            self.audit_entries = self
                                .workbench
                                .audit()
                                .search("", None, 80)
                                .unwrap_or_default();
                            if !self.last_executed_sql.is_empty() {
                                let sql = self.last_executed_sql.clone();
                                let page = self.current_page;
                                self.spawn_run_sql(conn_id, sql, page, false);
                            }
                        }
                        Err((needs_confirm, msg)) => {
                            self.staged_needs_confirm = needs_confirm;
                            self.status_msg = msg;
                        }
                    }
                }
                DbAsyncEvent::SyncApplied { conn_id, result } => match result {
                    Ok(run) => {
                        let needs = run.runs.iter().any(|r| {
                            matches!(r.outcome, StatementOutcome::NeedsConfirmation(_))
                        });
                        let blocked: Vec<String> = run
                            .runs
                            .iter()
                            .flat_map(|r| match &r.outcome {
                                StatementOutcome::Blocked(rs) => {
                                    rs.iter().map(format_safety_reason).collect::<Vec<_>>()
                                }
                                _ => Vec::new(),
                            })
                            .collect();
                        if !blocked.is_empty() {
                            self.diff_apply_needs_confirm = false;
                            let m = format!("安全拦截：{}", blocked.join("；"));
                            self.diff_error = Some(m.clone());
                            self.status_msg = m;
                        } else if needs {
                            self.diff_apply_needs_confirm = true;
                            self.diff_error =
                                Some("目标为生产环境或含破坏性变更，请再次点击「确认同步至目标」执行".into());
                            self.status_msg = "结构同步需二次确认".into();
                        } else if run.succeeded() {
                            self.diff_apply_needs_confirm = false;
                            self.diff_error = None;
                            self.status_msg = "结构同步计划已应用".into();
                            self.spawn_load_schema(conn_id, true);
                        } else {
                            self.diff_apply_needs_confirm = false;
                            let fail = run
                                .runs
                                .iter()
                                .find_map(|r| match &r.outcome {
                                    StatementOutcome::Failed { message, .. } => Some(message.clone()),
                                    _ => None,
                                })
                                .unwrap_or_else(|| "结构同步未完成，请查看审计日志".into());
                            self.diff_error = Some(fail.clone());
                            self.status_msg = format!("应用结构同步失败：{fail}");
                            self.spawn_load_schema(conn_id, true);
                        }
                    }
                    Err(e) => {
                        self.diff_apply_needs_confirm = false;
                        self.diff_error = Some(e.clone());
                        self.status_msg = format!("应用结构同步失败：{e}");
                    }
                },
                DbAsyncEvent::AiContextReady { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(ctx) => {
                            let sample_count = ctx.samples.len();
                            let ddl_count = ctx.ddl.len();
                            self.ai_context = Some(ctx);
                            self.status_msg = format!(
                                "已准备 AI 上下文：{ddl_count} 张表 DDL，{sample_count} 组脱敏采样"
                            );
                        }
                        Err(e) => self.status_msg = format!("构建 AI 上下文失败：{e}"),
                    }
                }
                DbAsyncEvent::AiAnswered { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(ans) => {
                            let blocks = ans.sql_blocks.len();
                            self.ai_answer = Some(ans);
                            self.status_msg = format!("AI 已返回建议（包含 {blocks} 段 SQL，点击即可填入草稿）");
                        }
                        Err(e) => self.status_msg = format!("AI SQL 调用失败：{e}"),
                    }
                }
                DbAsyncEvent::SessionsLoaded { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(list) => {
                            self.status_msg = format!("已获取 {} 条活跃会话", list.len());
                            self.sessions = list;
                        }
                        Err(e) => self.status_msg = format!("获取会话失败：{e}"),
                    }
                }
                DbAsyncEvent::SessionKilled {
                    conn_id,
                    session_id,
                    result,
                } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    self.audit_entries = self
                        .workbench
                        .audit()
                        .search("", None, 80)
                        .unwrap_or_default();
                    match result {
                        Ok(msg) => {
                            self.pending_kill_session = None;
                            self.sessions.retain(|s| s.id != session_id);
                            self.status_msg = format!("已终止会话 {session_id}：{msg}");
                        }
                        Err((_needs_confirm, e)) => {
                            self.status_msg = format!("终止会话失败：{e}");
                        }
                    }
                }
                DbAsyncEvent::RedisScanned {
                    conn_id,
                    pattern,
                    reset,
                    keys,
                    next_cursor,
                    error,
                } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    if let Some(e) = error {
                        self.status_msg = format!("Redis SCAN 失败：{e}");
                    } else {
                        if reset {
                            self.redis_tree = KeyTree::new(':');
                            self.redis_prefix.clear();
                            self.redis_detail = None;
                        }
                        self.redis_last_pattern = pattern;
                        self.redis_tree.insert_page(&keys);
                        self.redis_next_cursor = next_cursor;
                        self.status_msg = format!(
                            "SCAN 已载入 {} 个 Key（累计 {} 个，游标 {next_cursor}）",
                            keys.len(),
                            self.redis_tree.total()
                        );
                    }
                }
                DbAsyncEvent::RedisKeyDetail { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(d) => {
                            self.status_msg = format!("Key {}（类型 {}）", d.key, d.key_type);
                            self.redis_detail = Some(d);
                        }
                        Err(e) => self.status_msg = format!("读取 Key 详情失败：{e}"),
                    }
                }
                DbAsyncEvent::MongoResult { conn_id, result } => {
                    if conn_id != self.selected_conn_id {
                        continue;
                    }
                    match result {
                        Ok(p) => {
                            self.mongo_error = None;
                            self.status_msg = format!(
                                "Mongo 返回 {} 条文档（{} ms）",
                                p.rows.len(),
                                p.elapsed_ms
                            );
                            self.mongo_result = Some(p.clone());
                            self.selected_row_idx = (!p.rows.is_empty()).then_some(0);
                            if let Some(tab) = self.query_tabs.get_mut(self.active_query_tab) {
                                tab.last_result = Some(p.clone());
                            }
                            self.current_result = Some(p);
                            self.export_preview_dirty = true;
                            self.refresh_inspector();
                        }
                        Err(e) => {
                            self.mongo_error = Some(e.clone());
                            self.status_msg = format!("Mongo 查询失败：{e}");
                        }
                    }
                }
                DbAsyncEvent::FullExportFinished {
                    path,
                    rows,
                    bytes,
                    error,
                } => {
                    self.export_full_busy = false;
                    self.export_overwrite_confirm_path = None;
                    match error {
                        None => {
                            self.status_msg = format!(
                                "全量流式导出完成：共 {rows} 行（{bytes} 字节）→ {path}"
                            );
                        }
                        Some(e) => {
                            self.status_msg = format!("全量导出失败：{e}");
                        }
                    }
                }
            }
        }
        changed
    }
}

pub fn format_safety_reason(r: &SafetyReason) -> String {
    match r {
        SafetyReason::ReadOnlyLocked => "只读模式已锁定，禁止写入".into(),
        SafetyReason::UnboundedUpdate => "UPDATE 缺少有效 WHERE 条件".into(),
        SafetyReason::UnboundedDelete => "DELETE 缺少有效 WHERE 条件".into(),
        SafetyReason::DropObject => "高危 DROP 语句".into(),
        SafetyReason::Truncate => "高危 TRUNCATE 语句".into(),
        SafetyReason::ProdWrite => "生产环境写入需二次确认".into(),
        SafetyReason::ProdDdl => "生产环境结构变更需二次确认".into(),
        SafetyReason::RedisDangerous(cmd) => format!("高危 Redis 命令：{cmd}"),
        SafetyReason::RedisKeysForbidden => "禁止使用阻塞式 KEYS 命令，请改用 SCAN".into(),
        SafetyReason::MongoDropDatabase => "高危 Mongo dropDatabase 操作".into(),
        SafetyReason::MongoUnboundedWrite => "Mongo 写操作缺少过滤条件".into(),
        SafetyReason::MongoWriteStage => "禁止在预览管道使用 $out / $merge".into(),
        SafetyReason::MultiStatementInMcp => "仅允许单条只读语句".into(),
        SafetyReason::MalformedStatement => "语句解析异常".into(),
        SafetyReason::SideEffectFunction(f) => format!("含副作用函数：{f}"),
        SafetyReason::RedisScript(s) => format!("生产环境禁止执行脚本：{s}"),
        SafetyReason::RedisUnknownCommand(c) => format!("生产环境拦截未知命令：{c}"),
    }
}

pub fn build_filter_select_sql(
    dialect: Dialect,
    table: &str,
    filters: &[String],
    limit: usize,
) -> String {
    build_filter_select_sql_sorted(dialect, table, filters, None, false, limit)
}

pub fn build_filter_select_sql_sorted(
    dialect: Dialect,
    table: &str,
    filters: &[String],
    sort_col: Option<&str>,
    sort_desc: bool,
    limit: usize,
) -> String {
    let qt = dialect.quote_table_ref(table);
    let where_part = if filters.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filters.join(" AND "))
    };
    let order_part = match sort_col {
        Some(col) if !col.trim().is_empty() => format!(
            " ORDER BY {} {}",
            dialect.quote_ident(col),
            if sort_desc { "DESC" } else { "ASC" }
        ),
        _ => String::new(),
    };
    format!("SELECT * FROM {qt}{where_part}{order_part} LIMIT {limit};")
}

pub fn format_filter_clause(dialect: Dialect, col: &str, op: FilterOp, raw_val: &str) -> String {
    let qc = dialect.quote_ident(col);
    match op {
        FilterOp::IsNull => format!("{qc} IS NULL"),
        FilterOp::IsNotNull => format!("{qc} IS NOT NULL"),
        FilterOp::Like => {
            let pat = if raw_val.contains('%') {
                raw_val.to_string()
            } else {
                format!("%{raw_val}%")
            };
            format!("{qc} LIKE {}", dialect.string_literal(&pat))
        }
        FilterOp::Eq | FilterOp::Ne | FilterOp::Gt | FilterOp::Lt => {
            let v = raw_val.trim();
            let rhs = if v.parse::<i64>().is_ok()
                || v.parse::<f64>().is_ok_and(|f| f.is_finite())
            {
                v.to_string()
            } else {
                dialect.string_literal(v)
            };
            format!("{qc} {} {rhs}", op.label())
        }
    }
}

#[derive(Debug, Clone)]
enum SqlFmtTok {
    Word(String),
    StringLit(String),
    QuotedIdent(String),
    LineComment(String),
    BlockComment(String),
    Number(String),
    Op(String),
    Punct(char),
}

fn lex_sql_for_format(sql: &str) -> Vec<SqlFmtTok> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            out.push(SqlFmtTok::LineComment(sql[start..i].to_string()));
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(SqlFmtTok::BlockComment(sql[start..i].to_string()));
            continue;
        }
        // Single-quoted string literal
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(SqlFmtTok::StringLit(sql[start..i].to_string()));
            continue;
        }
        // Quoted identifier `"..."` or `` `...` ``
        if b == b'"' || b == b'`' {
            let q = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(SqlFmtTok::QuotedIdent(sql[start..i].to_string()));
            continue;
        }
        // Number literal
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || (bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)))
            {
                i += 1;
            }
            out.push(SqlFmtTok::Number(sql[start..i].to_string()));
            continue;
        }
        // Word (ASCII or UTF-8 identifier/keyword)
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            let ch = sql[i..].chars().next().unwrap_or('_');
            i += ch.len_utf8();
            while i < bytes.len() {
                let nb = bytes[i];
                if nb.is_ascii_alphanumeric() || nb == b'_' || nb == b'$' {
                    i += 1;
                } else if nb >= 0x80 {
                    let c = sql[i..].chars().next().unwrap_or('_');
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            out.push(SqlFmtTok::Word(sql[start..i].to_string()));
            continue;
        }
        // Multi-character operators
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"->>" {
            out.push(SqlFmtTok::Op("->>".into()));
            i += 3;
            continue;
        }
        if i + 1 < bytes.len() {
            let two = &bytes[i..i + 2];
            if matches!(
                two,
                b"!=" | b"<>" | b"<=" | b">=" | b"||" | b"::" | b"->"
            ) {
                out.push(SqlFmtTok::Op(sql[i..i + 2].to_string()));
                i += 2;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        if matches!(ch, '=' | '<' | '>' | '+' | '-' | '/' | '%' | '!') {
            out.push(SqlFmtTok::Op(ch.to_string()));
        } else {
            out.push(SqlFmtTok::Punct(ch));
        }
    }
    out
}

fn is_sql_keyword(word: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "SELECT", "FROM", "WHERE", "JOIN", "LEFT", "RIGHT", "INNER", "OUTER", "FULL", "CROSS",
        "ON", "AND", "OR", "NOT", "IN", "IS", "NULL", "AS", "GROUP", "ORDER", "BY", "HAVING",
        "LIMIT", "OFFSET", "UNION", "ALL", "DISTINCT", "INSERT", "INTO", "VALUES", "UPDATE", "SET",
        "DELETE", "CREATE", "ALTER", "DROP", "TABLE", "INDEX", "VIEW", "DATABASE", "SCHEMA",
        "PRIMARY", "KEY", "FOREIGN", "REFERENCES", "UNIQUE", "DEFAULT", "CHECK", "CONSTRAINT",
        "CASE", "WHEN", "THEN", "ELSE", "END", "BETWEEN", "LIKE", "ILIKE", "EXISTS", "ASC", "DESC",
        "WITH", "RETURNING", "EXPLAIN", "QUERY", "PLAN", "ANALYZE", "TRUE", "FALSE", "CAST",
        "USING", "TRUNCATE", "BEGIN", "COMMIT", "ROLLBACK", "COUNT", "SUM", "AVG", "MIN", "MAX",
        "COALESCE", "EXCEPT", "INTERSECT",
    ];
    KEYWORDS.iter().any(|k| word.eq_ignore_ascii_case(k))
}

fn is_space_before_open_paren_kw(word: &str) -> bool {
    const SPACE_BEFORE: &[&str] = &[
        "IN", "NOT", "AND", "OR", "WHERE", "ON", "HAVING", "VALUES", "SET", "SELECT", "FROM",
        "JOIN", "USING", "EXISTS", "AS", "CASE", "WHEN", "THEN", "ELSE", "CHECK", "OVER", "INTO",
        "TABLE", "ADD", "WITH", "UNION",
    ];
    SPACE_BEFORE.iter().any(|k| word.eq_ignore_ascii_case(k))
}

/// Lightweight pure-Rust SQL formatter: normalizes core SQL clauses with clean newlines and
/// indentation while leaving string literals, quoted identifiers, and comments untouched.
pub fn format_sql_pretty(sql: &str) -> String {
    let toks = lex_sql_for_format(sql);
    if toks.is_empty() {
        return String::new();
    }

    let word_eq = |idx: usize, kw: &str| -> bool {
        matches!(toks.get(idx), Some(SqlFmtTok::Word(w)) if w.eq_ignore_ascii_case(kw))
    };

    let mut out = String::with_capacity(sql.len() + 32);
    let mut paren_depth: usize = 0;
    let mut in_between = false;
    let mut at_line_start = true;
    let mut prev_no_space_after = false;
    let mut prev_word: Option<String> = None;
    let mut prev_was_op_or_open = true;

    let push_indent = |buf: &mut String, extra: usize, depth: usize| {
        for _ in 0..(depth * 2 + extra) {
            buf.push(' ');
        }
    };

    let mut i = 0usize;
    while i < toks.len() {
        // Multi-word clause detection
        let multi_clause: Option<(usize, &'static str)> = if paren_depth == 0 {
            if word_eq(i, "LEFT") && word_eq(i + 1, "OUTER") && word_eq(i + 2, "JOIN") {
                Some((3, "LEFT OUTER JOIN"))
            } else if word_eq(i, "RIGHT") && word_eq(i + 1, "OUTER") && word_eq(i + 2, "JOIN") {
                Some((3, "RIGHT OUTER JOIN"))
            } else if word_eq(i, "FULL") && word_eq(i + 1, "OUTER") && word_eq(i + 2, "JOIN") {
                Some((3, "FULL OUTER JOIN"))
            } else if word_eq(i, "EXPLAIN") && word_eq(i + 1, "QUERY") && word_eq(i + 2, "PLAN") {
                Some((3, "EXPLAIN QUERY PLAN"))
            } else if word_eq(i, "LEFT") && word_eq(i + 1, "JOIN") {
                Some((2, "LEFT JOIN"))
            } else if word_eq(i, "RIGHT") && word_eq(i + 1, "JOIN") {
                Some((2, "RIGHT JOIN"))
            } else if word_eq(i, "INNER") && word_eq(i + 1, "JOIN") {
                Some((2, "INNER JOIN"))
            } else if word_eq(i, "FULL") && word_eq(i + 1, "JOIN") {
                Some((2, "FULL JOIN"))
            } else if word_eq(i, "CROSS") && word_eq(i + 1, "JOIN") {
                Some((2, "CROSS JOIN"))
            } else if word_eq(i, "ORDER") && word_eq(i + 1, "BY") {
                Some((2, "ORDER BY"))
            } else if word_eq(i, "GROUP") && word_eq(i + 1, "BY") {
                Some((2, "GROUP BY"))
            } else if word_eq(i, "UNION") && word_eq(i + 1, "ALL") {
                Some((2, "UNION ALL"))
            } else if word_eq(i, "INSERT") && word_eq(i + 1, "INTO") {
                Some((2, "INSERT INTO"))
            } else if word_eq(i, "DELETE") && word_eq(i + 1, "FROM") {
                Some((2, "DELETE FROM"))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((skip, clause)) = multi_clause {
            if !at_line_start {
                out.push('\n');
            }
            push_indent(&mut out, 0, paren_depth);
            out.push_str(clause);
            at_line_start = false;
            prev_no_space_after = false;
            prev_word = Some(clause.to_string());
            prev_was_op_or_open = true;
            in_between = false;
            i += skip;
            continue;
        }

        match &toks[i] {
            SqlFmtTok::LineComment(c) => {
                if !at_line_start {
                    out.push(' ');
                } else {
                    push_indent(&mut out, 0, paren_depth);
                }
                out.push_str(c);
                out.push('\n');
                at_line_start = true;
                prev_no_space_after = false;
                prev_word = None;
            }
            SqlFmtTok::BlockComment(c) => {
                if at_line_start {
                    push_indent(&mut out, 0, paren_depth);
                } else if !prev_no_space_after {
                    out.push(' ');
                }
                out.push_str(c);
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
            }
            SqlFmtTok::Punct(';') => {
                out.push(';');
                if i + 1 < toks.len() {
                    out.push_str("\n\n");
                    at_line_start = true;
                } else {
                    at_line_start = false;
                }
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = true;
                in_between = false;
            }
            SqlFmtTok::Punct(',') => {
                out.push(',');
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = true;
            }
            SqlFmtTok::Punct('.') => {
                out.push('.');
                at_line_start = false;
                prev_no_space_after = true;
                prev_word = None;
                prev_was_op_or_open = false;
            }
            SqlFmtTok::Punct('(') => {
                if at_line_start {
                    push_indent(&mut out, 0, paren_depth);
                } else if !prev_no_space_after {
                    let need_space = prev_word
                        .as_deref()
                        .map(is_space_before_open_paren_kw)
                        .unwrap_or(true);
                    if need_space {
                        out.push(' ');
                    }
                }
                out.push('(');
                paren_depth += 1;
                at_line_start = false;
                prev_no_space_after = true;
                prev_word = None;
                prev_was_op_or_open = true;
            }
            SqlFmtTok::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                out.push(')');
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = false;
            }
            SqlFmtTok::Punct('*') => {
                if at_line_start {
                    push_indent(&mut out, 0, paren_depth);
                } else if !prev_no_space_after {
                    out.push(' ');
                }
                out.push('*');
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = false;
            }
            SqlFmtTok::Punct(ch) => {
                if at_line_start {
                    push_indent(&mut out, 0, paren_depth);
                } else if !prev_no_space_after {
                    out.push(' ');
                }
                out.push(*ch);
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = false;
            }
            SqlFmtTok::Op(op) => {
                if op == "::" {
                    out.push_str("::");
                    at_line_start = false;
                    prev_no_space_after = true;
                    prev_word = None;
                    prev_was_op_or_open = false;
                } else {
                    let is_unary_sign = (op == "-" || op == "+")
                        && prev_was_op_or_open
                        && matches!(toks.get(i + 1), Some(SqlFmtTok::Number(_)));
                    if at_line_start {
                        push_indent(&mut out, 0, paren_depth);
                    } else if !prev_no_space_after {
                        out.push(' ');
                    }
                    out.push_str(op);
                    at_line_start = false;
                    prev_no_space_after = is_unary_sign;
                    prev_word = None;
                    prev_was_op_or_open = true;
                }
            }
            SqlFmtTok::Word(w) => {
                let upper = w.to_ascii_uppercase();
                let is_major_clause = paren_depth == 0
                    && matches!(
                        upper.as_str(),
                        "SELECT"
                            | "FROM"
                            | "WHERE"
                            | "JOIN"
                            | "HAVING"
                            | "LIMIT"
                            | "OFFSET"
                            | "VALUES"
                            | "SET"
                            | "UPDATE"
                            | "UNION"
                            | "EXCEPT"
                            | "INTERSECT"
                            | "RETURNING"
                            | "WITH"
                    );
                let is_sub_clause = paren_depth == 0
                    && ((upper == "AND" && !in_between) || upper == "OR" || upper == "ON");

                if is_major_clause {
                    if !at_line_start {
                        out.push('\n');
                    }
                    push_indent(&mut out, 0, paren_depth);
                    out.push_str(&upper);
                    in_between = false;
                    prev_was_op_or_open = true;
                } else if is_sub_clause {
                    if !at_line_start {
                        out.push('\n');
                    }
                    push_indent(&mut out, 2, paren_depth);
                    out.push_str(&upper);
                    prev_was_op_or_open = true;
                } else {
                    if at_line_start {
                        push_indent(&mut out, 0, paren_depth);
                    } else if !prev_no_space_after {
                        out.push(' ');
                    }
                    if is_sql_keyword(w) {
                        out.push_str(&upper);
                        if upper == "BETWEEN" {
                            in_between = true;
                        } else if upper == "AND" && in_between {
                            in_between = false;
                        }
                        prev_was_op_or_open = true;
                    } else {
                        out.push_str(w);
                        prev_was_op_or_open = false;
                    }
                }
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = Some(upper);
            }
            SqlFmtTok::StringLit(s) | SqlFmtTok::QuotedIdent(s) | SqlFmtTok::Number(s) => {
                if at_line_start {
                    push_indent(&mut out, 0, paren_depth);
                } else if !prev_no_space_after {
                    out.push(' ');
                }
                out.push_str(s);
                at_line_start = false;
                prev_no_space_after = false;
                prev_word = None;
                prev_was_op_or_open = false;
            }
        }
        i += 1;
    }

    out.trim_end().to_string()
}

/// Tokenizes SQL into colored spans for the lightweight syntax-highlighting preview strip.
pub fn tokenize_sql_for_highlight(sql: &str) -> Vec<(SqlHighlightKind, String)> {
    let mut out = Vec::new();
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 120 {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            // Collapse multiline whitespace to single space for compact preview strip.
            let has_nl = sql[start..i].contains('\n');
            out.push((SqlHighlightKind::Punct, if has_nl { " ".into() } else { sql[start..i].to_string() }));
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push((SqlHighlightKind::Comment, sql[start..i].to_string()));
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push((SqlHighlightKind::Comment, sql[start..i].to_string()));
            continue;
        }
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push((SqlHighlightKind::StringLit, sql[start..i].to_string()));
            continue;
        }
        if b == b'"' || b == b'`' {
            let q = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push((SqlHighlightKind::Ident, sql[start..i].to_string()));
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || (bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)))
            {
                i += 1;
            }
            out.push((SqlHighlightKind::Number, sql[start..i].to_string()));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            let ch = sql[i..].chars().next().unwrap_or('_');
            i += ch.len_utf8();
            while i < bytes.len() {
                let nb = bytes[i];
                if nb.is_ascii_alphanumeric() || nb == b'_' || nb == b'$' {
                    i += 1;
                } else if nb >= 0x80 {
                    let c = sql[i..].chars().next().unwrap_or('_');
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let text = &sql[start..i];
            let kind = if is_sql_keyword(text) {
                SqlHighlightKind::Keyword
            } else {
                SqlHighlightKind::Ident
            };
            out.push((kind, text.to_string()));
            continue;
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        out.push((SqlHighlightKind::Punct, ch.to_string()));
    }
    out
}

/// Extracts the trailing identifier or qualified `table.column` token from `sql`.
pub fn extract_sql_tail_token(sql: &str) -> (usize, &str) {
    let bytes = sql.as_bytes();
    let mut start = bytes.len();
    while start > 0 {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            start -= 1;
        } else {
            break;
        }
    }
    (start, &sql[start..])
}

/// Extracts `(alias_or_table_lower -> table_name)` references following `FROM` / `JOIN` / `UPDATE`.
fn extract_sql_table_aliases(sql: &str, tables: &[TableSchema]) -> (Vec<String>, HashMap<String, String>) {
    let toks = lex_sql_for_format(sql);
    let mut referenced = Vec::new();
    let mut aliases = HashMap::new();
    let mut i = 0usize;
    while i < toks.len() {
        let is_tbl_intro = matches!(
            &toks[i],
            SqlFmtTok::Word(w)
                if w.eq_ignore_ascii_case("FROM")
                    || w.eq_ignore_ascii_case("JOIN")
                    || w.eq_ignore_ascii_case("UPDATE")
                    || w.eq_ignore_ascii_case("INTO")
        );
        if is_tbl_intro
            && let Some(SqlFmtTok::Word(tbl_raw) | SqlFmtTok::QuotedIdent(tbl_raw)) = toks.get(i + 1)
        {
            let tbl_clean = tbl_raw.trim_matches(|c| c == '"' || c == '`');
            if let Some(found) = tables.iter().find(|t| t.name.eq_ignore_ascii_case(tbl_clean)) {
                if !referenced.iter().any(|r: &String| r.eq_ignore_ascii_case(&found.name)) {
                    referenced.push(found.name.clone());
                }
                let next_idx = if matches!(toks.get(i + 2), Some(SqlFmtTok::Word(w)) if w.eq_ignore_ascii_case("AS"))
                {
                    i + 3
                } else {
                    i + 2
                };
                if let Some(SqlFmtTok::Word(alias)) = toks.get(next_idx)
                    && !is_sql_keyword(alias)
                {
                    aliases.insert(alias.to_ascii_lowercase(), found.name.clone());
                }
            }
        }
        i += 1;
    }
    (referenced, aliases)
}

/// Common SQL keywords offered alongside schema tables/columns in SQL completion.
const SQL_COMPLETION_KEYWORDS: &[(&str, &str)] = &[
    ("SELECT", "关键字"),
    ("FROM", "关键字"),
    ("WHERE", "关键字"),
    ("JOIN", "关键字"),
    ("LEFT JOIN", "关键字"),
    ("INNER JOIN", "关键字"),
    ("GROUP BY", "关键字"),
    ("ORDER BY", "关键字"),
    ("HAVING", "关键字"),
    ("LIMIT", "关键字"),
    ("OFFSET", "关键字"),
    ("DISTINCT", "关键字"),
    ("INSERT INTO", "关键字"),
    ("VALUES", "关键字"),
    ("UPDATE", "关键字"),
    ("SET", "关键字"),
    ("DELETE FROM", "关键字"),
    ("CREATE TABLE", "关键字"),
    ("ALTER TABLE", "关键字"),
    ("AND", "关键字"),
    ("OR", "关键字"),
    ("IN", "关键字"),
    ("IS NULL", "关键字"),
    ("IS NOT NULL", "关键字"),
    ("LIKE", "关键字"),
    ("BETWEEN", "关键字"),
    ("CASE WHEN", "关键字"),
    ("COUNT(", "聚合函数"),
    ("SUM(", "聚合函数"),
    ("AVG(", "聚合函数"),
    ("MAX(", "聚合函数"),
    ("MIN(", "聚合函数"),
    ("COALESCE(", "函数"),
    ("DESC", "排序"),
    ("ASC", "排序"),
];

/// Smart default column width (px) for database result grid columns.
pub fn default_db_col_width(col_name: &str, numeric: bool) -> f32 {
    let lower = col_name.to_ascii_lowercase();
    if lower == "id" || lower.ends_with("_id") {
        92.0
    } else if numeric {
        112.0
    } else if lower.contains("email")
        || lower.contains("url")
        || lower.contains("created")
        || lower.contains("updated")
        || lower.contains("time")
    {
        184.0
    } else {
        144.0
    }
}

/// Deterministic comparator for sorting `DbValue` cells in-memory without touching custom SQL.
pub fn compare_db_values(a: &DbValue, b: &DbValue) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (DbValue::Null, DbValue::Null) => Ordering::Equal,
        (DbValue::Null, _) => Ordering::Greater,
        (_, DbValue::Null) => Ordering::Less,
        (DbValue::Int64(x), DbValue::Int64(y)) => x.cmp(y),
        (DbValue::UInt64(x), DbValue::UInt64(y)) => x.cmp(y),
        (DbValue::Float64(x), DbValue::Float64(y)) => x.total_cmp(y),
        (DbValue::Int64(x), DbValue::Float64(y)) => (*x as f64).total_cmp(y),
        (DbValue::Float64(x), DbValue::Int64(y)) => x.total_cmp(&(*y as f64)),
        (DbValue::Bool(x), DbValue::Bool(y)) => x.cmp(y),
        _ => a
            .to_display_string()
            .to_ascii_lowercase()
            .cmp(&b.to_display_string().to_ascii_lowercase()),
    }
}

/// Matches up to `limit` table, `table.column`, or SQL keyword completion suggestions based on the trailing SQL token.
pub fn match_schema_completions(
    sql: &str,
    tables: &[TableSchema],
    limit: usize,
) -> Vec<SqlCompletionItem> {
    if limit == 0 {
        return Vec::new();
    }
    let (start, token) = extract_sql_tail_token(sql);
    if tables.is_empty() {
        if token.len() < 2 || token.contains('.') {
            return Vec::new();
        }
        let q_up = token.to_ascii_uppercase();
        return SQL_COMPLETION_KEYWORDS
            .iter()
            .filter(|(kw, _)| kw.starts_with(&q_up) && *kw != q_up)
            .take(limit)
            .map(|(kw, detail)| SqlCompletionItem {
                label: (*kw).to_string(),
                detail: (*detail).to_string(),
                is_table: false,
            })
            .collect();
    }
    let (ref_tables, aliases) = extract_sql_table_aliases(sql, tables);

    // Case 1: Qualified `prefix.col_part` (or trailing `prefix.`)
    if let Some((lhs_raw, rhs_raw)) = token.split_once('.') {
        let lhs_lower = lhs_raw.to_ascii_lowercase();
        let rhs_lower = rhs_raw.to_ascii_lowercase();
        let resolved_alias = aliases.get(&lhs_lower).cloned();
        let mut scored: Vec<(u8, SqlCompletionItem)> = Vec::new();

        for t in tables {
            let alias_hit = resolved_alias
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&t.name));
            let name_exact = t.name.eq_ignore_ascii_case(lhs_raw);
            let name_prefix = t.name.to_ascii_lowercase().starts_with(&lhs_lower);
            if !(alias_hit || name_exact || (!lhs_lower.is_empty() && name_prefix)) {
                continue;
            }
            let qualifier = if alias_hit && !name_exact {
                lhs_raw.to_string()
            } else {
                t.name.clone()
            };
            for c in &t.columns {
                let col_lower = c.name.to_ascii_lowercase();
                if rhs_lower.is_empty() {
                    let score = if alias_hit || name_exact { 0 } else { 1 };
                    scored.push((
                        score,
                        SqlCompletionItem {
                            label: format!("{qualifier}.{}", c.name),
                            detail: c.data_type.clone(),
                            is_table: false,
                        },
                    ));
                } else if col_lower == rhs_lower {
                    continue;
                } else if col_lower.starts_with(&rhs_lower) {
                    let score = if alias_hit || name_exact { 0 } else { 2 };
                    scored.push((
                        score,
                        SqlCompletionItem {
                            label: format!("{qualifier}.{}", c.name),
                            detail: c.data_type.clone(),
                            is_table: false,
                        },
                    ));
                } else if col_lower.contains(&rhs_lower) {
                    let score = if alias_hit || name_exact { 1 } else { 3 };
                    scored.push((
                        score,
                        SqlCompletionItem {
                            label: format!("{qualifier}.{}", c.name),
                            detail: c.data_type.clone(),
                            is_table: false,
                        },
                    ));
                }
            }
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.label.cmp(&b.1.label)));
        scored.dedup_by(|a, b| a.1.label.eq_ignore_ascii_case(&b.1.label));
        return scored.into_iter().take(limit).map(|(_, item)| item).collect();
    }

    // Case 2: Empty trailing token (after whitespace / punctuation)
    if token.is_empty() {
        let prev_word = sql[..start]
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_end_matches([',', '(', ';']);
        let expect_table = prev_word.eq_ignore_ascii_case("FROM")
            || prev_word.eq_ignore_ascii_case("JOIN")
            || prev_word.eq_ignore_ascii_case("INTO")
            || prev_word.eq_ignore_ascii_case("UPDATE")
            || prev_word.eq_ignore_ascii_case("TABLE");
        let expect_col = !expect_table && !ref_tables.is_empty();

        if expect_col {
            let mut out = Vec::new();
            for rt in &ref_tables {
                if let Some(t) = tables.iter().find(|t| t.name.eq_ignore_ascii_case(rt)) {
                    for c in &t.columns {
                        out.push(SqlCompletionItem {
                            label: format!("{}.{}", t.name, c.name),
                            detail: c.data_type.clone(),
                            is_table: false,
                        });
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
            }
            return out;
        }

        return tables
            .iter()
            .take(limit)
            .map(|t| SqlCompletionItem {
                label: t.name.clone(),
                detail: format!("{} 列", t.columns.len()),
                is_table: true,
            })
            .collect();
    }

    // Case 3: Plain identifier prefix/substring matching tables and `table.column`
    let q = token.to_ascii_lowercase();
    let mut scored: Vec<(u8, SqlCompletionItem)> = Vec::new();
    for t in tables {
        let t_lower = t.name.to_ascii_lowercase();
        let is_ref = ref_tables.iter().any(|r| r.eq_ignore_ascii_case(&t.name));

        if t_lower != q {
            if t_lower.starts_with(&q) {
                scored.push((
                    0,
                    SqlCompletionItem {
                        label: t.name.clone(),
                        detail: format!("{} 列", t.columns.len()),
                        is_table: true,
                    },
                ));
            } else if t_lower.contains(&q) {
                scored.push((
                    2,
                    SqlCompletionItem {
                        label: t.name.clone(),
                        detail: format!("{} 列", t.columns.len()),
                        is_table: true,
                    },
                ));
            }
        }

        for c in &t.columns {
            let c_lower = c.name.to_ascii_lowercase();
            let qual_label = format!("{}.{}", t.name, c.name);
            if t_lower == q {
                // User finished typing the exact table name -> offer its columns next!
                scored.push((
                    1,
                    SqlCompletionItem {
                        label: qual_label,
                        detail: c.data_type.clone(),
                        is_table: false,
                    },
                ));
            } else if c_lower.starts_with(&q) {
                scored.push((
                    if is_ref { 1 } else { 3 },
                    SqlCompletionItem {
                        label: qual_label,
                        detail: c.data_type.clone(),
                        is_table: false,
                    },
                ));
            } else if c_lower.contains(&q) {
                scored.push((
                    if is_ref { 2 } else { 4 },
                    SqlCompletionItem {
                        label: qual_label,
                        detail: c.data_type.clone(),
                        is_table: false,
                    },
                ));
            }
        }
    }

    if token.len() >= 2 {
        let q_up = token.to_ascii_uppercase();
        for &(kw, detail) in SQL_COMPLETION_KEYWORDS {
            if kw.starts_with(&q_up) && kw != q_up {
                scored.push((
                    5,
                    SqlCompletionItem {
                        label: kw.to_string(),
                        detail: detail.to_string(),
                        is_table: false,
                    },
                ));
            }
        }
    }

    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.label.cmp(&b.1.label)));
    scored.dedup_by(|a, b| a.1.label.eq_ignore_ascii_case(&b.1.label));
    scored.into_iter().take(limit).map(|(_, item)| item).collect()
}

/// Replaces the partial token immediately before `cursor_byte` (UTF-8 byte offset) with `completion`,
/// preserving everything after the cursor (e.g. trailing `;` or `WHERE ...`), and returns
/// `(updated_sql, new_cursor_byte)`.
pub fn apply_sql_completion_at_cursor(
    sql: &str,
    cursor_byte: usize,
    completion: &str,
) -> (String, usize) {
    let mut cursor = cursor_byte.min(sql.len());
    while cursor > 0 && !sql.is_char_boundary(cursor) {
        cursor -= 1;
    }
    let before = &sql[..cursor];
    let after = &sql[cursor..];
    let (start, tok) = extract_sql_tail_token(before);
    let prefix = if !tok.is_empty() {
        format!("{}{}", &before[..start], completion)
    } else if before.is_empty()
        || before.ends_with(|c: char| c.is_whitespace() || matches!(c, '(' | ',' | '.'))
    {
        format!("{before}{completion}")
    } else {
        format!("{before} {completion}")
    };
    let new_cursor = prefix.len();
    (format!("{prefix}{after}"), new_cursor)
}

/// Replaces the trailing partial token (or appends cleanly) with `completion`.
#[cfg(test)]
pub fn apply_sql_completion(sql: &str, completion: &str) -> String {
    apply_sql_completion_at_cursor(sql, sql.len(), completion).0
}

/// Extracts `(host_without_port, port)` from a ClickHouse / MongoDB URL/URI so the Port field works on edit.
fn split_url_host_port(raw: &str, default_port: &str) -> (String, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), default_port.to_string());
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, trimmed),
    };
    if scheme.is_some_and(|s| s.eq_ignore_ascii_case("mongodb+srv")) {
        return (trimmed.to_string(), String::new());
    }
    let (authority, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    // Only split port for single-host authority without IPv6 ambiguity.
    let (host_part, port_part) = if hostport.contains(',') || hostport.starts_with('[') {
        (hostport, default_port.to_string())
    } else if let Some((h, p)) = hostport.rsplit_once(':')
        && !p.is_empty()
        && p.chars().all(|c| c.is_ascii_digit())
    {
        (h, p.to_string())
    } else {
        (hostport, default_port.to_string())
    };
    let mut rebuilt = String::new();
    if let Some(s) = scheme {
        rebuilt.push_str(s);
        rebuilt.push_str("://");
    }
    if let Some(u) = userinfo {
        rebuilt.push_str(u);
        rebuilt.push('@');
    }
    rebuilt.push_str(host_part);
    rebuilt.push_str(suffix);
    (rebuilt, port_part)
}

/// Applies an explicit `port` into a ClickHouse / MongoDB host or URL/URI cleanly.
fn apply_port_to_url(raw_host: &str, default_scheme: &str, port: &str, default_port: &str) -> String {
    let host = raw_host.trim();
    let eff_port = if port.trim().is_empty() {
        default_port
    } else {
        port.trim()
    };
    let (scheme, rest) = match host.split_once("://") {
        Some((s, r)) => (s, r),
        None => (default_scheme, host),
    };
    if scheme.eq_ignore_ascii_case("mongodb+srv") {
        return format!("{scheme}://{rest}");
    }
    let (authority, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    if hostport.contains(',') || hostport.starts_with('[') {
        return format!("{scheme}://{rest}");
    }
    let clean_host = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => hostport,
    };
    let mut out = format!("{scheme}://");
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(clean_host);
    if !eff_port.is_empty() {
        out.push(':');
        out.push_str(eff_port);
    }
    out.push_str(suffix);
    out
}

/// Validates and parses an inline cell edit value according to `ColumnDef.data_type` / `old_value`.
pub fn parse_typed_cell_value(
    raw: &str,
    col_def: Option<&ColumnDef>,
    old_value: &DbValue,
) -> Result<DbValue, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("NULL") {
        if col_def.is_some_and(|c| !c.nullable) {
            return Err("该列不允许为空（NOT NULL）".into());
        }
        return Ok(DbValue::Null);
    }
    let ty = col_def
        .map(|c| c.data_type.to_ascii_uppercase())
        .unwrap_or_default();
    let is_bool = ty.starts_with("BOOL") || matches!(old_value, DbValue::Bool(_));
    let is_int = ty.contains("INT")
        || ty.contains("SERIAL")
        || matches!(old_value, DbValue::Int64(_) | DbValue::UInt64(_));
    let is_float = ty.contains("FLOAT")
        || ty.contains("DOUBLE")
        || ty.contains("REAL")
        || ty.contains("NUMERIC")
        || ty.contains("DECIMAL")
        || matches!(old_value, DbValue::Float64(_));

    if is_bool {
        return match trimmed.to_ascii_lowercase().as_str() {
            "true" | "1" | "t" | "yes" => Ok(DbValue::Bool(true)),
            "false" | "0" | "f" | "no" => Ok(DbValue::Bool(false)),
            _ => Err("请输入合法布尔值（true / false）".into()),
        };
    }
    if is_int {
        if let Ok(i) = trimmed.parse::<i64>() {
            return Ok(DbValue::Int64(i));
        }
        if matches!(old_value, DbValue::UInt64(_))
            && let Ok(u) = trimmed.parse::<u64>()
        {
            return Ok(DbValue::UInt64(u));
        }
        return Err("该列为整数类型，请输入合法整数（或 NULL）".into());
    }
    if is_float {
        if let Ok(f) = trimmed.parse::<f64>()
            && f.is_finite()
        {
            return Ok(DbValue::Float64(f));
        }
        return Err("该列为数值类型，请输入合法数字（或 NULL）".into());
    }
    Ok(DbValue::Text(raw.to_string()))
}

/// Wraps the first statement in `sql` with dialect-appropriate `EXPLAIN` / `EXPLAIN QUERY PLAN`.
pub fn build_explain_sql(dialect: Dialect, sql: &str) -> Result<String, String> {
    let first = split_sql(sql, dialect)
        .into_iter()
        .next()
        .map(|s| s.text)
        .unwrap_or_else(|| sql.to_string());
    let trimmed = first.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err("请输入需要查看执行计划的 SQL 语句".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("EXPLAIN ") || upper == "EXPLAIN" {
        return Ok(trimmed.to_string());
    }
    Ok(match dialect {
        Dialect::Sqlite => format!("EXPLAIN QUERY PLAN {trimmed}"),
        Dialect::Postgres | Dialect::MySql | Dialect::ClickHouse => {
            format!("EXPLAIN {trimmed}")
        }
    })
}

impl AtelierApp {
    pub fn db_select_connection(
        &mut self,
        conn_id: String,
        cx: &mut Context<Self>,
    ) {
        self.database.selected_conn_id = conn_id.clone();
        self.database.collapsed_conns.remove(&conn_id);
        self.database.expanded_conns.insert(conn_id.clone());
        self.db_col_widths.clear();
        self.database.selected_table_name = None;
        self.database.selected_table_schema_ns = None;
        self.database.current_result = None;
        self.database.result_fetched_masked = false;
        self.database.last_executed_sql.clear();
        self.database.last_script_run = None;
        self.database.last_sql_error = None;
        self.database.driver_crash_msg = None;
        self.database.selected_row_idx = None;
        self.database.inspector_fields.clear();
        self.database.staged_conn_id = None;
        self.database.staged_edits.clear();
        self.database.staged_edit_col = None;
        self.database.staged_edit_row_idx = None;
        self.database.staged_edit_pk = None;
        self.database.staged_preview_sql.clear();
        self.database.staged_needs_confirm = false;
        self.database.pending_confirm = None;
        self.database.active_filters.clear();
        self.database.sort_col = None;
        self.database.sort_desc = false;
        self.database.designer_table = None;
        self.database.designer_ddl_preview.clear();
        self.database.er_focus_table = None;
        self.database.er_graph = None;
        self.database.codegen_output.clear();
        self.database.faker_sql_preview.clear();
        self.database.export_preview.clear();
        self.database.export_preview_dirty = true;
        self.database.export_overwrite_confirm_path = None;
        self.database.ai_context = None;
        self.database.ai_answer = None;
        self.database.sessions.clear();
        self.database.pending_kill_session = None;
        self.database.sessions_kv_subview = SessionsKvSubView::Primary;
        self.database.redis_tree = KeyTree::new(':');
        self.database.redis_prefix.clear();
        self.database.redis_next_cursor = 0;
        self.database.redis_detail = None;
        self.database.mongo_result = None;
        self.database.mongo_error = None;
        self.database.confirm_delete_conn_id = None;
        for tab in &mut self.database.query_tabs {
            tab.last_result = None;
        }

        if let Some(entry) = self.database.current_connection().cloned() {
            self.record_recent(RecentActivityItem {
                key: format!("db:{}", entry.config.id),
                icon: Icon::Database,
                title: entry.config.name.clone(),
                meta: driver_short_label(&entry.config.driver_id).into(),
                env: Some(entry.config.env.clone()),
                target: RecentActivityTarget::DbConn(entry.config.id.clone()),
            });
            let missing = self
                .database
                .workbench
                .hub()
                .locate(&entry.config.driver_id)
                .is_err();
            self.database.missing_driver_id = missing.then(|| entry.config.driver_id.clone());
            if !missing {
                self.database.spawn_load_schema(conn_id, false);
            } else {
                self.database.status_msg = format!(
                    "未安装 {} 驱动，可前往「设置 → 模块」安装",
                    driver_short_label(&entry.config.driver_id)
                );
            }
        }
        cx.notify();
    }

    /// Opens `table_ref`, automatically creating a fresh query tab if the active tab has
    /// unsaved/customized SQL so user work is never silently overwritten.
    pub fn db_open_table_safe(
        &mut self,
        table_ref: String,
        force_new_tab: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cur_dirty = self
            .database
            .query_tabs
            .get(self.database.active_query_tab)
            .is_some_and(|t| t.dirty && !t.sql.trim().is_empty());
        if force_new_tab || cur_dirty {
            self.db_new_query_tab(window, cx);
        }
        self.db_open_table(table_ref, window, cx);
    }

    pub fn db_open_table(
        &mut self,
        table_ref: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (ns, short_name) = match table_ref.split_once('.') {
            Some((s, t)) if !s.trim().is_empty() && !t.trim().is_empty() => {
                (Some(s.trim().to_string()), t.trim().to_string())
            }
            _ => {
                let inferred = self.database.current_schema().and_then(|snap| {
                    snap.tables
                        .iter()
                        .find(|t| t.name.eq_ignore_ascii_case(&table_ref))
                        .map(|t| t.database.clone())
                        .filter(|db| !db.trim().is_empty())
                });
                (inferred, table_ref.trim().to_string())
            }
        };
        self.database.selected_table_schema_ns = ns;
        self.database.selected_table_name = Some(short_name.clone());
        self.database.active_filters.clear();
        self.database.sort_col = None;
        self.database.sort_desc = false;
        self.database.filter_col_idx = 0;
        self.database.pending_confirm = None;
        self.database.last_sql_error = None;
        self.db_col_widths.clear();
        self.database.cancel_staged_cell_edit(window, cx);

        let dialect = self.database.current_dialect();
        let effective_ref = self
            .database
            .selected_table_ref()
            .unwrap_or_else(|| short_name.clone());
        let sql = build_filter_select_sql(
            dialect,
            &effective_ref,
            &[],
            self.database.current_page.limit,
        );
        if let Some(tab) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            tab.title = short_name.clone();
            tab.sql = sql.clone();
            tab.draft_source = None;
            tab.dirty = false;
        }
        self.database
            .sql_input
            .update(cx, |inp, cx| inp.set_value(sql.clone(), window, cx));
        self.database.sql_draft_source = None;
        self.database.refresh_table_tools();
        let conn_id = self.database.selected_conn_id.clone();
        let page = Page {
            limit: self.database.current_page.limit,
            offset: 0,
        };
        self.database.spawn_run_sql(conn_id, sql, page, false);
        cx.notify();
    }

    pub fn db_toggle_sort_col(
        &mut self,
        col: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.database.sort_col.as_deref() == Some(col.as_str()) {
            if !self.database.sort_desc {
                self.database.sort_desc = true;
            } else {
                self.database.sort_col = None;
                self.database.sort_desc = false;
            }
        } else {
            self.database.sort_col = Some(col.clone());
            self.database.sort_desc = false;
        }

        // Only rewrite SQL for a clean single-table browse; for custom / modified SQL,
        // sort the current result page in-memory so the user's SQL is NEVER wiped!
        let active_dirty = self
            .database
            .query_tabs
            .get(self.database.active_query_tab)
            .is_some_and(|t| t.dirty);
        let can_server_sort = !active_dirty
            && self.database.selected_table_ref().is_some()
            && self
                .database
                .sql_input
                .read(cx)
                .value()
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("SELECT * FROM ");

        if can_server_sort
            && let Some(table_ref) = self.database.selected_table_ref()
        {
            let dialect = self.database.current_dialect();
            let sql = build_filter_select_sql_sorted(
                dialect,
                &table_ref,
                &self.database.active_filters,
                self.database.sort_col.as_deref(),
                self.database.sort_desc,
                self.database.current_page.limit,
            );
            if let Some(tab) = self
                .database
                .query_tabs
                .get_mut(self.database.active_query_tab)
            {
                tab.sql = sql.clone();
                tab.dirty = false;
            }
            self.database
                .sql_input
                .update(cx, |i, cx| i.set_value(sql.clone(), window, cx));
            let conn_id = self.database.selected_conn_id.clone();
            self.database.spawn_run_sql(
                conn_id,
                sql,
                Page {
                    limit: self.database.current_page.limit,
                    offset: 0,
                },
                false,
            );
        } else if let Some(page) = self.database.current_result.as_mut()
            && let Some(sort_name) = self.database.sort_col.as_deref()
            && let Some(ci) = page
                .columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(sort_name))
        {
            let desc = self.database.sort_desc;
            page.rows.sort_by(|ra, rb| {
                let va = ra.get(ci).unwrap_or(&DbValue::Null);
                let vb = rb.get(ci).unwrap_or(&DbValue::Null);
                let ord = compare_db_values(va, vb);
                if desc { ord.reverse() } else { ord }
            });
            self.database.status_msg = format!(
                "已按 {sort_name} {}排列当前页",
                if desc { "降序" } else { "升序" }
            );
            self.database.refresh_inspector();
        }
        cx.notify();
    }

    pub fn db_apply_filter_bar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(table_ref) = self.database.selected_table_ref() else {
            self.database.status_msg = "请先在左侧选择数据表".into();
            cx.notify();
            return;
        };
        let cols: Vec<String> = self
            .database
            .current_table_schema()
            .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
            .or_else(|| {
                self.database
                    .current_result
                    .as_ref()
                    .map(|r| r.columns.iter().map(|c| c.name.clone()).collect())
            })
            .unwrap_or_default();
        let Some(col) = cols.get(self.database.filter_col_idx).cloned() else {
            return;
        };
        let val = self.database.filter_val_input.read(cx).value().to_string();
        let dialect = self.database.current_dialect();
        let clause = format_filter_clause(dialect, &col, self.database.filter_op, &val);
        self.db_add_filter_clause(table_ref, clause, window, cx);
    }

    pub fn db_add_filter_clause(
        &mut self,
        table_ref: String,
        clause: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dialect = self.database.current_dialect();
        self.database.active_filters.push(clause);
        let sql = build_filter_select_sql_sorted(
            dialect,
            &table_ref,
            &self.database.active_filters,
            self.database.sort_col.as_deref(),
            self.database.sort_desc,
            self.database.current_page.limit,
        );
        if let Some(tab) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            tab.sql = sql.clone();
            tab.dirty = false;
        }
        self.database
            .sql_input
            .update(cx, |i, cx| i.set_value(sql.clone(), window, cx));
        let cid = self.database.selected_conn_id.clone();
        self.database.spawn_run_sql(
            cid,
            sql,
            Page {
                limit: self.database.current_page.limit,
                offset: 0,
            },
            false,
        );
        cx.notify();
    }

    pub fn db_begin_inline_cell_edit(
        &mut self,
        row_idx: usize,
        col_idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.database.is_effective_read_only() {
            self.push_toast(NotificationType::Warning, "只读模式已锁定，禁止编辑", window, cx);
            return;
        }
        if self.database.effective_masking().enabled || self.database.result_fetched_masked {
            self.push_toast(
                NotificationType::Warning,
                "演示脱敏已开启，编辑已锁定以防回写占位符",
                window,
                cx,
            );
            return;
        }
        let Some(table) = self.database.current_table_schema().cloned() else {
            self.push_toast(
                NotificationType::Info,
                "请先从左侧选择数据表后再编辑单元格",
                window,
                cx,
            );
            return;
        };
        let pks: Vec<String> = table
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        if pks.len() != 1 {
            self.push_toast(
                NotificationType::Info,
                "当前表无单列主键，无法安全原地编辑",
                window,
                cx,
            );
            return;
        }
        let pk_col = &pks[0];
        let Some((col_name, cur_display, pk_val)) =
            self.database.current_result.as_ref().and_then(|p| {
                let col_name = p.columns.get(col_idx)?.name.clone();
                let row = p.rows.get(row_idx)?;
                let cur_display = row
                    .get(col_idx)
                    .map(|v| v.to_display_string())
                    .unwrap_or_default();
                let pk_i = p
                    .columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(pk_col))?;
                let pk_val = row.get(pk_i)?.clone();
                Some((col_name, cur_display, pk_val))
            })
        else {
            return;
        };
        self.database.selected_row_idx = Some(row_idx);
        self.database.selected_col_idx = col_idx;
        self.database.staged_edit_col = Some(col_name);
        self.database.staged_edit_row_idx = Some(row_idx);
        self.database.staged_edit_pk = Some(pk_val);
        self.database.inline_edit_active = true;
        self.database.staged_edit_input.update(cx, |inp, cx| {
            inp.set_value(cur_display, window, cx);
            inp.focus(window, cx);
        });
        self.database.refresh_inspector();
        cx.notify();
    }

    pub fn db_add_designer_column(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self
            .database
            .designer_col_name_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let ty = self
            .database
            .designer_col_type_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if name.is_empty() {
            return;
        }
        if let Some(tbl) = self.database.designer_table.as_mut() {
            tbl.columns.push(ColumnDef {
                name,
                data_type: if ty.is_empty() { "TEXT".into() } else { ty },
                nullable: self.database.designer_col_nullable,
                primary_key: false,
                default_expr: None,
                comment: None,
            });
            self.database
                .designer_col_name_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.database.rebuild_designer_ddl();
            cx.notify();
        }
    }

    pub fn db_run_redis_scan(&mut self, cx: &mut Context<Self>) {
        let Some(entry) = self.database.current_connection().cloned() else {
            return;
        };
        let conn_id = entry.config.id.clone();
        let cfg = entry.config;
        let pat_raw = self
            .database
            .redis_pattern_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let pat = if pat_raw.is_empty() {
            "*".into()
        } else {
            pat_raw
        };
        let pattern_changed = pat != self.database.redis_last_pattern;
        let cursor = if pattern_changed {
            0
        } else {
            self.database.redis_next_cursor
        };
        let hub = self.database.workbench.hub().clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.database.begin_op();
        self.database.runtime.spawn(async move {
            match hub.scan_keys(&cfg, &pat, cursor, 100).await {
                Ok((next_cursor, keys)) => {
                    let _ = tx.send(DbAsyncEvent::RedisScanned {
                        conn_id,
                        pattern: pat,
                        reset: pattern_changed,
                        keys,
                        next_cursor,
                        error: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(DbAsyncEvent::RedisScanned {
                        conn_id,
                        pattern: pat,
                        reset: false,
                        keys: Vec::new(),
                        next_cursor: 0,
                        error: Some(e.to_string()),
                    });
                }
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_run_mongo_query(&mut self, cx: &mut Context<Self>) {
        if self.database.is_busy() {
            return;
        }
        let conn_id = self.database.selected_conn_id.clone();
        let col = self
            .database
            .mongo_collection_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let q = self
            .database
            .mongo_query_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if col.is_empty() {
            self.database.mongo_error = Some("请填写集合名称".into());
            cx.notify();
            return;
        }
        if q.starts_with('[') && mod_db::doc_tools::contains_write_stage(&q) {
            let msg = "已拦截：聚合预览不允许包含 $out / $merge 写入阶段".to_string();
            self.database.mongo_error = Some(msg.clone());
            self.database.status_msg = msg;
            cx.notify();
            return;
        }
        self.database.mongo_error = None;
        let wb = self.database.workbench.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.database.begin_op();
        self.database.runtime.spawn(async move {
            let res = if q.starts_with('[') {
                wb.aggregate(&conn_id, &col, &q).await
            } else {
                wb.find_documents(&conn_id, &col, &q, 50).await
            }
            .map_err(|e| e.to_string());
            let _ = tx.send(DbAsyncEvent::MongoResult {
                conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_toggle_demo_masking(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.database.selected_conn_id.clone();
        self.database.workbench.set_demo_masking(&id, on);
        if on {
            self.database.cancel_staged_cell_edit(window, cx);
            if let Some(detail) = self.database.redis_detail.as_mut() {
                MaskingPolicy::enabled().mask_kv_detail(detail);
            }
            self.database.status_msg = "已开启演示脱敏（编辑已锁定以防回写占位符）".into();
        } else {
            self.database.status_msg = "已关闭演示脱敏".into();
            if self.database.result_fetched_masked && !self.database.last_executed_sql.is_empty() {
                self.database.spawn_refresh_current_page();
            }
        }
        self.database.export_preview_dirty = true;
        self.database.refresh_inspector();
        cx.notify();
    }

    pub fn db_switch_query_tab(
        &mut self,
        target_idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if target_idx >= self.database.query_tabs.len()
            || target_idx == self.database.active_query_tab
        {
            return;
        }
        let cur_sql = self.database.sql_input.read(cx).value().to_string();
        if let Some(cur) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            cur.sql = cur_sql;
            cur.draft_source = self.database.sql_draft_source.clone();
            cur.last_result = self.database.current_result.clone();
        }
        self.database.active_query_tab = target_idx;
        let (next_sql, next_draft, next_res) = {
            let tab = &self.database.query_tabs[target_idx];
            (
                tab.sql.clone(),
                tab.draft_source.clone(),
                tab.last_result.clone(),
            )
        };
        self.database.pending_confirm = None;
        self.database.last_sql_error = None;
        self.database.cancel_staged_cell_edit(window, cx);
        self.database.sql_draft_source = next_draft;
        self.database.current_result = next_res;
        self.database.export_preview_dirty = true;
        self.database.selected_row_idx = self
            .database
            .current_result
            .as_ref()
            .and_then(|p| (!p.rows.is_empty()).then_some(0));
        self.database.refresh_inspector();
        self.database
            .sql_input
            .update(cx, |inp, cx| inp.set_value(next_sql, window, cx));
        cx.notify();
    }

    pub fn db_new_query_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cur_sql = self.database.sql_input.read(cx).value().to_string();
        if let Some(cur) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            cur.sql = cur_sql;
            cur.draft_source = self.database.sql_draft_source.clone();
            cur.last_result = self.database.current_result.clone();
        }
        let seq = self.database.next_query_tab_seq;
        self.database.next_query_tab_seq += 1;
        self.database.query_tabs.push(SqlQueryTab {
            id: format!("qtab-{seq}"),
            title: format!("查询 {seq}"),
            sql: String::new(),
            draft_source: None,
            last_result: None,
            dirty: false,
        });
        self.database.active_query_tab = self.database.query_tabs.len() - 1;
        self.database.pending_confirm = None;
        self.database.last_sql_error = None;
        self.database.cancel_staged_cell_edit(window, cx);
        self.database.sql_draft_source = None;
        self.database.current_result = None;
        self.database.export_preview_dirty = true;
        self.database.selected_row_idx = None;
        self.database.inspector_fields.clear();
        self.database
            .sql_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        cx.notify();
    }

    pub fn db_close_query_tab(
        &mut self,
        idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.database.query_tabs.len() <= 1 || idx >= self.database.query_tabs.len() {
            return;
        }
        self.database.pending_confirm = None;
        self.database.last_sql_error = None;
        if idx == self.database.active_query_tab {
            self.database.query_tabs.remove(idx);
            let next_idx = idx.min(self.database.query_tabs.len() - 1);
            self.database.active_query_tab = next_idx;
            let (next_sql, next_draft, next_res) = {
                let tab = &self.database.query_tabs[next_idx];
                (
                    tab.sql.clone(),
                    tab.draft_source.clone(),
                    tab.last_result.clone(),
                )
            };
            self.database.cancel_staged_cell_edit(window, cx);
            self.database.sql_draft_source = next_draft;
            self.database.current_result = next_res;
            self.database.export_preview_dirty = true;
            self.database.selected_row_idx = self
                .database
                .current_result
                .as_ref()
                .and_then(|p| (!p.rows.is_empty()).then_some(0));
            self.database.refresh_inspector();
            self.database
                .sql_input
                .update(cx, |inp, cx| inp.set_value(next_sql, window, cx));
        } else {
            self.database.query_tabs.remove(idx);
            if idx < self.database.active_query_tab {
                self.database.active_query_tab -= 1;
            }
        }
        cx.notify();
    }

    pub fn db_format_editor_sql(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.database.sql_input.read(cx).value().to_string();
        if raw.trim().is_empty() {
            return;
        }
        let formatted = format_sql_pretty(&raw);
        if let Some(tab) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            tab.sql = formatted.clone();
            tab.dirty = true;
        }
        self.database
            .sql_input
            .update(cx, |inp, cx| inp.set_value(formatted, window, cx));
        self.database.status_msg = "已格式化 SQL".into();
        cx.notify();
    }

    pub fn db_current_completions(&self, cx: &Context<Self>) -> Vec<SqlCompletionItem> {
        if self.database.completion_dismissed {
            return Vec::new();
        }
        let tables: &[TableSchema] = self
            .database
            .current_schema()
            .map(|s| s.tables.as_slice())
            .unwrap_or(&[]);
        let inp = self.database.sql_input.read(cx);
        let raw = inp.value().to_string();
        let mut cursor = inp.cursor().min(raw.len());
        while cursor > 0 && !raw.is_char_boundary(cursor) {
            cursor -= 1;
        }
        let before = &raw[..cursor];
        let (_, tok) = extract_sql_tail_token(before);
        // Only show completions when actively typing an identifier/dot or right after FROM/JOIN/INTO/UPDATE/TABLE.
        let prev_word = before
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_end_matches([',', '(']);
        let after_clause = tok.is_empty()
            && !before.trim().is_empty()
            && !before.trim_end().ends_with(';')
            && matches!(
                prev_word.to_ascii_uppercase().as_str(),
                "FROM" | "JOIN" | "INTO" | "UPDATE" | "TABLE"
            );
        if tok.is_empty() && !after_clause {
            return Vec::new();
        }
        match_schema_completions(before, tables, 8)
    }

    pub fn db_step_completion(&mut self, delta: isize, cx: &mut Context<Self>) {
        let items = self.db_current_completions(cx);
        if items.is_empty() {
            self.database.completion_selected_idx = 0;
            return;
        }
        let len = items.len();
        self.database.completion_selected_idx = if delta < 0 {
            self.database
                .completion_selected_idx
                .checked_sub(1)
                .unwrap_or(len - 1)
        } else {
            (self.database.completion_selected_idx + 1) % len
        };
        cx.notify();
    }

    pub fn db_apply_selected_completion(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items = self.db_current_completions(cx);
        if let Some(item) = items
            .get(self.database.completion_selected_idx)
            .or_else(|| items.first())
        {
            let label = item.label.clone();
            self.db_apply_completion(&label, window, cx);
        }
    }

    pub fn db_apply_completion(
        &mut self,
        completion: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (raw, cursor_byte) = {
            let inp = self.database.sql_input.read(cx);
            (inp.value().to_string(), inp.cursor())
        };
        let (next, new_cursor) = apply_sql_completion_at_cursor(&raw, cursor_byte, completion);
        if let Some(tab) = self
            .database
            .query_tabs
            .get_mut(self.database.active_query_tab)
        {
            tab.sql = next.clone();
            tab.dirty = true;
        }
        self.database.sql_input.update(cx, |inp, cx| {
            inp.set_value(next, window, cx);
            let pos = inp.text().offset_to_position(new_cursor);
            inp.set_cursor_position(pos, window, cx);
        });
        self.database.completion_selected_idx = 0;
        cx.notify();
    }

    pub fn db_explain_editor_sql(&mut self, cx: &mut Context<Self>) {
        let Some(entry) = self.database.current_connection() else {
            return;
        };
        let Some(dialect) = Dialect::from_driver_id(&entry.config.driver_id) else {
            self.database.status_msg = "当前驱动非 SQL 引擎，不支持 EXPLAIN 执行计划".into();
            cx.notify();
            return;
        };
        let raw = self.database.sql_input.read(cx).value().to_string();
        match build_explain_sql(dialect, &raw) {
            Ok(explain_sql) => {
                let conn_id = self.database.selected_conn_id.clone();
                self.database.spawn_explain_sql(conn_id, explain_sql);
            }
            Err(e) => {
                self.database.last_sql_error = Some((e.clone(), false));
                self.database.status_msg = e;
            }
        }
        cx.notify();
    }

    pub fn db_run_editor_sql(
        &mut self,
        first_only: bool,
        confirmed: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.database.completion_dismissed = true;
        let selected = if !first_only {
            read_selected_text(&self.database.sql_input, window, cx)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let used_selection = selected.is_some();
        let raw = selected.unwrap_or_else(|| self.database.sql_input.read(cx).value().to_string());
        if raw.trim().is_empty() {
            self.database.status_msg = "请输入要执行的语句".into();
            cx.notify();
            return;
        }
        let sql = if first_only {
            let dialect = self.database.current_dialect();
            split_sql(&raw, dialect)
                .into_iter()
                .next()
                .map(|s| s.text)
                .unwrap_or(raw)
        } else {
            raw
        };
        if used_selection {
            self.database.status_msg = "正在执行选中的 SQL".into();
        }
        let conn_id = self.database.selected_conn_id.clone();
        let page = Page {
            limit: self.database.current_page.limit,
            offset: 0,
        };
        self.database.spawn_run_sql(conn_id, sql, page, confirmed);
        cx.notify();
    }

    pub fn db_page_step(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.database.last_executed_sql.trim().is_empty() {
            return;
        }
        let limit = self.database.current_page.limit;
        let next_offset = if delta < 0 {
            self.database.current_page.offset.saturating_sub(limit)
        } else {
            self.database.current_page.offset.saturating_add(limit)
        };
        let conn_id = self.database.selected_conn_id.clone();
        let sql = self.database.last_executed_sql.clone();
        self.database.spawn_run_sql(
            conn_id,
            sql,
            Page {
                limit,
                offset: next_offset,
            },
            false,
        );
        cx.notify();
    }

    pub fn db_switch_subtab(
        &mut self,
        tab: DbSubTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.database.active_subtab = tab;
        self.database.tools_menu_open = false;
        self.database.more_menu_open = false;
        self.database.confirm_delete_conn_id = None;
        match tab {
            DbSubTab::Designer | DbSubTab::ErDiagram | DbSubTab::Codegen => {
                self.database.refresh_table_tools();
            }
            DbSubTab::StructureDiff => {
                self.database.recompute_structure_diff();
            }
            DbSubTab::DataDiff => {
                if self.database.data_diff_source_conn_id.is_none() {
                    self.database.data_diff_source_conn_id =
                        Some(self.database.selected_conn_id.clone());
                }
                if self.database.data_diff_target_conn_id.is_none() {
                    self.database.data_diff_target_conn_id = Some(
                        self.database
                            .connections
                            .iter()
                            .find(|c| c.config.id != self.database.selected_conn_id)
                            .map(|c| c.config.id.clone())
                            .unwrap_or_else(|| self.database.selected_conn_id.clone()),
                    );
                }
                if self
                    .database
                    .data_diff_source_table_input
                    .read(cx)
                    .value()
                    .trim()
                    .is_empty()
                    && let Some(t) = self.database.selected_table_ref()
                {
                    self.database
                        .data_diff_source_table_input
                        .update(cx, |i, cx| i.set_value(t.clone(), window, cx));
                    if self
                        .database
                        .data_diff_target_table_input
                        .read(cx)
                        .value()
                        .trim()
                        .is_empty()
                    {
                        self.database
                            .data_diff_target_table_input
                            .update(cx, |i, cx| i.set_value(t, window, cx));
                    }
                }
            }
            DbSubTab::DataTransfer => {
                if self.database.transfer_source_conn_id.is_none() {
                    self.database.transfer_source_conn_id =
                        Some(self.database.selected_conn_id.clone());
                }
                if self.database.transfer_target_conn_id.is_none() {
                    self.database.transfer_target_conn_id = Some(
                        self.database
                            .connections
                            .iter()
                            .find(|c| c.config.id != self.database.selected_conn_id)
                            .map(|c| c.config.id.clone())
                            .unwrap_or_else(|| self.database.selected_conn_id.clone()),
                    );
                }
                if self
                    .database
                    .transfer_source_table_input
                    .read(cx)
                    .value()
                    .trim()
                    .is_empty()
                    && let Some(t) = self.database.selected_table_ref()
                {
                    self.database
                        .transfer_source_table_input
                        .update(cx, |i, cx| i.set_value(t.clone(), window, cx));
                    if self
                        .database
                        .transfer_target_table_input
                        .read(cx)
                        .value()
                        .trim()
                        .is_empty()
                    {
                        self.database
                            .transfer_target_table_input
                            .update(cx, |i, cx| i.set_value(t, window, cx));
                    }
                }
            }
            DbSubTab::FakerExport => {
                if self.database.faker_sql_preview.is_empty() {
                    self.database.generate_faker_preview();
                }
                if self.database.export_preview_dirty || self.database.export_preview.is_empty() {
                    self.database.refresh_export_preview();
                }
            }
            DbSubTab::Audit => {
                let q = self.database.audit_search_input.read(cx).value().to_string();
                self.database.audit_entries = self
                    .database
                    .workbench
                    .audit()
                    .search(&q, None, 80)
                    .unwrap_or_default();
            }
            _ => {}
        }
        cx.notify();
    }

    pub fn db_reset_new_connection_form(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.database.show_conn_form = true;
        self.database.tools_menu_open = false;
        self.database.more_menu_open = false;
        self.database.confirm_delete_conn_id = None;
        self.database.form_editing_conn_id = None;
        self.database.form_driver_id = "drv-postgres".into();
        self.database.form_env = "dev".into();
        self.database.form_project_id = self.active_project_id.clone();
        self.database.form_read_only = false;
        self.database.form_ai_exclude = false;
        self.database.form_ai_samples = AiSampleMode::MaskedSamples;
        self.database.form_mcp_enabled = false;
        self.database.form_ssh_tunnel_id = None;
        self.database.form_pg_sslmode = "disable".into();
        self.database.form_mysql_ssl_mode = "disabled".into();
        self.database.form_redis_tls = false;
        self.database.form_redis_tls_insecure = false;
        self.database.form_test_result = None;
        self.database.form_error = None;
        self.database.form_name_input.update(cx, |i, cx| {
            i.set_value(String::new(), window, cx);
            i.focus(window, cx);
        });
        self.database
            .form_host_input
            .update(cx, |i, cx| i.set_value("127.0.0.1", window, cx));
        self.database
            .form_port_input
            .update(cx, |i, cx| i.set_value("5432", window, cx));
        self.database
            .form_user_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.database
            .form_pass_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.database
            .form_db_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.database
            .form_tls_ca_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn db_open_edit_connection(
        &mut self,
        conn_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(entry) = self.database.workbench.connection(&conn_id) else {
            return;
        };
        let cfg = &entry.config;
        let p = &cfg.params;
        let get = |k: &str| p.get(k).cloned().unwrap_or_default();

        self.database.show_conn_form = true;
        self.database.tools_menu_open = false;
        self.database.more_menu_open = false;
        self.database.confirm_delete_conn_id = None;
        self.database.form_editing_conn_id = Some(conn_id);
        self.database.form_driver_id = cfg.driver_id.clone();
        self.database.form_env = match env_level(&cfg.env) {
            EnvironmentLevel::Prod => "prod".into(),
            EnvironmentLevel::Staging => "staging".into(),
            EnvironmentLevel::Dev => "dev".into(),
        };
        self.database.form_project_id = cfg.project_id.clone();
        self.database.form_read_only = cfg.read_only;
        self.database.form_ai_exclude = cfg.ai_exclude;
        self.database.form_ai_samples = entry.ai_samples;
        self.database.form_mcp_enabled = !cfg.ai_exclude && entry.mcp_enabled;
        self.database.form_ssh_tunnel_id = cfg.ssh_tunnel_host_id.clone();
        self.database.form_test_result = None;
        self.database.form_error = None;

        let (host, port, user, db_name, ca_path) = match cfg.driver_id.as_str() {
            "drv-sqlite" => (get("path"), String::new(), String::new(), String::new(), String::new()),
            "drv-clickhouse" => {
                let (h, prt) = split_url_host_port(&get("url"), "8123");
                (h, prt, get("user"), get("database"), String::new())
            }
            "drv-mongodb" => {
                let (h, prt) = split_url_host_port(&get("uri"), "27017");
                (h, prt, get("username"), get("database"), String::new())
            }
            "drv-redis" => {
                let tls_on = p
                    .get("tls")
                    .or_else(|| p.get("ssl"))
                    .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
                    || get("host").to_ascii_lowercase().starts_with("rediss://");
                let tls_insec = p
                    .get("tls_insecure")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
                self.database.form_redis_tls = tls_on;
                self.database.form_redis_tls_insecure = tls_insec;
                let ca = p
                    .get("tls_ca_file")
                    .or_else(|| p.get("sslrootcert"))
                    .cloned()
                    .unwrap_or_default();
                let port = p.get("port").cloned().unwrap_or_else(|| "6379".into());
                (get("host"), port, get("username"), get("db"), ca)
            }
            "drv-mysql" => {
                let raw_ssl = get("ssl_mode").to_ascii_lowercase();
                self.database.form_mysql_ssl_mode = match raw_ssl.as_str() {
                    "preferred" | "prefer" => "preferred".into(),
                    "required" | "require" => "required".into(),
                    _ => "disabled".into(),
                };
                let port = p.get("port").cloned().unwrap_or_else(|| "3306".into());
                (get("host"), port, get("user"), get("database"), String::new())
            }
            _ => {
                let raw_ssl = get("sslmode").to_ascii_lowercase();
                self.database.form_pg_sslmode = if PG_SSL_MODES.contains(&raw_ssl.as_str()) {
                    raw_ssl
                } else {
                    "disable".into()
                };
                let port = p.get("port").cloned().unwrap_or_else(|| "5432".into());
                let dbname = p
                    .get("dbname")
                    .or_else(|| p.get("database"))
                    .cloned()
                    .unwrap_or_default();
                (get("host"), port, get("user"), dbname, get("sslrootcert"))
            }
        };

        self.database.form_name_input.update(cx, |i, cx| {
            i.set_value(cfg.name.clone(), window, cx);
            i.focus(window, cx);
        });
        self.database
            .form_host_input
            .update(cx, |i, cx| i.set_value(host, window, cx));
        self.database
            .form_port_input
            .update(cx, |i, cx| i.set_value(port, window, cx));
        self.database
            .form_user_input
            .update(cx, |i, cx| i.set_value(user, window, cx));
        self.database
            .form_pass_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.database
            .form_db_input
            .update(cx, |i, cx| i.set_value(db_name, window, cx));
        self.database
            .form_tls_ca_input
            .update(cx, |i, cx| i.set_value(ca_path, window, cx));
        self.database.status_msg = format!("正在编辑连接「{}」", cfg.name);
        cx.notify();
    }

    fn db_collect_form_params(&self, existing: Option<&DbConnectionEntry>, cx: &Context<Self>) -> Result<(String, BTreeMap<String, String>), String> {
        let name = self.database.form_name_input.read(cx).value().trim().to_owned();
        let host = self.database.form_host_input.read(cx).value().trim().to_owned();
        let port = self.database.form_port_input.read(cx).value().trim().to_owned();
        let user = self.database.form_user_input.read(cx).value().trim().to_owned();
        let db_name = self.database.form_db_input.read(cx).value().trim().to_owned();
        let ca_path = self.database.form_tls_ca_input.read(cx).value().trim().to_owned();

        if name.is_empty() || host.is_empty() {
            return Err("请填写连接名称与主机 / 文件路径".into());
        }
        let driver_id = self.database.form_driver_id.clone();
        if driver_id != "drv-sqlite"
            && !port.is_empty()
            && port.parse::<u16>().ok().filter(|p| *p > 0).is_none()
        {
            return Err("端口必须是 1–65535 之间的整数".into());
        }

        let mut params = existing
            .map(|e| e.config.params.clone())
            .unwrap_or_default();

        // Clear form-managed keys so driver/TLS switches leave no stale parameters behind.
        for k in [
            "path",
            "host",
            "port",
            "user",
            "username",
            "dbname",
            "database",
            "db",
            "url",
            "uri",
            "sslmode",
            "sslrootcert",
            "ssl_mode",
            "tls",
            "ssl",
            "tls_insecure",
            "tls_ca_file",
        ] {
            params.remove(k);
        }

        match driver_id.as_str() {
            "drv-sqlite" => {
                params.remove("password_secret_id");
                params.insert("path".into(), host);
                params.insert("create_if_missing".into(), "true".into());
            }
            "drv-clickhouse" => {
                let url = apply_port_to_url(&host, "http", &port, "8123");
                params.insert("url".into(), url);
                if !user.is_empty() {
                    params.insert("user".into(), user);
                }
                if !db_name.is_empty() {
                    params.insert("database".into(), db_name);
                }
            }
            "drv-mongodb" => {
                let uri = apply_port_to_url(&host, "mongodb", &port, "27017");
                params.insert("uri".into(), uri);
                if !user.is_empty() {
                    params.insert("username".into(), user);
                }
                if !db_name.is_empty() {
                    params.insert("database".into(), db_name);
                }
            }
            "drv-redis" => {
                params.insert("host".into(), host);
                params.insert(
                    "port".into(),
                    if port.is_empty() { "6379".into() } else { port },
                );
                if !user.is_empty() {
                    params.insert("username".into(), user);
                }
                if !db_name.is_empty() {
                    params.insert("db".into(), db_name);
                }
                if self.database.form_redis_tls {
                    params.insert("tls".into(), "true".into());
                    if self.database.form_redis_tls_insecure {
                        params.insert("tls_insecure".into(), "true".into());
                    }
                    if !ca_path.is_empty() {
                        params.insert("tls_ca_file".into(), ca_path);
                    }
                }
            }
            "drv-mysql" => {
                params.insert("host".into(), host);
                params.insert(
                    "port".into(),
                    if port.is_empty() { "3306".into() } else { port },
                );
                if !user.is_empty() {
                    params.insert("user".into(), user);
                }
                if !db_name.is_empty() {
                    params.insert("database".into(), db_name);
                }
                params.insert("ssl_mode".into(), self.database.form_mysql_ssl_mode.clone());
            }
            _ => {
                params.insert("host".into(), host);
                params.insert(
                    "port".into(),
                    if port.is_empty() { "5432".into() } else { port },
                );
                if !user.is_empty() {
                    params.insert("user".into(), user);
                }
                if !db_name.is_empty() {
                    params.insert("dbname".into(), db_name);
                }
                params.insert("sslmode".into(), self.database.form_pg_sslmode.clone());
                if self.database.form_pg_sslmode != "disable" && !ca_path.is_empty() {
                    params.insert("sslrootcert".into(), ca_path);
                }
            }
        }

        Ok((name, params))
    }

    pub fn db_test_form_connection(&mut self, cx: &mut Context<Self>) {
        if self.database.is_busy() {
            return;
        }
        self.database.form_error = None;
        let existing = self
            .database
            .form_editing_conn_id
            .as_deref()
            .and_then(|id| self.database.workbench.connection(id));
        let (name, params) = match self.db_collect_form_params(existing.as_ref(), cx) {
            Ok(v) => v,
            Err(e) => {
                self.database.form_error = Some(e.clone());
                self.database.form_test_result = Some(Err(e.clone()));
                self.database.status_msg = e;
                cx.notify();
                return;
            }
        };
        let is_sqlite = self.database.form_driver_id == "drv-sqlite";
        let pass = if is_sqlite {
            String::new()
        } else {
            self.database
                .form_pass_input
                .read(cx)
                .value()
                .replace(['\r', '\n'], "")
        };
        let ephemeral = (!pass.is_empty()).then(|| SecretValue::new(pass));
        let test_id = self
            .database
            .form_editing_conn_id
            .clone()
            .unwrap_or_else(|| format!("test_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        let cfg = ConnectionConfig {
            id: test_id.clone(),
            name: name.clone(),
            driver_id: self.database.form_driver_id.clone(),
            env: self.database.form_env.clone(),
            project_id: self.database.form_project_id.clone(),
            params,
            ssh_tunnel_host_id: self.database.form_ssh_tunnel_id.clone(),
            read_only: self.database.form_read_only,
            ai_exclude: self.database.form_ai_exclude,
        };
        self.database
            .spawn_test_config(test_id, name, cfg, ephemeral);
        cx.notify();
    }

    pub fn db_save_new_connection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.database.form_error = None;
        let editing_id = self.database.form_editing_conn_id.clone();
        let existing = editing_id
            .as_deref()
            .and_then(|id| self.database.workbench.connection(id));
        let driver_id = self.database.form_driver_id.clone();
        let is_sqlite = driver_id == "drv-sqlite";
        let pass = if is_sqlite {
            String::new()
        } else {
            self.database
                .form_pass_input
                .read(cx)
                .value()
                .replace(['\r', '\n'], "")
        };

        let (name, mut params) = match self.db_collect_form_params(existing.as_ref(), cx) {
            Ok(v) => v,
            Err(e) => {
                self.database.form_error = Some(e.clone());
                self.database.status_msg = e;
                cx.notify();
                return;
            }
        };

        let existing_secret_id = existing
            .as_ref()
            .and_then(|e| e.config.params.get("password_secret_id").cloned());

        // Switching an existing connection to SQLite cleans up its stale Vault credential.
        if is_sqlite && let Some(old_sid) = existing_secret_id.as_deref() {
            let deleted = self
                .vault
                .lock()
                .ok()
                .is_some_and(|mut v| !v.is_locked() && v.delete_secret(old_sid).is_ok());
            if deleted {
                self.sync_vault_state();
            }
        }

        // Credentials go strictly into Vault (`SecretScope::Db`), overwriting the existing entry
        // on edit so zero orphan secrets remain.
        if !is_sqlite && !pass.is_empty() {
            let stored = self.vault.lock().ok().and_then(|mut v| {
                let _ = v.check_idle_lock();
                if v.is_locked() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                v.put_secret(
                    existing_secret_id.clone(),
                    format!("DB: {name}"),
                    SecretScope::Db,
                    SecretValue::new(pass),
                )
                .ok()
            });
            match stored {
                Some(meta) => {
                    params.insert("password_secret_id".into(), meta.id);
                    self.sync_vault_state();
                }
                None => {
                    let msg = "保险库已锁定，请先前往「设置 → 保险库」解锁后再保存密码".to_string();
                    self.database.form_error = Some(msg.clone());
                    self.database.status_msg = msg;
                    cx.notify();
                    return;
                }
            }
        }

        let is_edit = editing_id.is_some();
        let id = editing_id
            .unwrap_or_else(|| format!("db_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        let group = existing.as_ref().and_then(|e| e.group.clone());
        let mut tags = existing
            .as_ref()
            .map(|e| e.tags.clone())
            .unwrap_or_default();
        let drv_tag = driver_id.trim_start_matches("drv-").to_string();
        if !tags.iter().any(|t| t == &drv_tag) {
            tags.push(drv_tag);
        }
        let mcp_enabled = !self.database.form_ai_exclude && self.database.form_mcp_enabled;

        let entry = DbConnectionEntry {
            config: ConnectionConfig {
                id: id.clone(),
                name: name.clone(),
                driver_id: driver_id.clone(),
                env: self.database.form_env.clone(),
                project_id: self.database.form_project_id.clone(),
                params,
                ssh_tunnel_host_id: self.database.form_ssh_tunnel_id.clone(),
                read_only: self.database.form_read_only,
                ai_exclude: self.database.form_ai_exclude,
            },
            group,
            tags,
            ai_samples: self.database.form_ai_samples,
            mcp_enabled,
        };

        match self.database.workbench.upsert_connection(entry) {
            Ok(()) => {
                self.database.connections = self.database.workbench.connections();
                self.database.selected_conn_id = id.clone();
                self.database.close_conn_form(window, cx);
                let missing = self
                    .database
                    .workbench
                    .hub()
                    .locate(&driver_id)
                    .is_err();
                self.database.missing_driver_id = missing.then(|| driver_id.clone());
                self.database.status_msg = if is_edit {
                    format!("已更新连接「{name}」")
                } else {
                    format!("已保存连接「{name}」")
                };
                if !missing {
                    self.database.spawn_load_schema(id, true);
                }
            }
            Err(e) => {
                let msg = format!("保存连接失败：{e}");
                self.database.form_error = Some(msg.clone());
                self.database.status_msg = msg;
            }
        }
        cx.notify();
    }

    pub fn db_delete_connection(&mut self, conn_id: String, cx: &mut Context<Self>) {
        if conn_id == DEMO_CONNECTION_ID {
            return;
        }
        let old_secret_id = self
            .database
            .workbench
            .connection(&conn_id)
            .and_then(|e| e.config.params.get("password_secret_id").cloned());
        if let Err(e) = self.database.workbench.remove_connection(&conn_id) {
            self.database.status_msg = format!("移除连接失败：{e}");
            cx.notify();
            return;
        }
        // Clean up the connection's Vault secret so no orphan credentials remain.
        if let Some(sid) = old_secret_id {
            let deleted = self.vault.lock().ok().is_some_and(|mut v| {
                let _ = v.check_idle_lock();
                if v.is_locked() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                !v.is_locked() && v.delete_secret(&sid).is_ok()
            });
            if deleted {
                self.sync_vault_state();
            }
        }
        self.database.connections = self.database.workbench.connections();
        self.database.schema_by_conn.remove(&conn_id);
        let next_id = self
            .database
            .connections
            .first()
            .map(|c| c.config.id.clone())
            .unwrap_or_else(|| DEMO_CONNECTION_ID.into());
        self.database.confirm_delete_conn_id = None;
        self.database.more_menu_open = false;
        self.db_select_connection(next_id, cx);
        self.database.status_msg = "已移除连接并清理关联凭据".into();
        cx.notify();
    }

    pub fn db_run_data_diff(&mut self, cx: &mut Context<Self>) {
        if self.database.is_busy() {
            return;
        }
        let Some(src_id) = self.database.data_diff_source_conn_id.clone() else {
            self.database.status_msg = "请选择源连接".into();
            cx.notify();
            return;
        };
        let Some(tgt_id) = self.database.data_diff_target_conn_id.clone() else {
            self.database.status_msg = "请选择目标连接".into();
            cx.notify();
            return;
        };
        let Some(src_entry) = self.database.workbench.connection(&src_id) else {
            self.database.status_msg = "未找到源连接".into();
            cx.notify();
            return;
        };
        let Some(tgt_entry) = self.database.workbench.connection(&tgt_id) else {
            self.database.status_msg = "未找到目标连接".into();
            cx.notify();
            return;
        };
        let Some(tgt_dialect) = Dialect::from_driver_id(&tgt_entry.config.driver_id) else {
            self.database.status_msg = "目标连接不是 SQL 引擎，无法执行数据对比".into();
            cx.notify();
            return;
        };
        if Dialect::from_driver_id(&src_entry.config.driver_id).is_none() {
            self.database.status_msg = "源连接不是 SQL 引擎，无法执行数据对比".into();
            cx.notify();
            return;
        }
        let src_table = self
            .database
            .data_diff_source_table_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let tgt_table_raw = self
            .database
            .data_diff_target_table_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if src_table.is_empty() {
            self.database.status_msg = "请填写源表名".into();
            cx.notify();
            return;
        }
        let tgt_table = if tgt_table_raw.is_empty() {
            src_table.clone()
        } else {
            tgt_table_raw
        };

        let allow_delete = self.database.data_diff_allow_delete;
        let wb = self.database.workbench.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        let tasks = self.tasks.clone();
        let tid = tasks.push_task(
            "mod-db",
            format!("数据对比 · {src_table} → {tgt_table}"),
            format!("{} → {}", src_entry.config.name, tgt_entry.config.name),
        );
        tasks.update_task(&tid, TaskStatus::Running { percent: 25 }, None);

        self.database.begin_op();
        self.database.data_diff_error = None;
        self.database.status_msg = format!("正在比对数据 {src_table} → {tgt_table}");

        self.database.runtime.spawn(async move {
            let res = diff_table_data(
                wb.hub(),
                &src_entry.config,
                &src_table,
                &tgt_entry.config,
                &tgt_table,
                &DataDiffOptions::default(),
            )
            .await
            .map(|diff| {
                let plan = plan_data_sync(&diff, tgt_dialect, &tgt_table, allow_delete);
                (diff, plan)
            })
            .map_err(|e| e.to_string());

            match &res {
                Ok((diff, plan)) => tasks.update_task(
                    &tid,
                    TaskStatus::Completed,
                    Some(format!(
                        "仅源 {} / 变更 {} / 仅目标 {}（同步语句 {} 条）",
                        diff.only_in_source.len(),
                        diff.changed.len(),
                        diff.only_in_target.len(),
                        plan.statements.len()
                    )),
                ),
                Err(e) => tasks.update_task(&tid, TaskStatus::Failed(e.clone()), None),
            }
            let _ = tx.send(DbAsyncEvent::DataDiffFinished { result: res });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_run_transfer(&mut self, confirmed: bool, cx: &mut Context<Self>) {
        if self.database.is_busy() {
            return;
        }
        let Some(src_id) = self.database.transfer_source_conn_id.clone() else {
            self.database.status_msg = "请选择源连接".into();
            cx.notify();
            return;
        };
        let Some(tgt_id) = self.database.transfer_target_conn_id.clone() else {
            self.database.status_msg = "请选择目标连接".into();
            cx.notify();
            return;
        };
        let Some(src_entry) = self.database.workbench.connection(&src_id) else {
            self.database.status_msg = "未找到源连接".into();
            cx.notify();
            return;
        };
        let Some(tgt_entry) = self.database.workbench.connection(&tgt_id) else {
            self.database.status_msg = "未找到目标连接".into();
            cx.notify();
            return;
        };
        if Dialect::from_driver_id(&src_entry.config.driver_id).is_none()
            || Dialect::from_driver_id(&tgt_entry.config.driver_id).is_none()
        {
            self.database.status_msg = "跨库迁移要求源与目标均为 SQL 引擎连接".into();
            cx.notify();
            return;
        }
        let src_table = self
            .database
            .transfer_source_table_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let tgt_table_raw = self
            .database
            .transfer_target_table_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if src_table.is_empty() {
            self.database.status_msg = "请填写源表名".into();
            cx.notify();
            return;
        }
        let tgt_table = if tgt_table_raw.is_empty() {
            src_table.clone()
        } else {
            tgt_table_raw
        };

        let mut job = TransferJob::new(
            src_entry.config.clone(),
            &src_table,
            tgt_entry.config.clone(),
            &tgt_table,
        );
        job.mode = self.database.transfer_mode;
        job.create_target = self.database.transfer_create_target;

        let cancel = Arc::new(AtomicBool::new(false));
        self.database.transfer_cancel = Some(cancel.clone());
        self.database.transfer_progress = Some(TransferProgress::default());
        self.database.transfer_report = None;
        self.database.transfer_error = None;
        self.database.transfer_needs_confirm = false;
        self.database.begin_op();
        self.database.status_msg = format!("正在迁移 {src_table} → {tgt_table}");

        let tid = self.tasks.push_task(
            "mod-db",
            format!("跨库迁移 · {src_table} → {tgt_table}"),
            format!("{} → {}", src_entry.config.name, tgt_entry.config.name),
        );
        self.tasks
            .update_task(&tid, TaskStatus::Running { percent: 10 }, None);

        let wb = self.database.workbench.clone();
        let tx = self.database.async_tx.clone();
        let tx_prog = tx.clone();
        let wake = self.wake_notify.clone();
        let wake_prog = wake.clone();
        let tasks = self.tasks.clone();
        let tasks_prog = tasks.clone();
        let tid_prog = tid.clone();
        let target_conn_id = tgt_entry.config.id.clone();

        self.database.runtime.spawn(async move {
            let res = wb
                .transfer(job, confirmed, cancel, move |prog| {
                    tasks_prog.update_task(
                        &tid_prog,
                        TaskStatus::Running { percent: 50 },
                        Some(format!(
                            "已读 {} 行 / 已写 {} 行（{} 批）",
                            prog.rows_read, prog.rows_written, prog.batches
                        )),
                    );
                    let _ = tx_prog.send(DbAsyncEvent::TransferProgressUpdate(prog.clone()));
                    wake_prog.notify_waiters();
                })
                .await
                .map_err(|e| {
                    let needs = matches!(e, mod_db::DbError::NeedsConfirmation(_));
                    (needs, e.to_string())
                });

            match &res {
                Ok(report) => tasks.update_task(
                    &tid,
                    TaskStatus::Completed,
                    Some(format!(
                        "写入 {} 行（{} 批，{} ms）",
                        report.progress.rows_written,
                        report.progress.batches,
                        report.progress.elapsed_ms
                    )),
                ),
                Err((true, msg)) => tasks.update_task(
                    &tid,
                    TaskStatus::Failed(format!("需确认：{msg}")),
                    None,
                ),
                Err((false, msg)) => {
                    tasks.update_task(&tid, TaskStatus::Failed(msg.clone()), None)
                }
            }
            let _ = tx.send(DbAsyncEvent::TransferFinished {
                target_conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_stage_cell_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.database.is_effective_read_only() {
            self.database.status_msg = "只读模式已锁定，禁止编辑单元格".into();
            self.database.cancel_staged_cell_edit(window, cx);
            cx.notify();
            return;
        }
        if self.database.effective_masking().enabled || self.database.result_fetched_masked {
            self.database.status_msg =
                "演示脱敏已开启，为防脱敏占位符回写库中已禁止编辑（请先关闭脱敏并刷新）".into();
            self.database.cancel_staged_cell_edit(window, cx);
            cx.notify();
            return;
        }
        let Some(col_name) = self.database.staged_edit_col.clone() else {
            return;
        };
        let Some(table) = self.database.current_table_schema().cloned() else {
            self.database.status_msg = "请先在左侧选择数据表后再修改单元格".into();
            cx.notify();
            return;
        };
        let pks: Vec<&ColumnDef> = table.columns.iter().filter(|c| c.primary_key).collect();
        if pks.len() != 1 {
            self.database.status_msg = "当前表无单列主键，无法安全定位行更新".into();
            cx.notify();
            return;
        }
        let pk_col = pks[0].name.clone();
        let Some(page) = &self.database.current_result else {
            return;
        };
        let Some(row_idx) = self.database.selected_row_idx else {
            return;
        };
        if self.database.staged_edit_row_idx != Some(row_idx) {
            self.database.status_msg = "当前选中行已切换，已取消旧单元格编辑".into();
            self.database.cancel_staged_cell_edit(window, cx);
            cx.notify();
            return;
        }
        let Some(row) = page.rows.get(row_idx) else {
            return;
        };
        let Some(pk_idx) = page
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(&pk_col))
        else {
            self.database.status_msg = format!("当前结果集缺少主键列 {pk_col}");
            cx.notify();
            return;
        };
        let Some(col_idx) = page
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(&col_name))
        else {
            return;
        };
        let pk_value = row[pk_idx].clone();
        if self.database.staged_edit_pk.as_ref() != Some(&pk_value) {
            self.database.status_msg = "目标行主键已变化，已取消旧单元格编辑".into();
            self.database.cancel_staged_cell_edit(window, cx);
            cx.notify();
            return;
        }
        let old_value = row[col_idx].clone();
        let col_def = table
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&col_name));
        let raw_new = self.database.staged_edit_input.read(cx).value().to_string();
        let new_value = match parse_typed_cell_value(&raw_new, col_def, &old_value) {
            Ok(v) => v,
            Err(err) => {
                self.database.status_msg = err;
                cx.notify();
                return;
            }
        };

        let table_ref = self
            .database
            .selected_table_ref()
            .unwrap_or_else(|| table.name.clone());
        let conn_id = self.database.selected_conn_id.clone();
        if self.database.staged_conn_id.as_deref() != Some(conn_id.as_str()) {
            self.database.staged_edits.clear();
            self.database.staged_preview_sql.clear();
            self.database.staged_needs_confirm = false;
            self.database.staged_conn_id = Some(conn_id);
        }

        // Deduplicate edits on the same (table, pk_value, column).
        if let Some(existing) = self.database.staged_edits.iter_mut().find(|e| {
            e.table.eq_ignore_ascii_case(&table_ref)
                && e.pk_value == pk_value
                && e.column.eq_ignore_ascii_case(&col_name)
        }) {
            existing.new_value = new_value;
        } else {
            self.database.staged_edits.push(StagedRowEdit {
                table: table_ref,
                pk_column: pk_col,
                pk_value,
                column: col_name.clone(),
                old_value,
                new_value,
            });
        }
        self.database.staged_preview_sql.clear();
        self.database.staged_needs_confirm = false;
        self.database.cancel_staged_cell_edit(window, cx);
        self.database.status_msg = format!(
            "已暂存修改列 `{col_name}`（待提交 {} 项，可先点「预览 SQL」）",
            self.database.staged_edits.len()
        );
        cx.notify();
    }

    pub fn db_preview_staged(&mut self, cx: &mut Context<Self>) {
        if self.database.staged_edits.is_empty() {
            return;
        }
        let conn_id = self.database.selected_conn_id.clone();
        if self.database.staged_conn_id.as_deref() != Some(conn_id.as_str()) {
            self.database.status_msg = "暂存修改属于其他连接，已清空".into();
            self.database.staged_edits.clear();
            self.database.staged_conn_id = None;
            cx.notify();
            return;
        }
        let wb = self.database.workbench.clone();
        let edits = self.database.staged_edits.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.database.begin_op();
        self.database.runtime.spawn(async move {
            let res = wb
                .preview_staged(&conn_id, edits)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(DbAsyncEvent::StagedPreviewReady {
                conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_commit_staged(&mut self, confirmed: bool, cx: &mut Context<Self>) {
        if self.database.staged_edits.is_empty() {
            return;
        }
        if self.database.is_effective_read_only() {
            self.database.status_msg = "只读模式已锁定，禁止提交暂存修改".into();
            cx.notify();
            return;
        }
        if self.database.effective_masking().enabled {
            self.database.status_msg = "演示脱敏模式下禁止提交单元格修改，请先关闭脱敏".into();
            cx.notify();
            return;
        }
        let conn_id = self.database.selected_conn_id.clone();
        if self.database.staged_conn_id.as_deref() != Some(conn_id.as_str()) {
            self.database.status_msg = "暂存修改不属于当前连接，已拦截提交".into();
            self.database.staged_edits.clear();
            self.database.staged_conn_id = None;
            self.database.staged_needs_confirm = false;
            cx.notify();
            return;
        }
        let wb = self.database.workbench.clone();
        let edits = self.database.staged_edits.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.database.begin_op();
        self.database.runtime.spawn(async move {
            let res = wb
                .commit_staged(&conn_id, edits, confirmed)
                .await
                .map_err(|e| {
                    let needs = matches!(e, mod_db::DbError::NeedsConfirmation(_));
                    (needs, e.to_string())
                });
            let _ = tx.send(DbAsyncEvent::StagedCommitted {
                conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_kill_session(&mut self, session_id: String, confirmed: bool, cx: &mut Context<Self>) {
        if self.database.is_effective_read_only() {
            self.database.status_msg = "只读模式已锁定，禁止终止会话".into();
            self.database.pending_kill_session = None;
            cx.notify();
            return;
        }
        let conn_id = self.database.selected_conn_id.clone();
        let wb = self.database.workbench.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();
        self.database.begin_op();
        self.database.status_msg = format!("正在终止会话 {session_id}…");
        self.database.runtime.spawn(async move {
            let res = wb
                .kill_session(&conn_id, &session_id, confirmed)
                .await
                .map_err(|e| {
                    let needs = matches!(e, mod_db::DbError::NeedsConfirmation(_));
                    (needs, e.to_string())
                });
            let _ = tx.send(DbAsyncEvent::SessionKilled {
                conn_id,
                session_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_ask_ai_sql(&mut self, send_to_llm: bool, cx: &mut Context<Self>) {
        let Some(entry) = self.database.current_connection().cloned() else {
            return;
        };
        if entry.config.ai_exclude {
            self.database.status_msg = "当前连接已标记为仅本机，禁止发送到远程 AI".into();
            cx.notify();
            return;
        }
        let question = self.database.ai_question_input.read(cx).value().trim().to_owned();
        if question.is_empty() {
            self.database.status_msg = "请输入自然语言问题".into();
            cx.notify();
            return;
        }
        let targets: Vec<String> = self
            .database
            .selected_table_name
            .iter()
            .cloned()
            .collect();
        let opts = AiSqlOptions {
            include_samples: self.database.ai_include_samples,
            ..AiSqlOptions::default()
        };
        let wb = self.database.workbench.clone();
        let conn_id = entry.config.id.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();

        if !send_to_llm {
            self.database.begin_op();
            self.database.status_msg = "正在整理表结构与脱敏采样预览".into();
            self.database.runtime.spawn(async move {
                let res = wb
                    .ai_sql_context(&conn_id, &question, &targets, &opts)
                    .await
                    .map_err(|e| e.to_string());
                let _ = tx.send(DbAsyncEvent::AiContextReady {
                    conn_id,
                    result: res,
                });
                wake.notify_waiters();
            });
            cx.notify();
            return;
        }

        let Some(profile) = self.provider_for_role("sql") else {
            self.database.status_msg = "尚未配置 AI 服务，请前往「设置 → AI 服务」配置".into();
            cx.notify();
            return;
        };
        let is_local_ep = profile.base_url.starts_with("http://127.0.0.1")
            || profile.base_url.starts_with("http://localhost")
            || profile.base_url.starts_with("http://[::1]");
        let api_key = if profile.api_key_secret_id.trim().is_empty() && is_local_ep {
            Some(SecretValue::new(String::new()))
        } else {
            self.vault.lock().ok().and_then(|mut v| {
                let _ = v.check_idle_lock();
                if v.is_locked() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                v.get_secret_for_module(&profile.api_key_secret_id, &[PermissionScope::RemoteAi])
                    .ok()
            })
        };
        let Some(api_key) = api_key else {
            self.database.status_msg =
                "保险库未解锁或缺少 AI 密钥，请先前往「设置 → 保险库」检查".into();
            cx.notify();
            return;
        };

        let net = self.config.network.to_ai_client_config();
        let cfg = entry.config.clone();
        self.database.begin_op();
        self.database.status_msg = "正在生成 SQL".into();
        let tid = self
            .tasks
            .push_task("mod-db", "AI SQL 生成", question.clone());
        let tasks = self.tasks.clone();
        self.database.runtime.spawn(async move {
            let res: Result<AiSqlAnswer, String> = async {
                let ctx = wb
                    .ai_sql_context(&conn_id, &question, &targets, &opts)
                    .await
                    .map_err(|e| e.to_string())?;
                let req = build_chat_request(&ctx, &question, &cfg).map_err(|e| e.to_string())?;
                let client = RemoteAiClient::new(&net).map_err(|e| e.to_string())?;
                let ans = ask_ai_sql(&client, &profile, &api_key, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = tx.send(DbAsyncEvent::AiContextReady {
                    conn_id: conn_id.clone(),
                    result: Ok(ctx),
                });
                Ok(ans)
            }
            .await;
            match &res {
                Ok(a) => tasks.update_task(
                    &tid,
                    TaskStatus::Completed,
                    Some(format!("生成 {} 段 SQL", a.sql_blocks.len())),
                ),
                Err(e) => tasks.update_task(&tid, TaskStatus::Failed(e.clone()), None),
            }
            let _ = tx.send(DbAsyncEvent::AiAnswered {
                conn_id,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn db_export_to_file(&mut self, force_overwrite: bool, cx: &mut Context<Self>) {
        match self.database.build_export_text() {
            Ok(text) => {
                let path_str = self.database.export_path_input.read(cx).value().trim().to_owned();
                if path_str.is_empty() {
                    self.database.status_msg = "请填写导出文件路径".into();
                    cx.notify();
                    return;
                }
                let p = PathBuf::from(&path_str);
                if p.exists() && !force_overwrite {
                    self.database.export_overwrite_confirm_path = Some(path_str.clone());
                    self.database.status_msg =
                        "目标文件已存在，请确认是否覆盖导出".into();
                    cx.notify();
                    return;
                }
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match std::fs::write(&p, &text) {
                    Ok(()) => {
                        self.database.export_overwrite_confirm_path = None;
                        self.database.export_preview = text.chars().take(4000).collect();
                        self.database.export_preview_dirty = false;
                        let rows = self
                            .database
                            .current_result
                            .as_ref()
                            .map(|r| r.rows.len())
                            .unwrap_or(0);
                        self.database.status_msg = format!(
                            "已导出当前页 {rows} 行至 {path_str}（{} 字节）",
                            text.len()
                        );
                    }
                    Err(e) => self.database.status_msg = format!("写入导出文件失败：{e}"),
                }
            }
            Err(e) => self.database.status_msg = e,
        }
        cx.notify();
    }

    /// Streams up to 50,000 rows from `last_executed_sql` in background 500-row pages directly to disk,
    /// applying active `MaskingPolicy` and never blocking the UI thread.
    pub fn db_export_full_streaming(&mut self, force_overwrite: bool, cx: &mut Context<Self>) {
        if self.database.export_full_busy {
            return;
        }
        let sql = self.database.last_executed_sql.trim().to_owned();
        if sql.is_empty() {
            self.database.status_msg = "暂无可流式导出的查询语句，请先运行查询".into();
            cx.notify();
            return;
        }
        let path_str = self.database.export_path_input.read(cx).value().trim().to_owned();
        if path_str.is_empty() {
            self.database.status_msg = "请填写导出文件路径".into();
            cx.notify();
            return;
        }
        let p = PathBuf::from(&path_str);
        if p.exists() && !force_overwrite {
            self.database.export_overwrite_confirm_path = Some(path_str);
            self.database.status_msg = "目标文件已存在，请确认是否覆盖导出".into();
            cx.notify();
            return;
        }

        self.database.export_overwrite_confirm_path = None;
        self.database.export_full_busy = true;
        self.database.status_msg = "正在后台分页流式导出全部结果…".into();

        let conn_id = self.database.selected_conn_id.clone();
        let dialect = self.database.current_dialect();
        let table = self
            .database
            .selected_table_ref()
            .unwrap_or_else(|| "query_result".into());
        let fmt_choice = self.database.export_format;
        let masking = self.database.effective_masking();
        let wb = self.database.workbench.clone();
        let tx = self.database.async_tx.clone();
        let wake = self.wake_notify.clone();

        self.database.runtime.spawn(async move {
            const PAGE_SIZE: usize = 500;
            const MAX_ROWS: usize = 50_000;
            let result: Result<(usize, usize), String> = async {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let first = wb
                    .fetch_page(
                        &conn_id,
                        &sql,
                        Page {
                            limit: PAGE_SIZE,
                            offset: 0,
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let format = match fmt_choice {
                    ExportFormatChoice::Csv => ExportFormat::Csv,
                    ExportFormatChoice::Json => ExportFormat::Json,
                    ExportFormatChoice::Jsonl => ExportFormat::Jsonl,
                    ExportFormatChoice::SqlInsert => ExportFormat::SqlInsert {
                        dialect,
                        table,
                        batch_rows: 100,
                    },
                    ExportFormatChoice::Markdown => ExportFormat::Markdown,
                };
                let file = std::fs::File::create(&p).map_err(|e| e.to_string())?;
                let mut writer = std::io::BufWriter::new(file);
                let mut exp = Exporter::new(format, &first.columns, &mut writer, Some(&masking))
                    .map_err(|e| e.to_string())?;
                let mut total_rows = first.rows.len();
                exp.write_rows(&first.rows).map_err(|e| e.to_string())?;
                let mut has_more = first.has_more;
                let mut offset = first.rows.len();
                while has_more && total_rows < MAX_ROWS {
                    let page = wb
                        .fetch_page(
                            &conn_id,
                            &sql,
                            Page {
                                limit: PAGE_SIZE.min(MAX_ROWS - total_rows),
                                offset,
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    if page.rows.is_empty() {
                        break;
                    }
                    total_rows += page.rows.len();
                    offset += page.rows.len();
                    has_more = page.has_more;
                    exp.write_rows(&page.rows).map_err(|e| e.to_string())?;
                }
                let _ = exp.finish().map_err(|e| e.to_string())?;
                drop(writer);
                let bytes = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
                Ok((total_rows, bytes))
            }
            .await;

            match result {
                Ok((rows, bytes)) => {
                    let _ = tx.send(DbAsyncEvent::FullExportFinished {
                        path: path_str,
                        rows,
                        bytes,
                        error: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(DbAsyncEvent::FullExportFinished {
                        path: path_str,
                        rows: 0,
                        bytes: 0,
                        error: Some(e),
                    });
                }
            }
            wake.notify_waiters();
        });
        cx.notify();
    }
}

fn dialect_display_name(d: Dialect) -> &'static str {
    match d {
        Dialect::Sqlite => "SQLite",
        Dialect::Postgres => "PostgreSQL",
        Dialect::MySql => "MySQL",
        Dialect::ClickHouse => "ClickHouse",
    }
}

fn driver_short_label(driver_id: &str) -> &'static str {
    match driver_id {
        "drv-postgres" => "PG",
        "drv-mysql" => "MySQL",
        "drv-sqlite" => "SQLite",
        "drv-redis" => "Redis",
        "drv-clickhouse" => "ClickHouse",
        "drv-mongodb" => "Mongo",
        _ => "DB",
    }
}

fn is_numeric_value(val: &DbValue) -> bool {
    matches!(
        val,
        DbValue::Int64(_) | DbValue::UInt64(_) | DbValue::Float64(_) | DbValue::Decimal(_)
    )
}

fn pg_ssl_label(mode: &str) -> &'static str {
    match mode {
        "disable" => "关闭",
        "prefer" => "优先",
        "require" => "必须",
        "verify-ca" => "校验 CA",
        "verify-full" => "完整校验",
        _ => "关闭",
    }
}

fn mysql_ssl_label(mode: &str) -> &'static str {
    match mode {
        "disabled" => "关闭",
        "preferred" => "优先",
        "required" => "必须",
        _ => "关闭",
    }
}

/// Renders the Database connections & tables tree inside the unified 248px left sidebar (`docs/design/src/sides.mjs`).
pub fn render_database_sidebar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let find_q = db.find_input.read(cx).value().trim().to_owned();

    let filter_box = sidebar_filter_box(&db.find_input, pal);

    let mut list = v_flex().w_full().px(px(8.0)).pb(px(12.0)).gap(px(2.0));
    let active_proj = app.active_project_id.as_deref();
    if active_proj.is_some() {
        list = list.child(
            sidebar_project_filter_row("db-proj-active-row", app.active_project_label(), pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_active_project(None);
                    cx.notify();
                })),
        );
    }

    let visible_conns: Vec<&DbConnectionEntry> = db
        .connections
        .iter()
        .filter(|c| project_matches(c.config.project_id.as_deref(), active_proj))
        .collect();

    if !find_q.is_empty() {
        let q_lower = find_q.to_lowercase();
        let visible_ids: HashSet<&str> = visible_conns
            .iter()
            .map(|c| c.config.id.as_str())
            .collect();
        let conn_hits: Vec<&DbConnectionEntry> = visible_conns
            .iter()
            .copied()
            .filter(|c| {
                c.config.name.to_lowercase().contains(&q_lower)
                    || driver_short_label(&c.config.driver_id)
                        .to_lowercase()
                        .contains(&q_lower)
                    || c.config
                        .project_id
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(&q_lower))
            })
            .collect();
        let hits: Vec<_> = db
            .find_hits
            .iter()
            .filter(|h| visible_ids.contains(h.connection_id.as_str()))
            .collect();

        if conn_hits.is_empty() && hits.is_empty() {
            list = list.child(
                div()
                    .px(px(8.0))
                    .py(px(12.0))
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("没有匹配的连接、表或列"),
            );
        } else {
            for (ci, entry) in conn_hits.into_iter().enumerate() {
                let cid = entry.config.id.clone();
                let meta = SharedString::from(driver_short_label(&entry.config.driver_id));
                list = list.child(
                    sidebar_row(
                        ("db-conn-hit", ci),
                        Some(Icon::Database),
                        entry.config.name.clone(),
                        Some(meta),
                        cid == db.selected_conn_id,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.navigate_to(MainSection::Database, cx);
                        this.db_select_connection(cid.clone(), cx);
                    })),
                );
            }
            for (i, hit) in hits.into_iter().take(40).enumerate() {
                let cid = hit.connection_id.clone();
                let full_table = hit.table.clone();
                let short_tbl = hit
                    .table
                    .rsplit_once('.')
                    .map(|(_, t)| t.to_string())
                    .unwrap_or_else(|| hit.table.clone());
                let label = match &hit.column {
                    Some(c) => format!("{short_tbl}.{c}"),
                    None => hit.table.clone(),
                };
                list = list.child(
                    sidebar_row(
                        ("db-hit", i),
                        Some(Icon::Table),
                        label,
                        Some(SharedString::from(hit.connection_name.clone())),
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.database.selected_conn_id != cid {
                            this.db_select_connection(cid.clone(), cx);
                        }
                        this.navigate_to(MainSection::Database, cx);
                        this.db_open_table(full_table.clone(), window, cx);
                    })),
                );
            }
        }
    } else if visible_conns.is_empty() {
        list = list.child(
            v_flex()
                .flex_none()
                .px(px(8.0))
                .py(px(12.0))
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(if active_proj.is_some() {
                            "当前项目下暂无数据库连接"
                        } else {
                            "暂无数据库连接"
                        }),
                )
                .when(active_proj.is_some(), |el| {
                    el.child(
                        v3_btn(
                            "db-proj-show-all",
                            "显示全部",
                            None,
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_active_project(None);
                            cx.notify();
                        })),
                    )
                }),
        );
    } else {
        const MAX_TABLES_PER_SCHEMA: usize = 200;
        let mut tbl_global_idx = 0usize;
            for (i, entry) in visible_conns.into_iter().enumerate() {
            let id = entry.config.id.clone();
            let is_selected = id == db.selected_conn_id;
            let expanded = db.expanded_conns.contains(&id);
            let prod = env_level(&entry.config.env) == EnvironmentLevel::Prod;
            let installed = db.workbench.hub().locate(&entry.config.driver_id).is_ok();
            let meta = if installed {
                driver_short_label(&entry.config.driver_id)
            } else {
                "未装驱动"
            };
            let is_active_conn = is_selected && db.selected_table_name.is_none();
            let conn_hover_bg = if is_active_conn {
                pal.raise_2
            } else {
                pal.raise
            };
            let hover_bg = pal.raise;
            let conn_id_click = id.clone();
            let conn_id_chev = id.clone();
            let conn_id_ctx = id.clone();
            let can_del_conn = id != DEMO_CONNECTION_ID;
            let confirming_del = db.confirm_delete_conn_id.as_deref() == Some(id.as_str());
            let view_handle = cx.entity().clone();
            let conn_row = with_context_menu(
                ("db-conn-ctx", i),
                h_flex()
                    .id(("db-conn", i))
                    .flex_none()
                    .w_full()
                    .min_h(dim::ROW_H)
                    .px(px(6.0))
                    .gap(px(6.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .bg(if is_active_conn {
                        pal.raise_2
                    } else {
                        Hsla::transparent_black()
                    })
                    .text_size(px(13.0))
                    .line_height(px(20.0))
                    .text_color(if is_selected { pal.text_1 } else { pal.text_2 })
                    .cursor_pointer()
                    .hover(move |s| s.bg(conn_hover_bg))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.navigate_to(MainSection::Database, cx);
                        if this.database.selected_conn_id == conn_id_click {
                            if !this.database.expanded_conns.remove(&conn_id_click) {
                                this.database.expanded_conns.insert(conn_id_click.clone());
                                if !this.database.schema_by_conn.contains_key(&conn_id_click) {
                                    this.database.spawn_load_schema(conn_id_click.clone(), false);
                                }
                            }
                            cx.notify();
                        } else {
                            this.db_select_connection(conn_id_click.clone(), cx);
                        }
                    }))
                    .child(
                        div()
                            .id(("db-conn-chev", i))
                            .flex()
                            .flex_none()
                            .size(px(20.0))
                            .items_center()
                            .justify_center()
                            .rounded(px(4.0))
                            .hover({
                                let h = pal.bg_3;
                                move |s| s.bg(h)
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                if !this.database.expanded_conns.remove(&conn_id_chev) {
                                    this.database.expanded_conns.insert(conn_id_chev.clone());
                                    if !this.database.schema_by_conn.contains_key(&conn_id_chev) {
                                        this.database.spawn_load_schema(conn_id_chev.clone(), false);
                                    }
                                }
                                cx.notify();
                            }))
                            .child(icon_14(
                                if expanded {
                                    Icon::ChevronDown
                                } else {
                                    Icon::ChevronRight
                                },
                                pal.text_3,
                            )),
                    )
                    .when(prod, |el| el.child(prod_tick(pal)))
                    .child(div().flex_1().min_w_0().truncate().child(entry.config.name.clone()))
                    .child(
                        div()
                            .flex_none()
                            .pl(px(6.0))
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(meta),
                    ),
                move |menu, _window, _cx| {
                    let v1 = view_handle.clone();
                    let v2 = view_handle.clone();
                    let v3 = view_handle.clone();
                    let v4 = view_handle.clone();
                    let v5 = view_handle.clone();
                    let c1 = conn_id_ctx.clone();
                    let c2 = conn_id_ctx.clone();
                    let c3 = conn_id_ctx.clone();
                    let c4 = conn_id_ctx.clone();
                    let c5 = conn_id_ctx.clone();
                    menu.item(PopupMenuItem::new("刷新表结构").on_click(move |_, _, cx| {
                        let c = c1.clone();
                        v1.update(cx, |this, cx| {
                            this.database.expanded_conns.insert(c.clone());
                            this.database.spawn_load_schema(c, true);
                            cx.notify();
                        });
                    }))
                    .item(PopupMenuItem::new("新建查询标签").on_click(move |_, window, cx| {
                        let c = c2.clone();
                        v2.update(cx, |this, cx| {
                            if this.database.selected_conn_id != c {
                                this.db_select_connection(c, cx);
                            }
                            this.navigate_to(MainSection::Database, cx);
                            this.database.active_subtab = DbSubTab::Query;
                            this.db_new_query_tab(window, cx);
                        });
                    }))
                    .separator()
                    .item(PopupMenuItem::new("测试连接").on_click(move |_, _, cx| {
                        let c = c3.clone();
                        v3.update(cx, |this, cx| {
                            if !this.database.is_busy() {
                                this.database.spawn_test_connection(c);
                                cx.notify();
                            }
                        });
                    }))
                    .item(PopupMenuItem::new("编辑连接").on_click(move |_, window, cx| {
                        let c = c4.clone();
                        v4.update(cx, |this, cx| {
                            this.navigate_to(MainSection::Database, cx);
                            this.db_open_edit_connection(c, window, cx);
                        });
                    }))
                    .separator()
                    .item(
                        PopupMenuItem::new("移除连接")
                            .disabled(!can_del_conn)
                            .on_click(move |_, _, cx| {
                                let c = c5.clone();
                                v5.update(cx, |this, cx| {
                                    this.database.confirm_delete_conn_id = Some(c);
                                    cx.notify();
                                });
                            }),
                    )
                },
            );

            list = list.child(conn_row);

            if confirming_del && can_del_conn {
                let del_id = id.clone();
                list = list.child(
                    h_flex()
                        .flex_none()
                        .w_full()
                        .pl(px(24.0))
                        .pr(px(6.0))
                        .py(px(4.0))
                        .gap(px(6.0))
                        .items_center()
                        .rounded(dim::RAD_ROW)
                        .bg(pal.danger_tint)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .text_color(pal.danger)
                                .child("确认移除连接？"),
                        )
                        .child(
                            v3_btn(("db-sb-del-ok", i), "移除", None, BtnKind::Danger, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.db_delete_connection(del_id.clone(), cx);
                                })),
                        )
                        .child(
                            v3_btn(("db-sb-del-no", i), "取消", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.database.confirm_delete_conn_id = None;
                                    cx.notify();
                                })),
                        ),
                );
            }

            // Expanded multi-schema & tables tree directly under expanded connection (`sides.mjs` `sideDb`)
            if expanded {
                if let Some(snap) = db.schema_by_conn.get(&entry.config.id) {
                    let is_sqlite = entry.config.driver_id == "drv-sqlite";
                    let default_schema = if is_sqlite { "main" } else { "public" };
                    let mut by_schema: BTreeMap<String, Vec<&TableSchema>> = BTreeMap::new();
                    for t in &snap.tables {
                        let sname = if t.database.trim().is_empty() {
                            default_schema.to_string()
                        } else {
                            t.database.clone()
                        };
                        by_schema.entry(sname).or_default().push(t);
                    }
                    if by_schema.is_empty() {
                        by_schema.insert(default_schema.to_string(), Vec::new());
                    }

                    for (si, (schema_name, tables)) in by_schema.into_iter().enumerate() {
                        let schema_key = (entry.config.id.clone(), schema_name.clone());
                        let schema_expanded = !db.collapsed_schemas.contains(&schema_key);
                        let toggle_key = schema_key.clone();
                        let refresh_conn = entry.config.id.clone();

                        // Level-1 schema row (`pl=24px`): click toggles collapse, right icon reloads schema
                        list = list.child(
                            h_flex()
                                .id(("db-schema-hdr", i * 64 + si))
                                .flex_none()
                                .w_full()
                                .min_h(dim::ROW_H)
                                .pl(px(24.0))
                                .pr(px(4.0))
                                .gap(px(6.0))
                                .items_center()
                                .rounded(dim::RAD_ROW)
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .text_color(pal.text_2)
                                .cursor_pointer()
                                .hover(move |s| s.bg(hover_bg))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !this.database.collapsed_schemas.remove(&toggle_key) {
                                        this.database.collapsed_schemas.insert(toggle_key.clone());
                                    }
                                    cx.notify();
                                }))
                                .child(icon_14(
                                    if schema_expanded {
                                        Icon::ChevronDown
                                    } else {
                                        Icon::ChevronRight
                                    },
                                    pal.text_3,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono_font_family())
                                        .child(schema_name.clone()),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .font_family(mono_font_family())
                                        .text_size(px(12.0))
                                        .text_color(pal.text_3)
                                        .child(tables.len().to_string()),
                                )
                                .child(
                                    div()
                                        .id(("db-schema-refresh", i * 64 + si))
                                        .flex()
                                        .flex_none()
                                        .size(px(22.0))
                                        .items_center()
                                        .justify_center()
                                        .rounded(px(4.0))
                                        .cursor_pointer()
                                        .hover({
                                            let h = pal.bg_3;
                                            move |s| s.bg(h)
                                        })
                                        .tooltip(tip("刷新表结构"))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.database
                                                .spawn_load_schema(refresh_conn.clone(), true);
                                            cx.notify();
                                        }))
                                        .child(icon_12(Icon::Sync, pal.text_3)),
                                ),
                        );

                        if !schema_expanded {
                            continue;
                        }

                        // Level-2 table rows (`pl=32px`), expandable to Level-3 column preview
                        let total_in_schema = tables.len();
                        for t in tables.into_iter().take(MAX_TABLES_PER_SCHEMA) {
                            let ti = tbl_global_idx;
                            tbl_global_idx += 1;
                            let qualified_ref = if is_sqlite && schema_name.eq_ignore_ascii_case("main") {
                                t.name.clone()
                            } else {
                                format!("{schema_name}.{}", t.name)
                            };
                            let tbl_expand_key = (entry.config.id.clone(), qualified_ref.clone());
                            let tbl_expanded = db.expanded_tables.contains(&tbl_expand_key);
                            let active_tbl = is_selected
                                && db
                                    .selected_table_name
                                    .as_deref()
                                    .is_some_and(|n| n.eq_ignore_ascii_case(&t.name))
                                && db
                                    .selected_table_schema_ns
                                    .as_deref()
                                    .is_none_or(|ns| ns.eq_ignore_ascii_case(&schema_name));
                            let meta_s = format!("{} 列", t.columns.len());
                            let t_bg = if active_tbl {
                                pal.raise_2
                            } else {
                                Hsla::transparent_black()
                            };
                            let t_hover = if active_tbl { pal.raise_2 } else { pal.raise };
                            let conn_for_tbl = entry.config.id.clone();
                            let qref_click = qualified_ref.clone();
                            let qref_ctx = qualified_ref.clone();
                            let tname_copy = t.name.clone();
                            let col_names_for_select: Vec<String> =
                                t.columns.iter().map(|c| c.name.clone()).collect();
                            let view_tbl = cx.entity().clone();
                            let conn_ctx_tbl = entry.config.id.clone();

                            list = list.child(with_context_menu(
                                ("db-tbl-ctx", ti),
                                h_flex()
                                    .id(("db-tbl", ti))
                                    .flex_none()
                                    .w_full()
                                    .min_h(dim::ROW_H)
                                    .pl(px(30.0))
                                    .pr(px(8.0))
                                    .gap(px(5.0))
                                    .items_center()
                                    .rounded(dim::RAD_ROW)
                                    .bg(t_bg)
                                    .text_size(px(13.0))
                                    .line_height(px(20.0))
                                    .text_color(if active_tbl { pal.text_1 } else { pal.text_2 })
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(t_hover))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        if this.database.selected_conn_id != conn_for_tbl {
                                            this.db_select_connection(conn_for_tbl.clone(), cx);
                                        }
                                        this.navigate_to(MainSection::Database, cx);
                                        this.database.active_subtab = DbSubTab::Query;
                                        this.db_open_table_safe(qref_click.clone(), false, window, cx);
                                    }))
                                    .child(
                                        div()
                                            .id(("db-tbl-chev", ti))
                                            .flex()
                                            .flex_none()
                                            .size(px(18.0))
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(4.0))
                                            .hover({
                                                let h = pal.bg_3;
                                                move |s| s.bg(h)
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                if !this.database.expanded_tables.remove(&tbl_expand_key) {
                                                    this.database
                                                        .expanded_tables
                                                        .insert(tbl_expand_key.clone());
                                                }
                                                cx.notify();
                                            }))
                                            .child(icon_12(
                                                if tbl_expanded {
                                                    Icon::ChevronDown
                                                } else {
                                                    Icon::ChevronRight
                                                },
                                                pal.text_3,
                                            )),
                                    )
                                    .child(icon_14(
                                        Icon::Table,
                                        if active_tbl { pal.text_2 } else { pal.text_3 },
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono_font_family())
                                            .child(t.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .flex_none()
                                            .font_family(mono_font_family())
                                            .text_size(px(12.0))
                                            .text_color(pal.text_3)
                                            .child(meta_s),
                                    ),
                                move |menu, _window, _cx| {
                                    let v1 = view_tbl.clone();
                                    let v2 = view_tbl.clone();
                                    let v3 = view_tbl.clone();
                                    let v4 = view_tbl.clone();
                                    let v5 = view_tbl.clone();
                                    let v6 = view_tbl.clone();
                                    let c1 = conn_ctx_tbl.clone();
                                    let c2 = conn_ctx_tbl.clone();
                                    let c3 = conn_ctx_tbl.clone();
                                    let c4 = conn_ctx_tbl.clone();
                                    let c5 = conn_ctx_tbl.clone();
                                    let q1 = qref_ctx.clone();
                                    let q2 = qref_ctx.clone();
                                    let q3 = qref_ctx.clone();
                                    let q4 = qref_ctx.clone();
                                    let q5 = qref_ctx.clone();
                                    let cols = col_names_for_select.clone();
                                    let tn = tname_copy.clone();
                                    menu.item(PopupMenuItem::new("浏览数据").on_click(
                                        move |_, window, cx| {
                                            let (c, q) = (c1.clone(), q1.clone());
                                            v1.update(cx, |this, cx| {
                                                if this.database.selected_conn_id != c {
                                                    this.db_select_connection(c, cx);
                                                }
                                                this.navigate_to(MainSection::Database, cx);
                                                this.database.active_subtab = DbSubTab::Query;
                                                this.db_open_table(q, window, cx);
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::new("在新标签中浏览").on_click(
                                        move |_, window, cx| {
                                            let (c, q) = (c2.clone(), q2.clone());
                                            v2.update(cx, |this, cx| {
                                                if this.database.selected_conn_id != c {
                                                    this.db_select_connection(c, cx);
                                                }
                                                this.navigate_to(MainSection::Database, cx);
                                                this.database.active_subtab = DbSubTab::Query;
                                                this.db_open_table_safe(q, true, window, cx);
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::new("生成 SELECT 语句").on_click(
                                        move |_, window, cx| {
                                            let (c, q, cols) = (c3.clone(), q3.clone(), cols.clone());
                                            v3.update(cx, |this, cx| {
                                                if this.database.selected_conn_id != c {
                                                    this.db_select_connection(c, cx);
                                                }
                                                this.navigate_to(MainSection::Database, cx);
                                                this.database.active_subtab = DbSubTab::Query;
                                                let d = this.database.current_dialect();
                                                let col_list = if cols.is_empty() {
                                                    "*".to_string()
                                                } else {
                                                    cols.iter()
                                                        .map(|cn| d.quote_ident(cn))
                                                        .collect::<Vec<_>>()
                                                        .join(", ")
                                                };
                                                let sql = format!(
                                                    "SELECT {col_list}\nFROM {}\nLIMIT 100;",
                                                    d.quote_table_ref(&q)
                                                );
                                                this.db_new_query_tab(window, cx);
                                                this.database.sql_input.update(cx, |i, cx| {
                                                    i.set_value(sql, window, cx);
                                                    i.focus(window, cx);
                                                });
                                                cx.notify();
                                            });
                                        },
                                    ))
                                    .separator()
                                    .item(PopupMenuItem::new("打开表设计").on_click(
                                        move |_, window, cx| {
                                            let (c, q) = (c4.clone(), q4.clone());
                                            v4.update(cx, |this, cx| {
                                                if this.database.selected_conn_id != c {
                                                    this.db_select_connection(c, cx);
                                                }
                                                this.navigate_to(MainSection::Database, cx);
                                                this.database.selected_table_name = Some(
                                                    q.rsplit_once('.')
                                                        .map(|(_, t)| t.to_string())
                                                        .unwrap_or(q),
                                                );
                                                this.database.refresh_table_tools();
                                                this.db_switch_subtab(DbSubTab::Designer, window, cx);
                                            });
                                        },
                                    ))
                                    .item(PopupMenuItem::new("生成实体代码").on_click(
                                        move |_, window, cx| {
                                            let (c, q) = (c5.clone(), q5.clone());
                                            v5.update(cx, |this, cx| {
                                                if this.database.selected_conn_id != c {
                                                    this.db_select_connection(c, cx);
                                                }
                                                this.navigate_to(MainSection::Database, cx);
                                                this.database.selected_table_name = Some(
                                                    q.rsplit_once('.')
                                                        .map(|(_, t)| t.to_string())
                                                        .unwrap_or(q),
                                                );
                                                this.database.refresh_table_tools();
                                                this.db_switch_subtab(DbSubTab::Codegen, window, cx);
                                            });
                                        },
                                    ))
                                    .separator()
                                    .item(PopupMenuItem::new("复制表名").on_click(
                                        move |_, window, cx| {
                                            let name = tn.clone();
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                name.clone(),
                                            ));
                                            v6.update(cx, |this, cx| {
                                                this.push_toast(
                                                    NotificationType::Info,
                                                    format!("已复制表名 {name}"),
                                                    window,
                                                    cx,
                                                );
                                            });
                                        },
                                    ))
                                },
                            ));

                            // Level-3 expanded columns preview
                            if tbl_expanded {
                                for (ci, col) in t.columns.iter().take(48).enumerate() {
                                    let is_fk = t
                                        .foreign_keys
                                        .iter()
                                        .any(|fk| fk.column == col.name);
                                    let tag = if col.primary_key {
                                        Some("PK")
                                    } else if is_fk {
                                        Some("FK")
                                    } else {
                                        None
                                    };
                                    let cname_insert = col.name.clone();
                                    list = list.child(
                                        h_flex()
                                            .id(("db-tbl-col", ti * 64 + ci))
                                            .flex_none()
                                            .w_full()
                                            .h(px(24.0))
                                            .pl(px(54.0))
                                            .pr(px(8.0))
                                            .gap(px(6.0))
                                            .items_center()
                                            .rounded(px(4.0))
                                            .font_family(mono_font_family())
                                            .text_size(px(11.5))
                                            .text_color(pal.text_3)
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(hover_bg))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    cname_insert.clone(),
                                                ));
                                                this.push_toast(
                                                    NotificationType::Info,
                                                    format!("已复制列名 {cname_insert}"),
                                                    window,
                                                    cx,
                                                );
                                            }))
                                            .when_some(tag, |el, tg| {
                                                el.child(
                                                    div()
                                                        .flex_none()
                                                        .text_size(px(10.0))
                                                        .text_color(if tg == "PK" {
                                                            pal.accent_ink
                                                        } else {
                                                            pal.text_3
                                                        })
                                                        .child(tg),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_color(pal.text_2)
                                                    .child(col.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .flex_none()
                                                    .max_w(px(72.0))
                                                    .truncate()
                                                    .text_size(px(11.0))
                                                    .text_color(pal.text_3)
                                                    .child(col.data_type.clone()),
                                            ),
                                    );
                                }
                            }
                        }
                        if total_in_schema > MAX_TABLES_PER_SCHEMA {
                            list = list.child(
                                div()
                                    .pl(px(40.0))
                                    .pr(px(8.0))
                                    .py(px(6.0))
                                    .text_size(px(12.0))
                                    .text_color(pal.text_3)
                                    .child(format!(
                                        "… 其余 {} 张表，可用顶部搜索定位",
                                        total_in_schema - MAX_TABLES_PER_SCHEMA
                                    )),
                            );
                        }
                    }
                } else {
                    let load_cid = entry.config.id.clone();
                    list = list.child(
                        h_flex()
                            .id(("db-load-schema-row", i))
                            .flex_none()
                            .w_full()
                            .min_h(dim::ROW_H)
                            .pl(px(24.0))
                            .pr(px(8.0))
                            .gap(px(6.0))
                            .items_center()
                            .rounded(dim::RAD_ROW)
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover_bg))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.database.spawn_load_schema(load_cid.clone(), true);
                                cx.notify();
                            }))
                            .child(icon_14(Icon::Sync, pal.text_3))
                            .child("读取表结构"),
                    );
                }
            }
        }
    }

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(filter_box)
        .child(
            div()
                .id("db-sidebar-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(list),
        )
        .into_any_element()
}

/// Right-side 380px overlay drawer for creating or editing a database connection
/// (keeps the 248px sidebar clean and uncrushed per v3 spec).
fn render_connection_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let is_sqlite = db.form_driver_id == "drv-sqlite";
    let is_postgres = db.form_driver_id == "drv-postgres";
    let is_redis = db.form_driver_id == "drv-redis";
    let is_mysql = db.form_driver_id == "drv-mysql";
    let is_editing = db.form_editing_conn_id.is_some();

    let lbl = |text: &'static str| {
        div()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(text)
    };
    let field = |inp: &Entity<InputState>, mono: bool| v3_input(inp, pal.bg_1, mono);

    let mut drv_row = h_flex().gap(px(6.0)).flex_wrap();
    for &(drv_id, label) in SUPPORTED_DRIVERS {
        let active = db.form_driver_id == drv_id;
        drv_row = drv_row.child(
            v3_btn(
                SharedString::from(format!("fdrv-{drv_id}")),
                label,
                None,
                if active {
                    BtnKind::Active
                } else {
                    BtnKind::Secondary
                },
                false,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.database.form_driver_id = drv_id.to_owned();
                this.database.form_test_result = None;
                this.database.form_error = None;
                let default_port = match drv_id {
                    "drv-postgres" => "5432",
                    "drv-mysql" => "3306",
                    "drv-redis" => "6379",
                    "drv-clickhouse" => "8123",
                    "drv-mongodb" => "27017",
                    _ => "",
                };
                this.database
                    .form_port_input
                    .update(cx, |i, cx| i.set_value(default_port.to_owned(), window, cx));
                if drv_id == "drv-sqlite" {
                    // Clear any typed password and default localhost host when switching to local SQLite.
                    this.database.clear_sensitive_inputs(window, cx);
                    let cur_host = this.database.form_host_input.read(cx).value().trim().to_owned();
                    if cur_host == "127.0.0.1" || cur_host.eq_ignore_ascii_case("localhost") {
                        this.database
                            .form_host_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    }
                } else if this.database.form_host_input.read(cx).value().trim().is_empty() {
                    this.database
                        .form_host_input
                        .update(cx, |i, cx| i.set_value("127.0.0.1".to_owned(), window, cx));
                }
                cx.notify();
            })),
        );
    }

    let mut env_seg = seg_container(pal);
    for (ev, label) in [("dev", "开发"), ("staging", "预发"), ("prod", "生产")] {
        let ev_s = ev.to_string();
        env_seg = env_seg.child(
            seg_item(
                SharedString::from(format!("fenv-{ev}")),
                label,
                db.form_env == ev,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.database.form_env = ev_s.clone();
                cx.notify();
            })),
        );
    }

    let tunnel_label = match &db.form_ssh_tunnel_id {
        Some(id) => {
            let host_name = SshAssetStore::load_or_starter(&db.ssh_assets_path)
                .ok()
                .and_then(|s| s.hosts.into_iter().find(|h| h.id == *id).map(|h| h.name))
                .unwrap_or_else(|| "已选跳板机".into());
            format!("经隧道 · {host_name}")
        }
        None => "直连".into(),
    };

    // Driver-specific TLS / SSL configuration section (friendly Chinese labels, zero raw sslmode jargon)
    let tls_section: Option<AnyElement> = if is_postgres {
        let mut mode_row = h_flex().gap(px(4.0)).flex_wrap();
        for &mode in PG_SSL_MODES {
            let active = db.form_pg_sslmode == mode;
            mode_row = mode_row.child(
                v3_btn(
                    SharedString::from(format!("fpg-ssl-{mode}")),
                    pg_ssl_label(mode),
                    None,
                    if active {
                        BtnKind::Active
                    } else {
                        BtnKind::Secondary
                    },
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.database.form_pg_sslmode = mode.to_owned();
                    cx.notify();
                })),
            );
        }
        Some(
            v_flex()
                .gap(px(6.0))
                .child(lbl("加密连接（TLS）"))
                .child(mode_row)
                .when(db.form_pg_sslmode != "disable", |el| {
                    el.child(
                        h_flex()
                            .w_full()
                            .gap(px(6.0))
                            .items_center()
                            .child(div().flex_1().min_w_0().child(field(&db.form_tls_ca_input, true)))
                            .child(
                                browse_icon_btn("db-pg-ca-browse", "选择 CA 证书文件", pal)
                                    .on_click(cx.listener(|_, _, window, cx| {
                                        pick_file_for("选择 CA 证书文件", window, cx, |this, path, window, cx| {
                                            this.database.form_tls_ca_input.update(cx, |i, cx| {
                                                i.set_value(path.to_string_lossy().into_owned(), window, cx);
                                            });
                                        });
                                    })),
                            ),
                    )
                })
                .into_any_element(),
        )
    } else if is_redis {
        Some(
            v_flex()
                .gap(px(8.0))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(pal.text_2)
                                .child("启用 TLS 加密"),
                        )
                        .child(
                            toggle_switch("form-redis-tls", db.form_redis_tls, pal).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.database.form_redis_tls = !this.database.form_redis_tls;
                                    if !this.database.form_redis_tls {
                                        this.database.form_redis_tls_insecure = false;
                                    }
                                    cx.notify();
                                }),
                            ),
                        ),
                )
                .when(db.form_redis_tls, |el| {
                    el.child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_3)
                                    .child("跳过证书校验"),
                            )
                            .child(
                                toggle_switch(
                                    "form-redis-tls-insec",
                                    db.form_redis_tls_insecure,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.database.form_redis_tls_insecure =
                                        !this.database.form_redis_tls_insecure;
                                    cx.notify();
                                })),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(6.0))
                            .items_center()
                            .child(div().flex_1().min_w_0().child(field(&db.form_tls_ca_input, true)))
                            .child(
                                browse_icon_btn("db-redis-ca-browse", "选择 CA 证书文件", pal)
                                    .on_click(cx.listener(|_, _, window, cx| {
                                        pick_file_for("选择 CA 证书文件", window, cx, |this, path, window, cx| {
                                            this.database.form_tls_ca_input.update(cx, |i, cx| {
                                                i.set_value(path.to_string_lossy().into_owned(), window, cx);
                                            });
                                        });
                                    })),
                            ),
                    )
                })
                .into_any_element(),
        )
    } else if is_mysql {
        let mut ssl_row = h_flex().gap(px(4.0)).flex_wrap();
        for &mode in MYSQL_SSL_MODES {
            let active = db.form_mysql_ssl_mode == mode;
            ssl_row = ssl_row.child(
                v3_btn(
                    SharedString::from(format!("fmy-ssl-{mode}")),
                    mysql_ssl_label(mode),
                    None,
                    if active {
                        BtnKind::Active
                    } else {
                        BtnKind::Secondary
                    },
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.database.form_mysql_ssl_mode = mode.to_owned();
                    cx.notify();
                })),
            );
        }
        Some(
            v_flex()
                .gap(px(6.0))
                .child(lbl("加密连接（SSL）"))
                .child(ssl_row)
                .into_any_element(),
        )
    } else {
        None
    };

    let ai_sample_seg = seg_container(pal)
        .child(
            seg_item(
                "form-ai-samples-masked",
                "脱敏采样",
                db.form_ai_samples == AiSampleMode::MaskedSamples,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.form_ai_samples = AiSampleMode::MaskedSamples;
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "form-ai-samples-ddl",
                "仅发结构",
                db.form_ai_samples == AiSampleMode::DdlOnly,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.form_ai_samples = AiSampleMode::DdlOnly;
                cx.notify();
            })),
        );

    let mcp_on = !db.form_ai_exclude && db.form_mcp_enabled;
    let mcp_row = h_flex()
        .w_full()
        .py(px(2.0))
        .items_center()
        .justify_between()
        .when(db.form_ai_exclude, |el| el.opacity(0.45))
        .child(
            v_flex()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(pal.text_1)
                        .child("允许本地只读服务访问"),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(if db.form_ai_exclude {
                            "仅本机连接已禁用外部访问"
                        } else {
                            "供本机编码助手只读查询"
                        }),
                ),
        )
        .child(
            toggle_switch("form-mcp-enabled", mcp_on, pal).on_click(cx.listener(
                |this, _, _, cx| {
                    if !this.database.form_ai_exclude {
                        this.database.form_mcp_enabled = !this.database.form_mcp_enabled;
                        cx.notify();
                    }
                },
            )),
        );

    let form_error_banner = db.form_error.as_ref().map(|msg| {
        h_flex()
            .w_full()
            .px(px(10.0))
            .py(px(8.0))
            .gap(px(8.0))
            .items_start()
            .rounded(dim::RAD_ROW)
            .bg(pal.danger_tint)
            .border_1()
            .border_color(pal.danger.opacity(0.35))
            .child(div().mt(px(2.0)).child(icon_14(Icon::CircleAlert, pal.danger)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.danger)
                    .child(msg.clone()),
            )
    });

    let test_feedback = db.form_test_result.as_ref().map(|res| match res {
        Ok((ver, ms)) => h_flex()
            .w_full()
            .px(px(10.0))
            .py(px(8.0))
            .gap(px(8.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .bg(pal.bg_1)
            .border_1()
            .border_color(pal.line)
            .child(icon_14(Icon::Check, pal.live))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_2)
                    .child(format!("连接成功 · {ms} ms · {ver}")),
            ),
        Err(msg) => h_flex()
            .w_full()
            .px(px(10.0))
            .py(px(8.0))
            .gap(px(8.0))
            .items_start()
            .rounded(dim::RAD_ROW)
            .bg(pal.danger_tint)
            .border_1()
            .border_color(pal.danger.opacity(0.35))
            .child(div().mt(px(2.0)).child(icon_14(Icon::CircleAlert, pal.danger)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.danger)
                    .child(msg.clone()),
            ),
    });

    let form_body = v_flex()
        .w_full()
        .p(px(16.0))
        .gap(px(12.0))
        .when_some(form_error_banner, |el, b| el.child(b))
        .child(v_flex().gap(px(6.0)).child(lbl("数据库引擎")).child(drv_row))
        .child(
            v_flex()
                .gap(px(4.0))
                .child(lbl("连接名称"))
                .child(field(&db.form_name_input, false)),
        )
        .child(
            v_flex()
                .gap(px(4.0))
                .child(lbl(if is_sqlite { "文件路径" } else { "主机地址" }))
                .child(if is_sqlite {
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .child(div().flex_1().min_w_0().child(field(&db.form_host_input, true)))
                        .child(
                            browse_icon_btn(
                                "db-sqlite-browse",
                                "选择 SQLite 数据库文件",
                                pal,
                            )
                            .on_click(cx.listener(|_, _, window, cx| {
                                pick_file_for("选择 SQLite 数据库文件", window, cx, |this, path, window, cx| {
                                    this.database.form_host_input.update(cx, |i, cx| {
                                        i.set_value(path.to_string_lossy().into_owned(), window, cx);
                                    });
                                });
                            })),
                        )
                        .into_any_element()
                } else {
                    field(&db.form_host_input, true).into_any_element()
                }),
        )
        .when(!is_sqlite, |el| {
            el.child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .child(
                        v_flex()
                            .flex_none()
                            .w(px(96.0))
                            .gap(px(4.0))
                            .child(lbl("端口"))
                            .child(field(&db.form_port_input, true)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.0))
                            .child(lbl("用户名"))
                            .child(field(&db.form_user_input, false)),
                    ),
            )
            .child(
                v_flex()
                    .gap(px(4.0))
                    .child(lbl("默认数据库"))
                    .child(field(&db.form_db_input, true)),
            )
            .child(
                v_flex()
                    .gap(px(4.0))
                    .child(lbl("密码"))
                    .child(field(&db.form_pass_input, false).mask_toggle())
                    .when(is_editing, |inner| {
                        inner.child(
                            div()
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("留空将保留原凭据；填写新密码可直接测试或更新"),
                        )
                    }),
            )
        })
        .when_some(tls_section, |el, s| el.child(s))
        .child(div().h(px(1.0)).w_full().bg(pal.line))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(lbl("环境"))
                .child(env_seg),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(lbl("所属项目"))
                .child({
                    let cur_proj = db.form_project_id.clone();
                    let mut proj_items = vec![DropdownItem::new(None, "未归属", cur_proj.is_none())];
                    for p in &app.config.projects {
                        proj_items.push(DropdownItem::new(
                            Some(p.id.clone()),
                            p.name.clone(),
                            cur_proj.as_deref() == Some(p.id.as_str()),
                        ));
                    }
                    let cur_proj_label = db
                        .form_project_id
                        .as_deref()
                        .map(|pid| app.project_label_for(pid))
                        .unwrap_or_else(|| "未归属".into());
                    v3_select(
                        "form-db-proj-sel",
                        cur_proj_label,
                        proj_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.form_project_id = picked;
                            cx.notify();
                        },
                    )
                }),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(pal.text_1)
                        .child("默认开启只读保护"),
                )
                .child(
                    toggle_switch("form-ro", db.form_read_only, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.database.form_read_only = !this.database.form_read_only;
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(
                    v_flex()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .text_color(pal.text_1)
                                .child("仅本机 · 不发给 AI"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("禁止外发表结构与采样数据"),
                        ),
                )
                .child(
                    toggle_switch("form-ai-ex", db.form_ai_exclude, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.database.form_ai_exclude = !this.database.form_ai_exclude;
                            if this.database.form_ai_exclude {
                                this.database.form_mcp_enabled = false;
                            }
                            cx.notify();
                        },
                    )),
                ),
        )
        .when(!db.form_ai_exclude, |el| {
            el.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(lbl("AI 采样策略"))
                    .child(ai_sample_seg),
            )
        })
        .child(mcp_row)
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(lbl("SSH 跳板隧道"))
                .child({
                    let store = SshAssetStore::load_or_starter(&db.ssh_assets_path)
                        .unwrap_or_else(|_| SshAssetStore::starter_assets());
                    let cur_tun = db.form_ssh_tunnel_id.clone();
                    let mut tun_items = vec![DropdownItem::new(None, "直连", cur_tun.is_none())];
                    for h in &store.hosts {
                        tun_items.push(
                            DropdownItem::new(
                                Some(h.id.clone()),
                                h.name.clone(),
                                cur_tun.as_deref() == Some(h.id.as_str()),
                            )
                            .meta(format!("{}@{}", h.username, h.hostname)),
                        );
                    }
                    v3_select(
                        "form-ssh-tun-sel",
                        tunnel_label,
                        tun_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.form_ssh_tunnel_id = picked;
                            cx.notify();
                        },
                    )
                }),
        )
        .when_some(test_feedback, |el, f| el.child(f));

    let drawer = v_flex()
        .id("db-conn-drawer")
        .absolute()
        .top(dim::TOOL_H)
        .right(px(0.0))
        .bottom(px(0.0))
        .w(px(380.0))
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            h_flex()
                .flex_none()
                .h(dim::TOOL_H)
                .pl(px(16.0))
                .pr(px(8.0))
                .gap(px(8.0))
                .items_center()
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(if is_editing { "编辑连接" } else { "新建连接" }),
                )
                .child(div().flex_1())
                .when(is_editing, |el| {
                    el.child(
                        v3_btn("db-form-reset-new", "改为新建", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.db_reset_new_connection_form(window, cx);
                                cx.notify();
                            })),
                    )
                })
                .child(
                    icon_btn_tip("db-form-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.database.close_conn_form(window, cx);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            div()
                .id("db-conn-drawer-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(form_body),
        )
        .child(
            h_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(8.0))
                .items_center()
                .justify_between()
                .border_t_1()
                .border_color(pal.line)
                .child(
                    v3_btn(
                        "form-test-db",
                        if db.is_busy() { "测试中" } else { "测试连接" },
                        Some(Icon::Plug),
                        BtnKind::Secondary,
                        true,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.db_test_form_connection(cx);
                    })),
                )
                .child(
                    v3_btn(
                        "form-save-db",
                        if is_editing { "保存修改" } else { "保存连接" },
                        None,
                        BtnKind::Primary,
                        true,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.db_save_new_connection(window, cx);
                    })),
                ),
        );

    div()
        .id("db-conn-drawer-backdrop")
        .absolute()
        .inset_0()
        .bg(pal.bg_0.opacity(0.28))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.database.close_conn_form(window, cx);
                cx.notify();
            }),
        )
        .child(drawer)
        .into_any_element()
}

/// Renders the main Database Studio view (`docs/design/src/pages/db.mjs`).
pub fn render_database(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    render_database_pane(app, pal, false, cx)
}

/// Renders the Database Studio workspace; when `compact` is true (e.g. inside Split view),
/// secondary drawers (Row Inspector, Connection Form) float as overlays so the SQL editor
/// and result grid never get crushed.
pub fn render_database_pane(
    app: &AtelierApp,
    pal: &AtelierPalette,
    compact: bool,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let current_conn = app.database.current_connection();
    let env_str = current_conn
        .map(|c| c.config.env.as_str())
        .unwrap_or("dev");
    let is_prod = env_level(env_str) == EnvironmentLevel::Prod;
    let toggles = app.database.workbench.toggles(&app.database.selected_conn_id);
    let ai_excluded = current_conn.is_some_and(|c| c.config.ai_exclude);

    let topbar = render_db_toolbar(
        app,
        env_str,
        toggles.read_only_lock,
        toggles.demo_masking,
        ai_excluded,
        compact,
        pal,
        cx,
    );

    let body = match app.database.active_subtab {
        DbSubTab::Query => render_query_tab(app, is_prod, compact, pal, cx),
        DbSubTab::Designer => render_designer_tab(app, pal, cx),
        DbSubTab::StructureDiff => render_diff_tab(app, pal, cx),
        DbSubTab::DataDiff => render_data_diff_tab(app, pal, cx),
        DbSubTab::DataTransfer => render_data_transfer_tab(app, pal, cx),
        DbSubTab::ErDiagram => render_er_tab(app, pal, cx),
        DbSubTab::Codegen => render_codegen_tab(app, pal, cx),
        DbSubTab::FakerExport => render_faker_export_tab(app, pal, cx),
        DbSubTab::Audit => render_audit_tab(app, pal, cx),
        DbSubTab::AiSql => render_ai_sql_tab(app, ai_excluded, pal, cx),
        DbSubTab::SessionsKv => render_sessions_kv_tab(app, pal, cx),
    };

    let show_insp =
        app.database.active_subtab == DbSubTab::Query && app.database.show_inspector;
    let docked_insp = show_insp && !compact;
    let overlay_insp = show_insp && compact;

    let conn_drawer = app
        .database
        .show_conn_form
        .then(|| render_connection_drawer(app, pal, cx));
    let tools_menu = app
        .database
        .tools_menu_open
        .then(|| render_db_tools_menu(app, pal, cx));
    let more_menu = app
        .database
        .more_menu_open
        .then(|| render_db_more_menu(app, toggles.demo_masking, compact, pal, cx));

    div()
        .relative()
        .size_full()
        .overflow_hidden()
        .child(
            h_flex()
                .size_full()
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .overflow_hidden()
                        .child(topbar)
                        .when_some(app.database.missing_driver_id.as_ref(), |el, drv| {
                            let drv_install = drv.clone();
                            let installing = app
                                .store_state
                                .busy_module_id
                                .as_deref()
                                == Some(drv.as_str());
                            el.child(
                                h_flex()
                                    .flex_none()
                                    .w_full()
                                    .h(px(36.0))
                                    .pl(px(16.0))
                                    .pr(px(12.0))
                                    .gap(px(8.0))
                                    .items_center()
                                    .bg(pal.bg_2)
                                    .border_b_1()
                                    .border_color(pal.line)
                                    .child(icon_14(Icon::Package, pal.text_3))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_2)
                                            .truncate()
                                            .child(format!("未装 {} 驱动", driver_short_label(drv))),
                                    )
                                    .child(
                                        v3_btn_state(
                                            "hot-install-drv",
                                            if installing { "安装中" } else { "安装驱动" },
                                            Some(Icon::Download),
                                            BtnKind::Primary,
                                            false,
                                            installing,
                                            pal,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if !installing {
                                                this.store_install_module(drv_install.clone(), cx);
                                            }
                                        })),
                                    )
                                    .child(
                                        v3_btn(
                                            "goto-store-drv",
                                            "模块设置",
                                            Some(Icon::Settings),
                                            BtnKind::Secondary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.active_settings_tab = SettingsTab::Modules;
                                            this.navigate_to(MainSection::Settings, cx);
                                        })),
                                    ),
                            )
                        })
                        .when_some(app.database.driver_crash_msg.as_ref(), |el, (drv, detail)| {
                            let drv_label = driver_short_label(drv);
                            el.child(
                                h_flex()
                                    .flex_none()
                                    .w_full()
                                    .px(px(16.0))
                                    .py(px(6.0))
                                    .gap(px(8.0))
                                    .items_center()
                                    .bg(pal.danger_tint)
                                    .border_b_1()
                                    .border_color(pal.danger.opacity(0.35))
                                    .child(icon_14(Icon::CircleAlert, pal.danger))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(12.0))
                                            .text_color(pal.text_1)
                                            .truncate()
                                            .child(format!("{drv_label} 驱动进程意外退出或超时：{detail}")),
                                    )
                                    .child(
                                        v3_btn(
                                            "db-driver-retry",
                                            "重启并重试",
                                            Some(Icon::Sync),
                                            BtnKind::Secondary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(ssh_id) = this
                                                .database
                                                .current_connection()
                                                .and_then(|c| c.config.ssh_tunnel_host_id.clone())
                                            {
                                                this.database
                                                    .tunnel_bridge
                                                    .evict_for_host(&ssh_id, &this.database.runtime);
                                            }
                                            this.database.driver_crash_msg = None;
                                            if !this.database.last_executed_sql.is_empty() {
                                                let cid = this.database.selected_conn_id.clone();
                                                let sql = this.database.last_executed_sql.clone();
                                                let page = this.database.current_page;
                                                this.database.spawn_run_sql(cid, sql, page, false);
                                            } else {
                                                let cid = this.database.selected_conn_id.clone();
                                                this.database.spawn_load_schema(cid, true);
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        icon_btn_tip("db-driver-crash-close", Icon::X, false, "关闭提示", None, pal)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.database.driver_crash_msg = None;
                                                cx.notify();
                                            })),
                                    ),
                            )
                        })
                        .child(
                            v_flex()
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .overflow_hidden()
                                .child(body),
                        ),
                )
                .when(docked_insp, |el| {
                    el.child(
                        resize_divider_v(
                            "db-insp-resize",
                            app.is_resizing(ResizeTarget::DbRowInspector),
                            pal,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, e: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                if e.click_count >= 2 {
                                    this.db_inspector_width = 312.0;
                                    cx.notify();
                                } else {
                                    this.begin_resize(
                                        ResizeTarget::DbRowInspector,
                                        e.position,
                                        this.db_inspector_width,
                                        320.0,
                                        cx,
                                    );
                                }
                            }),
                        ),
                    )
                    .child(render_row_inspector(app, false, pal, cx))
                }),
        )
        .when(overlay_insp, |el| el.child(render_row_inspector(app, true, pal, cx)))
        .when_some(conn_drawer, |el, d| el.child(d))
        .when_some(tools_menu, |el, m| el.child(m))
        .when_some(more_menu, |el, m| el.child(m))
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_db_toolbar(
    app: &AtelierApp,
    env_str: &str,
    ro_lock: bool,
    demo_mask: bool,
    ai_excluded: bool,
    compact: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let in_query = db.active_subtab == DbSubTab::Query;

    // Left slot: SQL query file tabs in Query mode (exact v3 `db.mjs`), or back-to-query header in tool subviews
    let left_slot: AnyElement = if in_query {
        let can_close_tabs = db.query_tabs.len() > 1;
        let mut tab_strip = h_flex()
            .id("db-qtabs-scroll")
            .flex_shrink()
            .min_w_0()
            .overflow_x_scroll()
            .gap(px(2.0))
            .items_center();
        for (ti, tab) in db.query_tabs.iter().enumerate() {
            let active = ti == db.active_query_tab;
            let show_close = can_close_tabs;
            let tab_bg = if active {
                pal.raise_2
            } else {
                Hsla::transparent_black()
            };
            let tab_hover = if active { pal.raise_2 } else { pal.raise };
            let close_hover = pal.bg_3;
            tab_strip = tab_strip.child(
                h_flex()
                    .flex_none()
                    .h(dim::BTN_H)
                    .pl(px(10.0))
                    .pr(if show_close { px(4.0) } else { px(10.0) })
                    .gap(px(6.0))
                    .items_center()
                    .rounded(dim::RAD_BTN)
                    .bg(tab_bg)
                    .hover(move |s| s.bg(tab_hover))
                    .child(
                        h_flex()
                            .id(SharedString::from(format!("sel-{}", tab.id)))
                            .gap(px(6.0))
                            .items_center()
                            .cursor_pointer()
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .text_color(if active { pal.text_1 } else { pal.text_2 })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.db_switch_query_tab(ti, window, cx);
                            }))
                            .when(tab.draft_source.is_some(), |el| {
                                el.child(icon_12(Icon::PencilLine, pal.accent_ink))
                            })
                            .when(tab.dirty && tab.draft_source.is_none(), |el| {
                                el.child(
                                    div()
                                        .size(px(5.0))
                                        .rounded(px(99.0))
                                        .bg(pal.accent_ink),
                                )
                            })
                            .child(div().whitespace_nowrap().child(tab.title.clone())),
                    )
                    .when(show_close, |el| {
                        el.child(
                            div()
                                .id(SharedString::from(format!("close-{}", tab.id)))
                                .flex()
                                .flex_none()
                                .size(px(18.0))
                                .items_center()
                                .justify_center()
                                .rounded(px(4.0))
                                .cursor_pointer()
                                .hover(move |s| s.bg(close_hover))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.db_close_query_tab(ti, window, cx);
                                }))
                                .child(icon_12(Icon::X, pal.text_3)),
                        )
                    }),
            );
        }

        h_flex()
            .flex_1()
            .min_w_0()
            .gap(px(4.0))
            .items_center()
            .overflow_hidden()
            .child(tab_strip)
            .child(
                icon_btn_tip("qtab-add", Icon::Plus, false, "新建查询标签", None, pal).on_click(cx.listener(
                    |this, _, window, cx| {
                        this.db_new_query_tab(window, cx);
                    },
                )),
            )
            .into_any_element()
    } else {
        h_flex()
            .flex_1()
            .min_w_0()
            .gap(px(8.0))
            .items_center()
            .overflow_hidden()
            .child(
                v3_btn(
                    "db-back-query",
                    "查询",
                    Some(Icon::ChevronLeft),
                    BtnKind::Ghost,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.db_switch_subtab(DbSubTab::Query, window, cx);
                })),
            )
            .child(div().flex_none().w(px(1.0)).h(px(14.0)).bg(pal.line))
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .text_size(px(13.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(pal.text_1)
                    .child(db.active_subtab.label()),
            )
            .into_any_element()
    };

    let run_mod_key = if cfg!(target_os = "macos") { "⌘" } else { "⌃" };
    let can_stop = db.active_query_driver.is_some();

    toolbar(pal)
        .child(left_slot)
        .when_some(env_badge(env_str, pal), |el, b| el.child(b))
        .when(ai_excluded && !compact, |el| {
            el.child(
                h_flex()
                    .flex_none()
                    .gap(px(4.0))
                    .items_center()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(icon_14(Icon::EyeOff, pal.text_3))
                    .child(div().whitespace_nowrap().child("仅本机")),
            )
        })
        .when(demo_mask, |el| {
            el.child(
                v3_btn(
                    "db-demo-mask-chip",
                    "脱敏",
                    Some(Icon::EyeOff),
                    BtnKind::Active,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.db_toggle_demo_masking(false, window, cx);
                })),
            )
        })
        .child(
            v3_btn(
                "db-ro-lock",
                "只读",
                Some(if ro_lock { Icon::Lock } else { Icon::LockOpen }),
                if ro_lock {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                let id = this.database.selected_conn_id.clone();
                let next = !this.database.workbench.toggles(&id).read_only_lock;
                this.database.workbench.set_read_only_lock(&id, next);
                if next {
                    this.database.cancel_staged_cell_edit(window, cx);
                }
                this.database.status_msg = if next {
                    "已开启只读模式".into()
                } else {
                    "已关闭只读模式".into()
                };
                cx.notify();
            })),
        )
        .child(if compact {
            icon_btn_tip(
                "db-tools-toggle",
                Icon::Layers,
                db.tools_menu_open || !in_query,
                "数据库工具",
                None,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.tools_menu_open = !this.database.tools_menu_open;
                this.database.more_menu_open = false;
                this.database.confirm_delete_conn_id = None;
                cx.notify();
            }))
            .into_any_element()
        } else {
            v3_btn(
                "db-tools-toggle",
                "工具",
                Some(Icon::Layers),
                if db.tools_menu_open || !in_query {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.tools_menu_open = !this.database.tools_menu_open;
                this.database.more_menu_open = false;
                this.database.confirm_delete_conn_id = None;
                cx.notify();
            }))
            .into_any_element()
        })
        .when(in_query && !compact, |el| {
            el.child(
                v3_btn("sql-explain", "解释", None, BtnKind::Ghost, false, pal).on_click(
                    cx.listener(|this, _, _, cx| {
                        if !this.database.is_busy() {
                            this.db_explain_editor_sql(cx);
                        }
                    }),
                ),
            )
        })
        .when(in_query && can_stop, |el| {
            el.child(
                v3_btn(
                    "db-stop-query",
                    "停止",
                    Some(Icon::CircleStop),
                    BtnKind::Danger,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.database.spawn_cancel_active_query();
                    cx.notify();
                })),
            )
        })
        .when(in_query, |el| {
            let mut run_btn = v3_btn(
                "db-run-all",
                if db.is_busy() { "运行中" } else { "运行" },
                Some(Icon::Play),
                BtnKind::Primary,
                false,
                pal,
            );
            if !compact {
                run_btn = run_btn
                    .child(kbd_on_pri(run_mod_key, pal))
                    .child(kbd_on_pri("⏎", pal));
            }
            el.child(run_btn.tooltip(tip("运行全部 SQL，或先选中部分 SQL 仅运行选中内容")).on_click(
                cx.listener(|this, _, window, cx| {
                    if !this.database.is_busy() {
                        this.db_run_editor_sql(false, false, window, cx);
                    }
                }),
            ))
        })
        .child(
            icon_btn_tip("db-tb-more", Icon::MoreHorizontal, db.more_menu_open, "更多操作", None, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.database.more_menu_open = !this.database.more_menu_open;
                    this.database.tools_menu_open = false;
                    this.database.confirm_delete_conn_id = None;
                    cx.notify();
                })),
        )
        .into_any_element()
}

fn render_db_tools_menu(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let active = app.database.active_subtab;
    let grp = |title: &'static str| {
        div()
            .flex_none()
            .px(px(8.0))
            .pt(px(6.0))
            .pb(px(2.0))
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(title)
    };
    let item = |tab: DbSubTab, ic: Icon, label: &'static str, cx: &mut Context<AtelierApp>| {
        sidebar_row(
            SharedString::from(format!("dbtool-{tab:?}")),
            Some(ic),
            label,
            None,
            active == tab,
            pal,
        )
        .on_click(cx.listener(move |this, _, window, cx| {
            this.db_switch_subtab(tab, window, cx);
        }))
    };

    let panel = v_flex()
        .id("db-tools-menu")
        .absolute()
        .top(px(48.0))
        .right(px(52.0))
        .w(px(216.0))
        .max_w_full()
        .p(px(4.0))
        .gap(px(2.0))
        .rounded(dim::RAD_CARD)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line_2)
        .shadow_lg()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(grp("表与结构"))
        .child(item(DbSubTab::Designer, Icon::Table, "表设计", cx))
        .child(item(DbSubTab::ErDiagram, Icon::Network, "ER 图", cx))
        .child(item(DbSubTab::Codegen, Icon::Code, "实体代码", cx))
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
        .child(grp("比对与迁移"))
        .child(item(DbSubTab::StructureDiff, Icon::GitBranch, "结构对比", cx))
        .child(item(DbSubTab::DataDiff, Icon::ArrowLeftRight, "数据对比", cx))
        .child(item(DbSubTab::DataTransfer, Icon::Sync, "数据迁移", cx))
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
        .child(grp("数据与诊断"))
        .child(item(DbSubTab::FakerExport, Icon::Download, "测试数据与导出", cx))
        .child(item(DbSubTab::Audit, Icon::History, "SQL 历史", cx))
        .child(item(DbSubTab::AiSql, Icon::MessageSquare, "AI 助手", cx))
        .child(item(DbSubTab::SessionsKv, Icon::Activity, "会话与键值", cx));

    div()
        .id("db-tools-backdrop")
        .absolute()
        .inset_0()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.database.tools_menu_open = false;
                cx.notify();
            }),
        )
        .child(panel)
        .into_any_element()
}

fn render_db_more_menu(
    app: &AtelierApp,
    demo_mask: bool,
    compact: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let conn_id = db.selected_conn_id.clone();
    let edit_conn_id = conn_id.clone();
    let can_delete = conn_id != DEMO_CONNECTION_ID;
    let confirming_del = db.confirm_delete_conn_id.as_deref() == Some(conn_id.as_str());
    let has_result = db.current_result.is_some();

    let mut menu = v_flex()
        .id("db-more-menu")
        .absolute()
        .top(px(48.0))
        .right(px(12.0))
        .w(px(224.0))
        .max_w_full()
        .p(px(4.0))
        .gap(px(2.0))
        .rounded(dim::RAD_CARD)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line_2)
        .shadow_lg()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            sidebar_row("db-m-fmt", Some(Icon::Code), "格式化 SQL", None, false, pal).on_click(
                cx.listener(|this, _, window, cx| {
                    this.database.more_menu_open = false;
                    this.db_format_editor_sql(window, cx);
                }),
            ),
        )
        .when(compact, |el| {
            el.child(
                sidebar_row("db-m-explain", Some(Icon::Activity), "解释执行计划", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.more_menu_open = false;
                        if !this.database.is_busy() {
                            this.db_explain_editor_sql(cx);
                        }
                    })),
            )
            .child(
                sidebar_row("db-m-export", Some(Icon::Download), "导出结果", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.db_switch_subtab(DbSubTab::FakerExport, window, cx);
                    })),
            )
            .child(
                sidebar_row("db-m-hist", Some(Icon::History), "SQL 历史", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.db_switch_subtab(DbSubTab::Audit, window, cx);
                    })),
            )
        })
        .child(
            sidebar_row(
                "db-m-ed-h",
                Some(if db.editor_expanded {
                    Icon::Minimize
                } else {
                    Icon::Maximize
                }),
                if db.editor_expanded {
                    "收起编辑器高度"
                } else {
                    "展开编辑器高度"
                },
                None,
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.more_menu_open = false;
                this.database.editor_expanded = !this.database.editor_expanded;
                this.db_editor_height = if this.database.editor_expanded {
                    288.0
                } else {
                    176.0
                };
                cx.notify();
            })),
        )
        .child(
            sidebar_row(
                "db-m-hl",
                Some(Icon::Highlighter),
                "语法预览条",
                Some(SharedString::from(if db.show_sql_highlight_preview {
                    "开"
                } else {
                    "关"
                })),
                db.show_sql_highlight_preview,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.more_menu_open = false;
                this.database.show_sql_highlight_preview =
                    !this.database.show_sql_highlight_preview;
                cx.notify();
            })),
        )
        .child(
            sidebar_row(
                "db-m-mask",
                Some(Icon::EyeOff),
                "演示脱敏模式",
                Some(SharedString::from(if demo_mask { "开" } else { "关" })),
                demo_mask,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.database.more_menu_open = false;
                this.db_toggle_demo_masking(!demo_mask, window, cx);
            })),
        )
        .child(
            sidebar_row(
                "db-m-insp",
                Some(Icon::PanelRight),
                "行详情面板",
                Some(SharedString::from(if db.show_inspector { "开" } else { "关" })),
                db.show_inspector,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.more_menu_open = false;
                this.database.show_inspector = !this.database.show_inspector;
                cx.notify();
            })),
        );

    if has_result {
        menu = menu
            .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(
                sidebar_row("copy-insert", Some(Icon::Copy), "复制为 INSERT", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.more_menu_open = false;
                        if let Some(p) = &this.database.current_result {
                            let cols: Vec<String> =
                                p.columns.iter().map(|c| c.name.clone()).collect();
                            let table = this
                                .database
                                .selected_table_ref()
                                .unwrap_or_else(|| "table_name".into());
                            let raw_rows: Vec<&Vec<DbValue>> = match this.database.selected_row_idx
                            {
                                Some(i) if i < p.rows.len() => vec![&p.rows[i]],
                                _ => p.rows.iter().take(20).collect(),
                            };
                            let masking = this.database.effective_masking();
                            let rows: Vec<Vec<DbValue>> = raw_rows
                                .into_iter()
                                .map(|row| {
                                    row.iter()
                                        .enumerate()
                                        .map(|(ci, v)| {
                                            if masking.enabled {
                                                let cname = cols
                                                    .get(ci)
                                                    .map(String::as_str)
                                                    .unwrap_or("");
                                                masking.mask_for_display(cname, v)
                                            } else {
                                                v.clone()
                                            }
                                        })
                                        .collect()
                                })
                                .collect();
                            let sql = copy_as_insert(
                                this.database.current_dialect(),
                                &table,
                                &cols,
                                &rows,
                            );
                            cx.write_to_clipboard(ClipboardItem::new_string(sql));
                            this.database.status_msg = if masking.enabled {
                                format!("已复制 {} 行脱敏 INSERT", rows.len())
                            } else {
                                format!("已复制 {} 行 INSERT", rows.len())
                            };
                            cx.notify();
                        }
                    })),
            )
            .child(
                sidebar_row("copy-in", Some(Icon::List), "复制当前列为 IN", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.more_menu_open = false;
                        if let Some(p) = &this.database.current_result {
                            let ci = this
                                .database
                                .selected_col_idx
                                .min(p.columns.len().saturating_sub(1));
                            let cname = p
                                .columns
                                .get(ci)
                                .map(|c| c.name.as_str())
                                .unwrap_or("");
                            let masking = this.database.effective_masking();
                            let vals: Vec<DbValue> = p
                                .rows
                                .iter()
                                .filter_map(|r| r.get(ci))
                                .map(|v| {
                                    if masking.enabled {
                                        masking.mask_for_display(cname, v)
                                    } else {
                                        v.clone()
                                    }
                                })
                                .collect();
                            let list_str = copy_as_in_list(this.database.current_dialect(), &vals);
                            cx.write_to_clipboard(ClipboardItem::new_string(list_str));
                            this.database.status_msg = if masking.enabled {
                                format!("已复制 {} 个脱敏值", vals.len())
                            } else {
                                format!("已复制 {} 个值", vals.len())
                            };
                            cx.notify();
                        }
                    })),
            );
    }

    menu = menu
        .child(div().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
        .child(
            sidebar_row("db-m-new-conn", Some(Icon::Plus), "新建连接", None, false, pal).on_click(
                cx.listener(|this, _, window, cx| {
                    this.db_reset_new_connection_form(window, cx);
                    cx.notify();
                }),
            ),
        )
        .child(
            sidebar_row("db-edit-conn", Some(Icon::Pencil), "编辑当前连接", None, false, pal)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.db_open_edit_connection(edit_conn_id.clone(), window, cx);
                })),
        )
        .child(
            sidebar_row("db-test-conn", Some(Icon::Plug), "测试当前连接", None, false, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.database.more_menu_open = false;
                    if !this.database.is_busy() {
                        let id = this.database.selected_conn_id.clone();
                        this.database.spawn_test_connection(id);
                        cx.notify();
                    }
                })),
        );

    if can_delete {
        menu = menu.child(
            h_flex()
                .id("db-del-conn")
                .flex_none()
                .w_full()
                .min_h(dim::ROW_H)
                .px(px(8.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(if confirming_del {
                    pal.danger_tint
                } else {
                    Hsla::transparent_black()
                })
                .text_size(px(13.0))
                .text_color(if confirming_del {
                    pal.danger
                } else {
                    pal.text_2
                })
                .cursor_pointer()
                .hover({
                    let hbg = pal.danger_tint;
                    move |s| s.bg(hbg)
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.database.confirm_delete_conn_id.as_deref() == Some(conn_id.as_str()) {
                        this.db_delete_connection(conn_id.clone(), cx);
                    } else {
                        this.database.confirm_delete_conn_id = Some(conn_id.clone());
                        cx.notify();
                    }
                }))
                .child(icon_16(
                    Icon::Trash,
                    if confirming_del {
                        pal.danger
                    } else {
                        pal.text_3
                    },
                ))
                .child(if confirming_del {
                    "再次点击确认移除"
                } else {
                    "移除当前连接"
                }),
        );
    }

    div()
        .id("db-more-backdrop")
        .absolute()
        .inset_0()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.database.more_menu_open = false;
                this.database.confirm_delete_conn_id = None;
                cx.notify();
            }),
        )
        .child(menu)
        .into_any_element()
}

fn render_query_tab(
    app: &AtelierApp,
    is_prod: bool,
    compact: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let is_draft = db.sql_draft_source.is_some();
    let sql_text = db.sql_input.read(cx).value().to_string();

    let ed_height = if compact {
        px(120.0)
    } else {
        px(app.db_editor_height)
    };
    let completions = app.db_current_completions(cx);
    let has_completions = !completions.is_empty();
    let sel_comp_idx = if completions.is_empty() {
        0
    } else {
        db.completion_selected_idx % completions.len()
    };

    // 1. SQL Editor Area (`.ed`: native synced line numbers via `code_editor("sql")`, brass dashed when draft)
    let editor_frame = div()
        .key_context(if has_completions {
            "DbSqlEditorCompletion"
        } else {
            "DbSqlEditor"
        })
        .flex_none()
        .w_full()
        .h(ed_height)
        .px(px(12.0))
        .py(px(10.0))
        .overflow_hidden()
        .bg(pal.bg_1)
        .when(compact, |el| el.border_b_1().border_color(pal.line))
        .child(
            div()
                .size_full()
                .overflow_hidden()
                .when(is_draft, |el| {
                    el.p(px(8.0))
                        .rounded(dim::RAD_ROW)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_dashed()
                        .border_color(pal.accent_border)
                })
                .child(bare_textarea(&db.sql_input, true)),
        );

    let editor_divider = (!compact).then(|| {
        resize_divider_h(
            "db-ed-resize",
            app.is_resizing(ResizeTarget::DbSqlEditor),
            pal,
        )
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, e: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if e.click_count >= 2 {
                    this.db_editor_height = 176.0;
                    this.database.editor_expanded = false;
                    cx.notify();
                } else {
                    this.begin_resize(
                        ResizeTarget::DbSqlEditor,
                        e.position,
                        this.db_editor_height,
                        400.0,
                        cx,
                    );
                }
            }),
        )
    });

    // 1b. Optional Compact SQL Keyword Syntax Highlighting Preview Strip (OFF by default, toggleable in `⋯`)
    let highlight_bar = if db.show_sql_highlight_preview && !sql_text.trim().is_empty() {
        let spans = tokenize_sql_for_highlight(&sql_text);
        let mut combined = String::with_capacity(sql_text.len());
        let mut runs: Vec<(std::ops::Range<usize>, HighlightStyle)> = Vec::new();
        for (kind, text) in spans {
            let start = combined.len();
            combined.push_str(&text);
            let end = combined.len();
            if end > start {
                let (color, weight) = match kind {
                    SqlHighlightKind::Keyword => (pal.syn_kw, Some(FontWeight::MEDIUM)),
                    SqlHighlightKind::StringLit => (pal.syn_str, None),
                    SqlHighlightKind::Number => (pal.syn_num, None),
                    SqlHighlightKind::Comment | SqlHighlightKind::Punct => (pal.text_3, None),
                    SqlHighlightKind::Ident => (pal.text_1, None),
                };
                runs.push((
                    start..end,
                    HighlightStyle {
                        color: Some(color),
                        font_weight: weight,
                        ..Default::default()
                    },
                ));
            }
        }
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(8.0))
                .gap(px(10.0))
                .items_start()
                .bg(pal.bg_0)
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .flex_none()
                        .pt(px(1.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("预览"),
                )
                .child(
                    div()
                        .id("db-sql-hl-scroll")
                        .flex_1()
                        .min_w_0()
                        .max_h(px(64.0))
                        .overflow_y_scrollbar()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_1)
                        .child(StyledText::new(combined).with_highlights(runs)),
                ),
        )
    } else {
        None
    };

    // 1c. Cursor-Anchored Floating SQL Autocomplete Popover (zero layout jump!)
    let completion_popover = if !completions.is_empty() {
        let cur_pos = db.sql_input.read(cx).cursor_position();
        let popup_left = (56.0 + (cur_pos.character as f32) * 7.8).clamp(24.0, 420.0);
        let max_top = if compact { 116.0 } else { (app.db_editor_height - 16.0).max(40.0) };
        let popup_top = (36.0 + (cur_pos.line as f32) * 22.0).clamp(36.0, max_top);
        let mut rows = v_flex().w_full().gap(px(1.0));
        for (ci, item) in completions.into_iter().enumerate() {
            let insert_text = item.label.clone();
            let is_sel = ci == sel_comp_idx;
            let row_bg = if is_sel {
                pal.raise_2
            } else {
                Hsla::transparent_black()
            };
            let row_hover = if is_sel { pal.raise_2 } else { pal.raise };
            let ic = if item.is_table {
                Icon::Table
            } else if item.detail == "关键字" || item.detail == "聚合函数" || item.detail == "函数" || item.detail == "排序" {
                Icon::Code
            } else {
                Icon::Key
            };
            rows = rows.child(
                h_flex()
                    .id(("sql-comp", ci))
                    .w_full()
                    .h(px(26.0))
                    .px(px(8.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(px(5.0))
                    .bg(row_bg)
                    .when(is_sel, |el| el.border_l_2().border_color(pal.accent))
                    .cursor_pointer()
                    .hover(move |s| s.bg(row_hover))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.db_apply_completion(&insert_text, window, cx);
                    }))
                    .child(icon_12(ic, if is_sel { pal.accent_ink } else { pal.text_3 }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(if is_sel { pal.text_1 } else { pal.text_2 })
                            .child(item.label),
                    )
                    .when(!item.detail.is_empty(), |el| {
                        el.child(
                            div()
                                .flex_none()
                                .text_size(px(11.0))
                                .text_color(pal.text_3)
                                .child(item.detail),
                        )
                    }),
            );
        }
        Some(
            v_flex()
                .id("db-sql-comp-popover")
                .absolute()
                .top(px(popup_top))
                .left(px(popup_left))
                .w(px(284.0))
                .max_w(px(340.0))
                .p(px(4.0))
                .gap(px(2.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line_2)
                .shadow_lg()
                .occlude()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(rows)
                .child(
                    h_flex()
                        .w_full()
                        .mt(px(2.0))
                        .pt(px(4.0))
                        .px(px(8.0))
                        .pb(px(2.0))
                        .border_t_1()
                        .border_color(pal.line)
                        .items_center()
                        .justify_between()
                        .text_size(px(10.5))
                        .text_color(pal.text_3)
                        .child("↑↓ 选择 · Tab/⏎ 插入")
                        .child("Esc 关闭"),
                ),
        )
    } else {
        None
    };

    let draft_bar = db.sql_draft_source.as_ref().map(|src| {
        h_flex()
            .flex_none()
            .w_full()
            .px(px(16.0))
            .py(px(8.0))
            .gap(px(12.0))
            .items_center()
            .bg(pal.bg_2)
            .border_b_1()
            .border_color(pal.line)
            .child(pencil_label("草稿", pal))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(src.clone()),
            )
            .when(is_prod, |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap(px(6.0))
                        .items_center()
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .child(icon_14(Icon::TriangleAlert, pal.danger))
                        .child(div().whitespace_nowrap().child("生产连接写入前会再次确认")),
                )
            })
            .child(
                v3_btn("db-run-first", "仅运行首条", None, BtnKind::Ghost, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        if !this.database.is_busy() {
                            this.db_run_editor_sql(true, false, window, cx);
                        }
                    }),
                ),
            )
    });

    // Inline SQL Error / Safety Block Banner (always visible in both full view and Split view)
    let error_bar = db.last_sql_error.as_ref().map(|(msg, is_block)| {
        let msg_copy = msg.clone();
        h_flex()
            .flex_none()
            .w_full()
            .px(px(16.0))
            .py(px(8.0))
            .gap(px(10.0))
            .items_start()
            .bg(pal.danger_tint)
            .border_b_1()
            .border_color(pal.danger.opacity(0.35))
            .child(
                div().mt(px(2.0)).child(icon_14(
                    if *is_block {
                        Icon::Shield
                    } else {
                        Icon::CircleAlert
                    },
                    pal.danger,
                )),
            )
            .child(
                div()
                    .id("db-sql-err-scroll")
                    .flex_1()
                    .min_w_0()
                    .max_h(px(72.0))
                    .overflow_y_scrollbar()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.danger)
                    .child(msg.clone()),
            )
            .child(
                icon_btn_tip("db-sql-err-copy", Icon::Copy, false, "复制错误信息", None, pal).on_click(
                    cx.listener(move |this, _, window, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(msg_copy.clone()));
                        this.push_toast(NotificationType::Info, "已复制错误信息", window, cx);
                    }),
                ),
            )
            .child(
                icon_btn_tip("db-sql-err-close", Icon::X, false, "关闭错误提示", None, pal).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.database.last_sql_error = None;
                        cx.notify();
                    }),
                ),
            )
    });

    // SafetyGuard confirmation banner bound to exact (conn_id, tab_id, sql) with SQL preview + double-click lock
    let confirm_bar = db
        .pending_confirm
        .as_ref()
        .filter(|pc| pc.conn_id == db.selected_conn_id && pc.tab_id == db.active_tab_id())
        .map(|pc| {
            let conn_entry = db.connections.iter().find(|c| c.config.id == pc.conn_id);
            let target_name = conn_entry
                .map(|c| c.config.name.clone())
                .unwrap_or_else(|| "当前连接".into());
            let target_env = conn_entry.map(|c| c.config.env.as_str()).unwrap_or("dev");
            let busy = db.is_busy();
            v_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(8.0))
                .gap(px(6.0))
                .bg(pal.danger_tint)
                .border_b_1()
                .border_color(pal.danger.opacity(0.35))
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_16(Icon::TriangleAlert, pal.danger))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(format!("目标：{target_name}")),
                        )
                        .when_some(env_badge(target_env, pal), |el, b| el.child(b))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child(pc.reasons.join("；")),
                        )
                        .child(
                            v3_btn("db-cancel-confirm", "取消", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.database.pending_confirm = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            v3_btn_state(
                                "db-confirm-run",
                                if busy { "执行中" } else { "确认执行" },
                                None,
                                BtnKind::Danger,
                                false,
                                busy,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.database.is_busy() {
                                    return;
                                }
                                if let Some(pc) = this.database.pending_confirm.take()
                                    && pc.conn_id == this.database.selected_conn_id
                                    && pc.tab_id == this.database.active_tab_id()
                                {
                                    let page = this.database.current_page;
                                    this.database.spawn_run_sql(pc.conn_id, pc.sql, page, true);
                                    cx.notify();
                                }
                            })),
                        ),
                )
                .child(
                    div()
                        .id("db-confirm-sql-preview")
                        .w_full()
                        .max_h(px(64.0))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(17.0))
                        .text_color(pal.text_1)
                        .overflow_scroll()
                        .child(pc.sql.clone()),
                )
        });

    // 2. Results Header (`.res-h`, 40px — exact match to `db.mjs`)
    let row_count = db.current_result.as_ref().map(|r| r.rows.len()).unwrap_or(0);
    let elapsed_ms = db.current_result.as_ref().map(|r| r.elapsed_ms).unwrap_or(0);
    let has_more = db.current_result.as_ref().is_some_and(|r| r.has_more);
    let offset = db.current_page.offset;
    let filter_btn_label = if db.active_filters.is_empty() {
        "筛选".to_string()
    } else {
        format!("筛选 ({})", db.active_filters.len())
    };

    let res_header = h_flex()
        .flex_none()
        .w_full()
        .h(px(40.0))
        .pl(px(8.0))
        .pr(px(12.0))
        .gap(px(4.0))
        .items_center()
        .child(
            v3_btn("db-res-tab", "结果", None, BtnKind::Active, false, pal).child(
                div()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(format_thousands(row_count)),
            ),
        )
        .child(
            v3_btn(
                "db-staged-tab",
                "暂存",
                None,
                if !db.staged_edits.is_empty() {
                    BtnKind::Secondary
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .child(
                div()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(db.staged_edits.len().to_string()),
            )
            .on_click(cx.listener(|this, _, _, cx| {
                if !this.database.staged_edits.is_empty() {
                    this.db_preview_staged(cx);
                }
            })),
        )
        .when(!compact, |el| {
            el.child(
                v3_btn("db-hist-jump", "历史", None, BtnKind::Ghost, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.db_switch_subtab(DbSubTab::Audit, window, cx);
                    }),
                ),
            )
        })
        .child(
            v3_btn(
                "db-flt-toggle",
                filter_btn_label,
                Some(Icon::Filter),
                if db.show_filter_bar || !db.active_filters.is_empty() {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.show_filter_bar = !this.database.show_filter_bar;
                cx.notify();
            })),
        )
        .child(div().flex_1().min_w(px(8.0)))
        .when(db.current_result.is_some(), |el| {
            let prev_disabled = offset == 0 || db.is_busy();
            let next_disabled = !has_more || db.is_busy();
            el.child(
                div()
                    .flex_none()
                    .whitespace_nowrap()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(format!(
                        "{elapsed_ms} ms · {}–{} 行",
                        if row_count == 0 { 0 } else { offset + 1 },
                        offset + row_count
                    )),
            )
            .child(
                icon_btn_tip("pg-prev", Icon::ChevronLeft, false, "上一页", None, pal)
                    .when(prev_disabled, |b| b.opacity(0.35).cursor_default())
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.database.current_page.offset > 0 && !this.database.is_busy() {
                            this.db_page_step(-1, cx);
                        }
                    })),
            )
            .child(
                icon_btn_tip("pg-next", Icon::ChevronRight, false, "下一页", None, pal)
                    .when(next_disabled, |b| b.opacity(0.35).cursor_default())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if has_more && !this.database.is_busy() {
                            this.db_page_step(1, cx);
                        }
                    })),
            )
        })
        .when(!compact, |el| {
            el.child(
                v3_btn("db-res-export", "导出", Some(Icon::Download), BtnKind::Ghost, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.db_switch_subtab(DbSubTab::FakerExport, window, cx);
                    })),
            )
        })
        .child(
            icon_btn_tip(
                "db-toggle-insp",
                Icon::PanelRight,
                db.show_inspector,
                if db.show_inspector {
                    "隐藏右侧行详情"
                } else {
                    "显示右侧行详情"
                },
                None,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.show_inspector = !this.database.show_inspector;
                cx.notify();
            })),
        );

    // Collapsible Filter Builder strip (actually collapses when `show_filter_bar` is toggled off)
    let filter_bar = if db.show_filter_bar {
        let filter_cols: Vec<String> = db
            .current_table_schema()
            .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
            .or_else(|| {
                db.current_result
                    .as_ref()
                    .map(|r| r.columns.iter().map(|c| c.name.clone()).collect())
            })
            .unwrap_or_default();
        let cur_col_label = filter_cols
            .get(db.filter_col_idx)
            .cloned()
            .unwrap_or_else(|| "列".into());

        let mut filter_chips = h_flex().gap(px(6.0)).items_center().flex_wrap();
        for (fi, clause) in db.active_filters.iter().enumerate() {
            filter_chips = filter_chips.child(
                h_flex()
                    .id(("flt-chip", fi))
                    .h(px(24.0))
                    .pl(px(8.0))
                    .pr(px(4.0))
                    .gap(px(4.0))
                    .items_center()
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .font_family(mono_font_family())
                    .text_size(px(11.0))
                    .text_color(pal.text_2)
                    .child(clause.clone())
                    .child(
                        div()
                            .id(("flt-rm", fi))
                            .flex()
                            .size(px(16.0))
                            .items_center()
                            .justify_center()
                            .rounded(px(4.0))
                            .cursor_pointer()
                            .hover({
                                let h = pal.bg_3;
                                move |s| s.bg(h)
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if fi < this.database.active_filters.len() {
                                    this.database.active_filters.remove(fi);
                                    if let Some(table_ref) = this.database.selected_table_ref() {
                                        let dialect = this.database.current_dialect();
                                        let sql = build_filter_select_sql_sorted(
                                            dialect,
                                            &table_ref,
                                            &this.database.active_filters,
                                            this.database.sort_col.as_deref(),
                                            this.database.sort_desc,
                                            this.database.current_page.limit,
                                        );
                                        this.database
                                            .sql_input
                                            .update(cx, |i, cx| i.set_value(sql.clone(), window, cx));
                                        let cid = this.database.selected_conn_id.clone();
                                        this.database.spawn_run_sql(
                                            cid,
                                            sql,
                                            Page {
                                                limit: this.database.current_page.limit,
                                                offset: 0,
                                            },
                                            false,
                                        );
                                    }
                                    cx.notify();
                                }
                            }))
                            .child(icon_12(Icon::X, pal.text_3)),
                    ),
            );
        }

        Some(
            v_flex()
                .flex_none()
                .w_full()
                .px(px(12.0))
                .py(px(8.0))
                .gap(px(8.0))
                .bg(pal.bg_2)
                .border_t_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .flex_wrap()
                        .child({
                            let col_items: Vec<DropdownItem<usize>> = filter_cols
                                .iter()
                                .enumerate()
                                .map(|(idx, name)| {
                                    DropdownItem::new(idx, name.clone(), idx == db.filter_col_idx)
                                })
                                .collect();
                            v3_select(
                                "flt-col-sel",
                                cur_col_label,
                                col_items,
                                pal,
                                cx,
                                |this, idx, _, cx| {
                                    this.database.filter_col_idx = idx;
                                    cx.notify();
                                },
                            )
                        })
                        .child({
                            let op_items: Vec<DropdownItem<FilterOp>> = FilterOp::ALL
                                .iter()
                                .map(|&(op, lbl)| DropdownItem::new(op, lbl, op == db.filter_op))
                                .collect();
                            v3_select(
                                "flt-op-sel",
                                db.filter_op.label(),
                                op_items,
                                pal,
                                cx,
                                |this, op, _, cx| {
                                    this.database.filter_op = op;
                                    cx.notify();
                                },
                            )
                        })
                        .when(
                            !matches!(db.filter_op, FilterOp::IsNull | FilterOp::IsNotNull),
                            |el| {
                                el.child(
                                    div()
                                        .flex_none()
                                        .w(px(180.0))
                                        .child(v3_input_sm(&db.filter_val_input, pal.bg_1, false)),
                                )
                            },
                        )
                        .child(
                            v3_btn("flt-apply", "添加", None, BtnKind::Primary, false, pal)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.db_apply_filter_bar(window, cx);
                                })),
                        )
                        .when(!db.active_filters.is_empty(), |el| {
                            el.child(
                                v3_btn("flt-clear", "清空全部", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.database.active_filters.clear();
                                        if let Some(t) = this.database.selected_table_ref() {
                                            this.db_open_table(t, window, cx);
                                        }
                                    })),
                            )
                        }),
                )
                .when(!db.active_filters.is_empty(), |el| el.child(filter_chips)),
        )
    } else {
        None
    };

    div()
        .relative()
        .size_full()
        .overflow_hidden()
        .child(
            v_flex()
                .size_full()
                .overflow_hidden()
                .child(editor_frame)
                .when_some(editor_divider, |el, d| el.child(d))
                .when_some(highlight_bar, |el, b| el.child(b))
                .when_some(draft_bar, |el, b| el.child(b))
                .when_some(error_bar, |el, b| el.child(b))
                .when_some(confirm_bar, |el, b| el.child(b))
                .child(res_header)
                .when_some(filter_bar, |el, b| el.child(b))
                .when(!db.staged_edits.is_empty(), |el| {
                    el.child(render_staged_bar(app, pal, cx))
                })
                .child(render_result_grid(app, pal, cx)),
        )
        .when_some(completion_popover, |el, p| el.child(p))
        .into_any_element()
}

fn render_staged_bar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let blocked_by_mask = app.database.effective_masking().enabled;
    let blocked_by_ro = app.database.is_effective_read_only();
    let commit_disabled = blocked_by_mask || blocked_by_ro || app.database.is_busy();

    v_flex()
        .flex_none()
        .w_full()
        .px(px(12.0))
        .py(px(8.0))
        .gap(px(6.0))
        .bg(pal.bg_2)
        .border_t_1()
        .border_color(pal.line)
        .child(
            h_flex()
                .gap(px(8.0))
                .items_center()
                .child(pencil_label("暂存修改", pal))
                .child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .child(format!("{} 处", app.database.staged_edits.len())),
                )
                .when(blocked_by_mask || blocked_by_ro, |el| {
                    el.child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.danger)
                            .child(if blocked_by_ro {
                                "只读已锁定，不可提交"
                            } else {
                                "演示脱敏中，不可提交"
                            }),
                    )
                })
                .child(div().flex_1())
                .child(
                    v3_btn("staged-preview", "预览 SQL", None, BtnKind::Secondary, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.db_preview_staged(cx);
                        })),
                )
                .child(
                    v3_btn_state(
                        "staged-commit",
                        if app.database.staged_needs_confirm {
                            "确认提交生产"
                        } else {
                            "提交修改"
                        },
                        None,
                        if app.database.staged_needs_confirm {
                            BtnKind::Danger
                        } else {
                            BtnKind::Primary
                        },
                        false,
                        commit_disabled,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !commit_disabled {
                            let confirm = this.database.staged_needs_confirm;
                            this.db_commit_staged(confirm, cx);
                        }
                    })),
                )
                .child(
                    v3_btn("staged-clear", "放弃", None, BtnKind::Ghost, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.database.staged_edits.clear();
                            this.database.staged_conn_id = None;
                            this.database.staged_preview_sql.clear();
                            this.database.staged_needs_confirm = false;
                            cx.notify();
                        }),
                    ),
                ),
        )
        .when(!app.database.staged_preview_sql.is_empty(), |el| {
            el.child(
                div()
                    .id("db-staged-sql-scroll")
                    .w_full()
                    .max_h(px(120.0))
                    .p(px(8.0))
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_0)
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_2)
                    .overflow_scroll()
                    .child(app.database.staged_preview_sql.join(";\n")),
            )
        })
        .into_any_element()
}

fn render_result_grid(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let Some(page) = &app.database.current_result else {
        return v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .border_t_1()
            .border_color(pal.line)
            .items_center()
            .justify_center()
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("运行 SQL 或在左侧选择数据表"),
            )
            .into_any_element();
    };

    let row_count = page.rows.len();
    let col_count = page.columns.len();
    let offset = app.database.current_page.offset;

    let numeric_cols: Vec<bool> = (0..col_count)
        .map(|ci| {
            page.rows
                .iter()
                .take(20)
                .filter_map(|r| r.get(ci))
                .find(|v| !matches!(v, DbValue::Null))
                .is_some_and(is_numeric_value)
        })
        .collect();

    let col_widths: Vec<f32> = page
        .columns
        .iter()
        .enumerate()
        .map(|(ci, col)| {
            let numeric = numeric_cols.get(ci).copied().unwrap_or(false);
            app.db_col_widths
                .get(&ci)
                .copied()
                .filter(|w| *w >= 64.0)
                .unwrap_or_else(|| default_db_col_width(&col.name, numeric))
        })
        .collect();
    let min_grid_w: f32 = 56.0 + col_widths.iter().sum::<f32>();

    let mut header = h_flex()
        .flex_none()
        .w_full()
        .h(dim::ROW_H)
        .pr(px(8.0))
        .items_center()
        .border_t_1()
        .border_color(pal.line)
        .font_family(mono_font_family())
        .text_size(px(12.0))
        .text_color(pal.text_3)
        .child(
            div()
                .flex_none()
                .w(px(48.0))
                .px(px(8.0))
                .text_right()
                .child("#"),
        );

    for (ci, col) in page.columns.iter().enumerate() {
        let sel_col = app.database.selected_col_idx == ci;
        let numeric = numeric_cols.get(ci).copied().unwrap_or(false);
        let col_w = col_widths[ci];
        let is_sorted = app.database.sort_col.as_deref() == Some(col.name.as_str());
        let col_name_sort = col.name.clone();
        let display_col = if is_sorted {
            format!(
                "{} {}",
                col.name,
                if app.database.sort_desc { "↓" } else { "↑" }
            )
        } else {
            col.name.clone()
        };
        let mut cell = div()
            .id(("gcol", ci))
            .flex_none()
            .w(px(col_w))
            .h_full()
            .flex()
            .items_center()
            .px(px(8.0))
            .truncate()
            .cursor_pointer()
            .tooltip(tip("点击按此列排序 · 拖动右缘调整列宽"))
            .when(sel_col || is_sorted, |el| el.text_color(pal.text_1))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.database.selected_col_idx = ci;
                if !this.database.is_busy() {
                    this.db_toggle_sort_col(col_name_sort.clone(), window, cx);
                } else {
                    cx.notify();
                }
            }))
            .child(div().w_full().truncate().child(display_col));
        if numeric {
            cell = cell.justify_end().text_right();
        }
        let col_res = resize_divider_v(
            ("db-col-res", ci),
            app.is_resizing(ResizeTarget::DbGridColumn(ci)),
            pal,
        )
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, e: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                if e.click_count >= 2 {
                    this.db_col_widths.remove(&ci);
                    cx.notify();
                } else {
                    this.db_col_widths.insert(ci, col_w);
                    this.begin_resize(ResizeTarget::DbGridColumn(ci), e.position, col_w, 400.0, cx);
                }
            }),
        );
        header = header.child(cell).child(col_res);
    }

    if row_count == 0 {
        return h_flex()
            .id("db-grid-hscroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_x_scrollbar()
            .child(
                v_flex()
                    .flex_1()
                    .min_w(px(min_grid_w))
                    .h_full()
                    .overflow_hidden()
                    .when(col_count > 0, |el| el.child(header))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .border_t_1()
                            .border_color(pal.line_row)
                            .items_center()
                            .justify_center()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(pal.text_3)
                                    .child("0 行结果"),
                            ),
                    ),
            )
            .into_any_element();
    }

    let pal_copy = *pal;
    let numeric_cols_arc = Arc::new(numeric_cols);
    let col_widths_arc = Arc::new(col_widths);
    let can_edit_table = !app.database.is_effective_read_only()
        && !app.database.effective_masking().enabled
        && !app.database.result_fetched_masked
        && app
            .database
            .current_table_schema()
            .is_some_and(|t| t.columns.iter().filter(|c| c.primary_key).count() == 1);

    let list = uniform_list(
        "db-result-grid",
        row_count,
        cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
            let Some(p) = &this.database.current_result else {
                return Vec::new();
            };
            let selected = this.database.selected_row_idx;
            let sel_col = this.database.selected_col_idx;
            let masking = this.database.effective_masking();
            let inline_editing = this.database.inline_edit_active;
            let edit_row = this.database.staged_edit_row_idx;
            let edit_col_name = this.database.staged_edit_col.clone();
            let view_handle = cx.entity().clone();

            range
                .map(|ri| {
                    let row = &p.rows[ri];
                    let is_sel = selected == Some(ri);
                    let row_bg = if is_sel {
                        pal_copy.raise_2
                    } else {
                        Hsla::transparent_black()
                    };
                    let row_hover = if is_sel {
                        pal_copy.raise_2
                    } else {
                        pal_copy.raise
                    };

                    let mut r = h_flex()
                        .id(("dgrow", ri))
                        .w_full()
                        .h(dim::ROW_H)
                        .pr(px(8.0))
                        .items_center()
                        .border_t_1()
                        .border_color(pal_copy.line_row)
                        .bg(row_bg)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal_copy.text_1)
                        .hover(move |s| s.bg(row_hover))
                        .child(
                            div()
                                .id(("dgrow-idx", ri))
                                .flex_none()
                                .w(px(48.0))
                                .h_full()
                                .flex()
                                .items_center()
                                .justify_end()
                                .px(px(8.0))
                                .text_color(pal_copy.text_3)
                                .cursor_pointer()
                                .tooltip(tip("点击查看右侧行详情"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if this.database.selected_row_idx != Some(ri) {
                                        this.database.cancel_staged_cell_edit(window, cx);
                                    }
                                    this.database.selected_row_idx = Some(ri);
                                    this.database.refresh_inspector();
                                    this.database.show_inspector = true;
                                    cx.notify();
                                }))
                                .child(format!("{}", offset + ri + 1)),
                        );

                    for ci in 0..col_count {
                        let raw_val = row.get(ci).unwrap_or(&DbValue::Null);
                        let col_name = p
                            .columns
                            .get(ci)
                            .map(|c| c.name.as_str())
                            .unwrap_or("");
                        let display_val = if masking.enabled {
                            masking.mask_for_display(col_name, raw_val)
                        } else {
                            raw_val.clone()
                        };
                        let txt = display_val.to_display_string();
                        let is_null = matches!(display_val, DbValue::Null);
                        let numeric = numeric_cols_arc.get(ci).copied().unwrap_or(false)
                            || is_numeric_value(&display_val);
                        let col_w = col_widths_arc.get(ci).copied().unwrap_or(144.0);
                        let is_active_cell = is_sel && sel_col == ci;
                        let is_editing_cell = inline_editing
                            && edit_row == Some(ri)
                            && edit_col_name.as_deref() == Some(col_name);

                        if is_editing_cell {
                            r = r.child(
                                div()
                                    .flex_none()
                                    .w(px(col_w))
                                    .px(px(2.0))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation()
                                    })
                                    .child(v3_input_sm(
                                        &this.database.staged_edit_input,
                                        pal_copy.bg_0,
                                        true,
                                    )),
                            );
                            continue;
                        }

                        let cell_txt_copy = txt.clone();
                        let col_name_owned = col_name.to_string();
                        let raw_val_for_filter = raw_val.clone();
                        let view_ctx = view_handle.clone();

                        let mut cell = div()
                            .id(("dgcell", ri * 256 + ci))
                            .flex_none()
                            .w(px(col_w))
                            .h_full()
                            .flex()
                            .items_center()
                            .px(px(8.0))
                            .cursor_pointer()
                            .when(is_active_cell, |el| {
                                el.bg(pal_copy.accent_selection)
                                    .border_1()
                                    .border_color(pal_copy.accent)
                            })
                            .when(is_null, |el| el.text_color(pal_copy.text_3))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                                    cx.stop_propagation();
                                    let row_changed = this.database.selected_row_idx != Some(ri);
                                    if row_changed || this.database.selected_col_idx != ci {
                                        this.database.cancel_staged_cell_edit(window, cx);
                                    }
                                    this.database.selected_row_idx = Some(ri);
                                    this.database.selected_col_idx = ci;
                                    this.database.refresh_inspector();
                                    if e.click_count >= 2 {
                                        this.db_begin_inline_cell_edit(ri, ci, window, cx);
                                    } else {
                                        window.focus(&this.database.grid_focus);
                                        cx.notify();
                                    }
                                }),
                            )
                            .child(div().w_full().truncate().child(txt));
                        if numeric {
                            cell = cell.justify_end().text_right();
                        }

                        r = r.child(with_context_menu(
                            ("dg-cell-ctx", ri * 256 + ci),
                            cell,
                            move |menu, _window, _cx| {
                                let v1 = view_ctx.clone();
                                let v2 = view_ctx.clone();
                                let v3 = view_ctx.clone();
                                let v4 = view_ctx.clone();
                                let v5 = view_ctx.clone();
                                let v6 = view_ctx.clone();
                                let v7 = view_ctx.clone();
                                let copy_s = cell_txt_copy.clone();
                                let col_f = col_name_owned.clone();
                                let val_f = raw_val_for_filter.clone();
                                menu.item(PopupMenuItem::new("复制单元格值").on_click(
                                    move |_, window, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_s.clone(),
                                        ));
                                        v1.update(cx, |this, cx| {
                                            this.push_toast(
                                                NotificationType::Info,
                                                "已复制单元格值",
                                                window,
                                                cx,
                                            );
                                        });
                                    },
                                ))
                                .item(PopupMenuItem::new("复制整行为 JSON").on_click(
                                    move |_, window, cx| {
                                        v2.update(cx, |this, cx| {
                                            if let Some(p) = &this.database.current_result
                                                && let Some(rw) = p.rows.get(ri)
                                            {
                                                let mask = this.database.effective_masking();
                                                let mut obj = serde_json::Map::new();
                                                for (k, c) in p.columns.iter().enumerate() {
                                                    let v = rw.get(k).unwrap_or(&DbValue::Null);
                                                    let dv = if mask.enabled {
                                                        mask.mask_for_display(&c.name, v)
                                                    } else {
                                                        v.clone()
                                                    };
                                                    let jv = match dv {
                                                        DbValue::Null => serde_json::Value::Null,
                                                        DbValue::Bool(b) => serde_json::Value::Bool(b),
                                                        DbValue::Int64(n) => serde_json::json!(n),
                                                        DbValue::UInt64(n) => serde_json::json!(n),
                                                        DbValue::Float64(f) => serde_json::json!(f),
                                                        other => serde_json::Value::String(
                                                            other.to_display_string(),
                                                        ),
                                                    };
                                                    obj.insert(c.name.clone(), jv);
                                                }
                                                if let Ok(json_s) = serde_json::to_string_pretty(
                                                    &serde_json::Value::Object(obj),
                                                ) {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        json_s,
                                                    ));
                                                    this.push_toast(
                                                        NotificationType::Info,
                                                        "已复制整行为 JSON",
                                                        window,
                                                        cx,
                                                    );
                                                }
                                            }
                                        });
                                    },
                                ))
                                .item(PopupMenuItem::new("复制整行为 INSERT").on_click(
                                    move |_, window, cx| {
                                        v3.update(cx, |this, cx| {
                                            if let Some(p) = &this.database.current_result
                                                && let Some(rw) = p.rows.get(ri)
                                            {
                                                let mask = this.database.effective_masking();
                                                let cols: Vec<String> = p
                                                    .columns
                                                    .iter()
                                                    .map(|c| c.name.clone())
                                                    .collect();
                                                let row_vals: Vec<DbValue> = rw
                                                    .iter()
                                                    .enumerate()
                                                    .map(|(k, v)| {
                                                        let cn = cols
                                                            .get(k)
                                                            .map(|s| s.as_str())
                                                            .unwrap_or("");
                                                        if mask.enabled {
                                                            mask.mask_for_display(cn, v)
                                                        } else {
                                                            v.clone()
                                                        }
                                                    })
                                                    .collect();
                                                let tbl = this
                                                    .database
                                                    .selected_table_ref()
                                                    .unwrap_or_else(|| "table_name".into());
                                                let sql = copy_as_insert(
                                                    this.database.current_dialect(),
                                                    &tbl,
                                                    &cols,
                                                    &[row_vals],
                                                );
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    sql,
                                                ));
                                                this.push_toast(
                                                    NotificationType::Info,
                                                    "已复制整行为 INSERT 语句",
                                                    window,
                                                    cx,
                                                );
                                            }
                                        });
                                    },
                                ))
                                .item(PopupMenuItem::new("按此值筛选").on_click(
                                    move |_, window, cx| {
                                        let (c, v) = (col_f.clone(), val_f.clone());
                                        v4.update(cx, |this, cx| {
                                            let Some(tref) = this.database.selected_table_ref() else {
                                                this.push_toast(
                                                    NotificationType::Info,
                                                    "请先从左侧选择数据表后再筛选",
                                                    window,
                                                    cx,
                                                );
                                                return;
                                            };
                                            let d = this.database.current_dialect();
                                            let clause = if matches!(v, DbValue::Null) {
                                                format!("{} IS NULL", d.quote_ident(&c))
                                            } else {
                                                format!("{} = {}", d.quote_ident(&c), d.literal(&v))
                                            };
                                            this.database.show_filter_bar = true;
                                            this.db_add_filter_clause(tref, clause, window, cx);
                                        });
                                    },
                                ))
                                .separator()
                                .item(
                                    PopupMenuItem::new("编辑单元格")
                                        .disabled(!can_edit_table)
                                        .on_click(move |_, window, cx| {
                                            v5.update(cx, |this, cx| {
                                                this.db_begin_inline_cell_edit(ri, ci, window, cx);
                                            });
                                        }),
                                )
                                .item(
                                    PopupMenuItem::new("设为 NULL")
                                        .disabled(!can_edit_table)
                                        .on_click(move |_, window, cx| {
                                            v6.update(cx, |this, cx| {
                                                this.db_begin_inline_cell_edit(ri, ci, window, cx);
                                                if this.database.staged_edit_col.is_some() {
                                                    this.database.staged_edit_input.update(
                                                        cx,
                                                        |i, cx| i.set_value("NULL", window, cx),
                                                    );
                                                    this.db_stage_cell_edit(window, cx);
                                                }
                                            });
                                        }),
                                )
                                .separator()
                                .item(PopupMenuItem::new("在右侧查看行详情").on_click(
                                    move |_, _, cx| {
                                        v7.update(cx, |this, cx| {
                                            this.database.selected_row_idx = Some(ri);
                                            this.database.selected_col_idx = ci;
                                            this.database.refresh_inspector();
                                            this.database.show_inspector = true;
                                            cx.notify();
                                        });
                                    },
                                ))
                            },
                        ));
                    }
                    r
                })
                .collect::<Vec<_>>()
        }),
    )
    .track_scroll(app.database.grid_scroll.clone())
    .size_full();

    h_flex()
        .id("db-grid-hscroll")
        .track_focus(&app.database.grid_focus)
        .on_key_down(cx.listener(move |this, e: &KeyDownEvent, window, cx| {
            let Some(p) = &this.database.current_result else {
                return;
            };
            let rc = p.rows.len();
            let cc = p.columns.len();
            if rc == 0 || cc == 0 {
                return;
            }
            let key = e.keystroke.key.as_str();
            let cmd = e.keystroke.modifiers.platform || e.keystroke.modifiers.control;
            if cmd && key.eq_ignore_ascii_case("c") {
                if let Some(ri) = this.database.selected_row_idx
                    && let Some(row) = p.rows.get(ri)
                {
                    let ci = this.database.selected_col_idx.min(cc.saturating_sub(1));
                    let raw = row.get(ci).unwrap_or(&DbValue::Null);
                    let cname = p.columns.get(ci).map(|c| c.name.as_str()).unwrap_or("");
                    let mask = this.database.effective_masking();
                    let dv = if mask.enabled {
                        mask.mask_for_display(cname, raw)
                    } else {
                        raw.clone()
                    };
                    cx.write_to_clipboard(ClipboardItem::new_string(dv.to_display_string()));
                    this.push_toast(NotificationType::Info, "已复制单元格值", window, cx);
                    cx.stop_propagation();
                }
                return;
            }
            match key {
                "up" => {
                    let cur = this.database.selected_row_idx.unwrap_or(0);
                    let next = cur.saturating_sub(1);
                    this.database.selected_row_idx = Some(next);
                    this.database.grid_scroll.scroll_to_item(next, ScrollStrategy::Center);
                    this.database.refresh_inspector();
                    cx.stop_propagation();
                    cx.notify();
                }
                "down" => {
                    let cur = this.database.selected_row_idx.unwrap_or(0);
                    let next = (cur + 1).min(rc - 1);
                    this.database.selected_row_idx = Some(next);
                    this.database.grid_scroll.scroll_to_item(next, ScrollStrategy::Center);
                    this.database.refresh_inspector();
                    cx.stop_propagation();
                    cx.notify();
                }
                "left" => {
                    this.database.selected_col_idx =
                        this.database.selected_col_idx.saturating_sub(1);
                    cx.stop_propagation();
                    cx.notify();
                }
                "right" => {
                    this.database.selected_col_idx =
                        (this.database.selected_col_idx + 1).min(cc - 1);
                    cx.stop_propagation();
                    cx.notify();
                }
                "enter" | "f2" => {
                    if let Some(ri) = this.database.selected_row_idx {
                        let ci = this.database.selected_col_idx.min(cc - 1);
                        this.db_begin_inline_cell_edit(ri, ci, window, cx);
                        cx.stop_propagation();
                    }
                }
                "escape" if this.database.inline_edit_active => {
                    this.database.cancel_staged_cell_edit(window, cx);
                    cx.stop_propagation();
                    cx.notify();
                }
                _ => {}
            }
        }))
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_x_scrollbar()
        .child(
            v_flex()
                .flex_1()
                .min_w(px(min_grid_w))
                .h_full()
                .overflow_hidden()
                .child(header)
                .child(
                    div()
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .overflow_hidden()
                        .child(list)
                        .vertical_scrollbar(&app.database.grid_scroll),
                ),
        )
        .into_any_element()
}

/// Right 312px Row Inspector panel (`.insp` from `docs/design/src/pages/db.mjs`).
fn render_row_inspector(
    app: &AtelierApp,
    overlay: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let row_label = db
        .selected_row_idx
        .map(|i| format!("第 {} 行", db.current_page.offset + i + 1))
        .unwrap_or_else(|| "行详情".into());
    let table_name = db.selected_table_ref().unwrap_or_default();
    let read_only_locked = db.is_effective_read_only();
    let masking_active = db.effective_masking().enabled || db.result_fetched_masked;
    let edit_allowed = !read_only_locked && !masking_active;

    let pk_cols: Vec<String> = db
        .current_table_schema()
        .map(|t| {
            t.columns
                .iter()
                .filter(|c| c.primary_key)
                .map(|c| c.name.clone())
                .collect()
        })
        .unwrap_or_default();
    let single_pk_name = (pk_cols.len() == 1).then(|| pk_cols[0].clone());

    let mut body = v_flex().w_full().py(px(8.0));
    if !edit_allowed && !db.inspector_fields.is_empty() {
        body = body.child(
            h_flex()
                .mx(px(12.0))
                .mb(px(6.0))
                .px(px(10.0))
                .py(px(6.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .child(icon_12(
                    if read_only_locked {
                        Icon::Lock
                    } else {
                        Icon::EyeOff
                    },
                    pal.text_3,
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(11.0))
                        .text_color(pal.text_3)
                        .child(if read_only_locked {
                            "只读模式已锁定，单元格编辑已禁用"
                        } else {
                            "演示脱敏已开启，为防回写占位符已禁用编辑"
                        }),
                ),
        );
    }

    if db.inspector_fields.is_empty() {
        body = body.child(
            div()
                .px(px(16.0))
                .py(px(20.0))
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("点击左侧结果行查看字段详情"),
        );
    } else {
        for (i, field) in db.inspector_fields.iter().enumerate() {
            let col_for_edit = field.column.clone();
            let cur_val_for_edit = field.display.clone();
            let copy_val = field.display.clone();
            let pk_name_cl = single_pk_name.clone();
            let editing_this = edit_allowed
                && db.staged_edit_row_idx == db.selected_row_idx
                && db
                    .staged_edit_col
                    .as_deref()
                    .is_some_and(|c| c == field.column);
            let is_pk = pk_cols.iter().any(|k| k == &field.column);
            let right_tag = if is_pk {
                "主键".to_string()
            } else if field.fk.is_some() {
                "外键".to_string()
            } else {
                field.type_name.clone()
            };

            let mut fld_box = v_flex()
                .id(("insp-f", i))
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(8.0))
                .gap(px(2.0))
                .child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child(field.column.clone()),
                        )
                        .when(!right_tag.is_empty(), |el| {
                            el.child(
                                div()
                                    .flex_none()
                                    .max_w(px(84.0))
                                    .truncate()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_3)
                                    .child(right_tag),
                            )
                        })
                        .child(
                            icon_btn_tip(("copy-cell", i), Icon::Copy, false, "复制字段值", None, pal)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_val.clone(),
                                    ));
                                    this.push_toast(
                                        NotificationType::Info,
                                        "已复制字段值",
                                        window,
                                        cx,
                                    );
                                })),
                        )
                        .when(edit_allowed, |el| {
                            el.child(
                                icon_btn_tip(
                                    ("edit-cell", i),
                                    Icon::Pencil,
                                    editing_this,
                                    "编辑字段值",
                                    None,
                                    pal,
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let Some(row_idx) = this.database.selected_row_idx else {
                                        return;
                                    };
                                    let pk_val = pk_name_cl.as_deref().and_then(|pk_col| {
                                        let p = this.database.current_result.as_ref()?;
                                        let pk_i = p
                                            .columns
                                            .iter()
                                            .position(|c| c.name.eq_ignore_ascii_case(pk_col))?;
                                        p.rows.get(row_idx)?.get(pk_i).cloned()
                                    });
                                    this.database.staged_edit_col = Some(col_for_edit.clone());
                                    this.database.staged_edit_row_idx = Some(row_idx);
                                    this.database.staged_edit_pk = pk_val;
                                    this.database.inline_edit_active = false;
                                    this.database.staged_edit_input.update(cx, |inp, cx| {
                                        inp.set_value(cur_val_for_edit.clone(), window, cx);
                                        inp.focus(window, cx);
                                    });
                                    cx.notify();
                                })),
                            )
                        }),
                );

            // Pretty JSON / XML blocks render as recessed code well (`bg_0`), long scalar text also gets a scrollable well
            let mut has_block_decoder = false;
            for dec in &field.decoded {
                match dec {
                    DecodedView::Json { pretty } | DecodedView::Xml { pretty } => {
                        has_block_decoder = true;
                        fld_box = fld_box.child(
                            div()
                                .id(("insp-well", i))
                                .mt(px(4.0))
                                .w_full()
                                .max_h(px(220.0))
                                .px(px(12.0))
                                .py(px(8.0))
                                .rounded(dim::RAD_ROW)
                                .bg(pal.bg_0)
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(18.0))
                                .text_color(pal.text_1)
                                .overflow_scroll()
                                .child(pretty.clone()),
                        );
                    }
                    _ => {}
                }
            }

            if !has_block_decoder {
                let is_long = field.display.len() > 100 || field.display.contains('\n');
                if is_long {
                    fld_box = fld_box.child(
                        div()
                            .id(("insp-long", i))
                            .mt(px(4.0))
                            .w_full()
                            .max_h(px(160.0))
                            .px(px(10.0))
                            .py(px(6.0))
                            .rounded(dim::RAD_ROW)
                            .bg(pal.bg_0)
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .text_color(pal.text_1)
                            .overflow_scroll()
                            .child(field.display.clone()),
                    );
                } else {
                    fld_box = fld_box.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .text_color(pal.text_1)
                            .child(field.display.clone()),
                    );
                }
            }

            // Auxiliary decoded lines (`.x`): UnixTimestamp, Base64, UUID, Masked hint, FK jump
            for dec in &field.decoded {
                match dec {
                    DecodedView::UnixTimestamp { local, .. } => {
                        fld_box = fld_box.child(
                            h_flex()
                                .mt(px(2.0))
                                .gap(px(6.0))
                                .items_center()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child(icon_14(Icon::Clock, pal.text_3))
                                .child(div().flex_1().min_w_0().truncate().child(local.clone())),
                        );
                    }
                    DecodedView::Base64Text { text } => {
                        fld_box = fld_box.child(
                            div()
                                .mt(px(2.0))
                                .w_full()
                                .min_w_0()
                                .overflow_hidden()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child(text.clone()),
                        );
                    }
                    DecodedView::Uuid => {
                        fld_box = fld_box.child(
                            div()
                                .mt(px(2.0))
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("UUID"),
                        );
                    }
                    _ => {}
                }
            }

            if field.masked {
                fld_box = fld_box.child(
                    h_flex()
                        .mt(px(2.0))
                        .gap(px(6.0))
                        .items_center()
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .child(icon_14(Icon::EyeOff, pal.text_3))
                        .child("演示时自动遮住"),
                );
            }

            if let Some(fk) = field.fk.clone() {
                let ref_label = format!("跳到 {}", fk.ref_table);
                let hover_fg = pal.text_1;
                fld_box = fld_box.child(
                    h_flex()
                        .id(("fk-jump", i))
                        .mt(px(2.0))
                        .gap(px(6.0))
                        .items_center()
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .cursor_pointer()
                        .hover(move |s| s.text_color(hover_fg))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            let d = this.database.current_dialect();
                            let sql = format!(
                                "SELECT * FROM {} WHERE {} = {} LIMIT 50;",
                                d.quote_table_ref(&fk.ref_table),
                                d.quote_ident(&fk.ref_column),
                                d.literal(&fk.value)
                            );
                            this.database.selected_table_name = Some(fk.ref_table.clone());
                            this.database
                                .sql_input
                                .update(cx, |inp, cx| inp.set_value(sql.clone(), window, cx));
                            let cid = this.database.selected_conn_id.clone();
                            this.database.spawn_run_sql(
                                cid,
                                sql,
                                Page {
                                    limit: 50,
                                    offset: 0,
                                },
                                false,
                            );
                            cx.notify();
                        }))
                        .child(icon_14(Icon::ArrowUpRight, pal.text_3))
                        .child(ref_label),
                );
            }

            if editing_this {
                fld_box = fld_box.child(
                    h_flex()
                        .mt(px(6.0))
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input_sm(&db.staged_edit_input, pal.bg_2, true)),
                        )
                        .child(
                            v3_btn(("stage-ok", i), "暂存", None, BtnKind::Primary, false, pal)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.db_stage_cell_edit(window, cx);
                                })),
                        )
                        .child(
                            icon_btn_tip(("stage-cancel", i), Icon::X, false, "取消编辑", None, pal)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.database.cancel_staged_cell_edit(window, cx);
                                    cx.notify();
                                })),
                        ),
                );
            }

            body = body.child(fld_box);
        }
    }

    let mut panel = v_flex()
        .flex_none()
        .w(if overlay {
            dim::INSPECTOR_W
        } else {
            px(app.db_inspector_width)
        })
        .max_w_full()
        .when(overlay, |el| el.border_l_1().border_color(pal.line))
        .overflow_hidden();
    if overlay {
        panel = panel
            .absolute()
            .top(dim::TOOL_H)
            .right(px(0.0))
            .bottom(px(0.0))
            .bg(pal.bg_2)
            .shadow_lg()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());
    } else {
        panel = panel.h_full().bg(pal.bg_1);
    }

    let built = panel
        .child(
            h_flex()
                .flex_none()
                .h(dim::TOOL_H)
                .pl(px(16.0))
                .pr(px(8.0))
                .gap(px(8.0))
                .items_center()
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(row_label),
                )
                .when(!table_name.is_empty(), |el| {
                    el.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .truncate()
                            .child(table_name),
                    )
                })
                .when(db.selected_table_name.as_deref().unwrap_or("").is_empty(), |el| {
                    el.child(div().flex_1())
                })
                .child(
                    icon_btn_tip("insp-close", Icon::X, false, "关闭行详情", None, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.database.show_inspector = false;
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(
            div()
                .id("db-inspector-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(body),
        );

    if overlay {
        div()
            .id("db-inspector-backdrop")
            .absolute()
            .inset_0()
            .bg(pal.bg_0.opacity(0.24))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.database.show_inspector = false;
                    cx.notify();
                }),
            )
            .child(built)
            .into_any_element()
    } else {
        built.into_any_element()
    }
}

fn render_designer_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let Some(tbl) = &app.database.designer_table else {
        return v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("在左侧选择一张数据表以编辑结构"),
            )
            .into_any_element();
    };

    let mut cols_list = v_flex().w_full();
    for (i, col) in tbl.columns.iter().enumerate() {
        let is_pk = col.primary_key;
        cols_list = cols_list.child(
            h_flex()
                .id(("des-col", i))
                .flex_none()
                .w_full()
                .min_h(px(36.0))
                .px(px(12.0))
                .gap(px(10.0))
                .items_center()
                .when(i > 0, |el| el.border_t_1().border_color(pal.line_row))
                .child(
                    div()
                        .flex_none()
                        .w(px(160.0))
                        .font_family(mono_font_family())
                        .text_size(px(13.0))
                        .text_color(pal.text_1)
                        .truncate()
                        .child(col.name.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .truncate()
                        .child(col.data_type.clone()),
                )
                .child(
                    v3_btn(
                        ("des-pk", i),
                        if is_pk { "主键" } else { "设为主键" },
                        None,
                        if is_pk { BtnKind::Active } else { BtnKind::Ghost },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) = &mut this.database.designer_table
                            && let Some(c) = t.columns.get_mut(i)
                        {
                            c.primary_key = !c.primary_key;
                            this.database.rebuild_designer_ddl();
                            cx.notify();
                        }
                    })),
                )
                .child(
                    v3_btn(
                        ("des-null", i),
                        if col.nullable { "可空" } else { "非空" },
                        None,
                        BtnKind::Ghost,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) = &mut this.database.designer_table
                            && let Some(c) = t.columns.get_mut(i)
                        {
                            c.nullable = !c.nullable;
                            this.database.rebuild_designer_ddl();
                            cx.notify();
                        }
                    })),
                )
                .child(
                    icon_btn_tip(("des-del", i), Icon::Trash, false, "移除此列", None, pal)
                        .on_click(cx.listener(
                        move |this, _, _, cx| {
                            if let Some(t) = &mut this.database.designer_table
                                && t.columns.len() > 1
                                && i < t.columns.len()
                            {
                                t.columns.remove(i);
                                this.database.rebuild_designer_ddl();
                                cx.notify();
                            }
                        },
                    )),
                ),
        );
    }

    let dialect_name = dialect_display_name(app.database.current_dialect());

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(16.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(px(16.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(tbl.name.clone()),
                )
                .child(
                    div()
                        .flex_none()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(dialect_name),
                )
                .child(div().flex_1())
                .child(
                    v3_btn("des-reset", "还原", None, BtnKind::Secondary, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.database.reset_designer_to_current_table();
                            this.database.status_msg = "已还原为当前表结构".into();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    v3_btn(
                        "des-to-sql",
                        "填入编辑器",
                        Some(Icon::PencilLine),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        let sql = this.database.designer_ddl_preview.clone();
                        this.database.active_subtab = DbSubTab::Query;
                        this.database
                            .load_sql_draft(&sql, "来自表设计".to_string(), window, cx);
                        cx.notify();
                    })),
                ),
        )
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .flex_wrap()
                .child(
                    div()
                        .flex_none()
                        .w(px(180.0))
                        .child(v3_input_sm(
                            &app.database.designer_col_name_input,
                            pal.bg_2,
                            true,
                        )),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(180.0))
                        .child(v3_input_sm(
                            &app.database.designer_col_type_input,
                            pal.bg_2,
                            true,
                        )),
                )
                .child(
                    v3_btn("des-add-col", "添加列", Some(Icon::Plus), BtnKind::Secondary, false, pal)
                        .on_click(cx.listener(|this, _, window, cx| {
                            let name = this
                                .database
                                .designer_col_name_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let ty = this
                                .database
                                .designer_col_type_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            if !name.is_empty()
                                && let Some(t) = &mut this.database.designer_table
                            {
                                t.columns.push(ColumnDef {
                                    name,
                                    data_type: if ty.is_empty() { "TEXT".into() } else { ty },
                                    nullable: this.database.designer_col_nullable,
                                    primary_key: false,
                                    default_expr: None,
                                    comment: None,
                                });
                                this.database
                                    .designer_col_name_input
                                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                                this.database.rebuild_designer_ddl();
                                cx.notify();
                            }
                        })),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .gap(px(16.0))
                .overflow_hidden()
                .child(
                    div()
                        .id("db-des-cols-scroll")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_y_scrollbar()
                        .child(cols_list),
                )
                .child(
                    div()
                        .id("db-des-ddl-scroll")
                        .flex_none()
                        .w(px(360.0))
                        .h_full()
                        .p(px(16.0))
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_1)
                        .overflow_scroll()
                        .child(app.database.designer_ddl_preview.clone()),
                ),
        )
        .into_any_element()
}

fn render_diff_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let find_conn = |id: &Option<String>| {
        id.as_deref()
            .and_then(|cid| db.connections.iter().find(|c| c.config.id == cid))
    };
    let conn_name = |id: &Option<String>| -> String {
        find_conn(id)
            .map(|c| c.config.name.clone())
            .unwrap_or_else(|| "选择连接".into())
    };
    let src_label = format!("源：{}", conn_name(&db.diff_source_conn_id));
    let tgt_label = format!("目标：{}", conn_name(&db.diff_target_conn_id));
    let tgt_env = find_conn(&db.diff_target_conn_id)
        .map(|c| c.config.env.as_str())
        .unwrap_or("dev");

    let mut summary = v_flex().w_full().gap(px(6.0));
    let mut plan_sql = String::new();
    if !db.diff_missing_schemas.is_empty() {
        let missing_names: Vec<String> = db
            .diff_missing_schemas
            .iter()
            .map(|cid| {
                db.connections
                    .iter()
                    .find(|c| c.config.id == *cid)
                    .map(|c| c.config.name.clone())
                    .unwrap_or_else(|| "未命名连接".into())
            })
            .collect();
        let to_load = db.diff_missing_schemas.clone();
        summary = summary.child(
            h_flex()
                .w_full()
                .gap(px(10.0))
                .items_center()
                .child(icon_14(Icon::Info, pal.accent_ink))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(13.0))
                        .text_color(pal.text_2)
                        .child(format!(
                            "以下连接尚未拉取表结构，无法生成准确对比：{}",
                            missing_names.join("、")
                        )),
                )
                .child(
                    v3_btn(
                        "diff-load-missing",
                        "拉取两侧结构",
                        Some(Icon::Sync),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        for cid in &to_load {
                            this.database.spawn_load_schema(cid.clone(), true);
                        }
                        cx.notify();
                    })),
                ),
        );
    } else if let Some((diff, plan)) = &db.diff_result {
        if diff.is_empty() {
            summary = summary.child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("两侧结构完全一致"),
            );
        } else {
            for td in &diff.tables {
                match td {
                    TableDiff::Create(t) => {
                        summary = summary.child(
                            div()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.live)
                                .child(format!("+ 新建表 {} ({} 列)", t.name, t.columns.len())),
                        );
                    }
                    TableDiff::Drop(t) => {
                        summary = summary.child(
                            div()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.danger)
                                .child(format!("- 删除表 {}", t.name)),
                        );
                    }
                    TableDiff::Alter(a) => {
                        summary = summary.child(
                            div()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.text_1)
                                .child(format!(
                                    "~ 修改表 {} (+{} -{} ~{})",
                                    a.table,
                                    a.add_columns.len(),
                                    a.drop_columns.len(),
                                    a.modify_columns.len()
                                )),
                        );
                    }
                }
            }
        }
        plan_sql = plan
            .statements
            .iter()
            .map(|s| format!("{s};"))
            .collect::<Vec<_>>()
            .join("\n\n");
    } else {
        summary = summary.child(
            div()
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child("选择两个已读取结构的连接后点击对比"),
        );
    }

    let needs_confirm = db.diff_apply_needs_confirm;

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(16.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .flex_wrap()
                .child({
                    let cur_src = db.diff_source_conn_id.clone().unwrap_or_default();
                    let conn_items: Vec<DropdownItem<String>> = db
                        .connections
                        .iter()
                        .map(|c| {
                            DropdownItem::new(
                                c.config.id.clone(),
                                c.config.name.clone(),
                                c.config.id == cur_src,
                            )
                            .meta(driver_short_label(&c.config.driver_id))
                        })
                        .collect();
                    v3_select(
                        "diff-src-sel",
                        src_label,
                        conn_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.diff_source_conn_id = Some(picked);
                            this.database.recompute_structure_diff();
                            cx.notify();
                        },
                    )
                })
                .child(icon_14(Icon::ArrowRight, pal.text_3))
                .child({
                    let cur_tgt = db.diff_target_conn_id.clone().unwrap_or_default();
                    let conn_items: Vec<DropdownItem<String>> = db
                        .connections
                        .iter()
                        .map(|c| {
                            DropdownItem::new(
                                c.config.id.clone(),
                                c.config.name.clone(),
                                c.config.id == cur_tgt,
                            )
                            .meta(driver_short_label(&c.config.driver_id))
                        })
                        .collect();
                    v3_select(
                        "diff-tgt-sel",
                        tgt_label,
                        conn_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.diff_target_conn_id = Some(picked);
                            this.database.recompute_structure_diff();
                            cx.notify();
                        },
                    )
                })
                .when_some(env_badge(tgt_env, pal), |el, b| el.child(b))
                .child(
                    v3_btn("diff-run", "对比", None, BtnKind::Primary, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.database.recompute_structure_diff();
                            cx.notify();
                        }),
                    ),
                )
                .child(div().flex_1())
                .when(!plan_sql.is_empty(), |el| {
                    let sql_cl = plan_sql.clone();
                    el.child(
                        v3_btn("diff-to-sql", "填入目标编辑器", Some(Icon::PencilLine), BtnKind::Secondary, false, pal)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                // Switch to the diff target connection FIRST so DDL never runs on the wrong DB!
                                if let Some(tgt_id) = this.database.diff_target_conn_id.clone()
                                    && this.database.selected_conn_id != tgt_id
                                {
                                    this.db_select_connection(tgt_id, cx);
                                }
                                this.database.active_subtab = DbSubTab::Query;
                                this.database
                                    .load_sql_draft(&sql_cl, "来自结构对比（目标库）".to_string(), window, cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        v3_btn(
                            "diff-apply",
                            if needs_confirm {
                                "确认同步至目标"
                            } else {
                                "应用同步"
                            },
                            None,
                            if needs_confirm {
                                BtnKind::Danger
                            } else {
                                BtnKind::Secondary
                            },
                            false,
                            pal,
                        )
                        .when(db.is_busy(), |b| b.opacity(0.5))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.database.is_busy() {
                                return;
                            }
                            let Some(tgt_id) = this.database.diff_target_conn_id.clone() else {
                                return;
                            };
                            let Some((_, plan)) = this.database.diff_result.clone() else {
                                return;
                            };
                            let confirmed = this.database.diff_apply_needs_confirm;
                            let wb = this.database.workbench.clone();
                            let tx = this.database.async_tx.clone();
                            let wake = this.wake_notify.clone();
                            this.database.begin_op();
                            this.database.diff_error = None;
                            this.database.runtime.spawn(async move {
                                let res = wb
                                    .apply_sync_plan(&tgt_id, &plan, confirmed)
                                    .await
                                    .map_err(|e| e.to_string());
                                let _ = tx.send(DbAsyncEvent::SyncApplied {
                                    conn_id: tgt_id,
                                    result: res,
                                });
                                wake.notify_waiters();
                            });
                            cx.notify();
                        })),
                    )
                }),
        )
        .when_some(db.diff_error.as_ref(), |el, err| {
            el.child(
                h_flex()
                    .flex_none()
                    .w_full()
                    .px(px(14.0))
                    .py(px(8.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .bg(pal.danger_tint)
                    .border_1()
                    .border_color(pal.danger.opacity(0.35))
                    .child(icon_14(Icon::TriangleAlert, pal.danger))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.0))
                            .text_color(pal.danger)
                            .child(err.clone()),
                    ),
            )
        })
        .child(
            div()
                .id("db-diff-sum-scroll")
                .flex_none()
                .w_full()
                .p(px(16.0))
                .max_h(px(180.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .overflow_y_scrollbar()
                .child(summary),
        )
        .child(
            div()
                .id("db-diff-sql-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .p(px(16.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_0)
                .border_1()
                .border_color(pal.line)
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .line_height(px(20.0))
                .text_color(pal.text_1)
                .overflow_scroll()
                .child(if plan_sql.is_empty() {
                    "-- 暂无差异语句".into()
                } else {
                    plan_sql
                }),
        )
        .into_any_element()
}

fn format_key_tuple(vals: &[DbValue]) -> String {
    if vals.len() == 1 {
        vals[0].to_display_string()
    } else {
        format!(
            "({})",
            vals.iter()
                .map(|v| v.to_display_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

fn render_data_diff_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let conn_name = |id: &Option<String>| -> String {
        id.as_deref()
            .and_then(|cid| {
                db.connections
                    .iter()
                    .find(|c| c.config.id == cid)
                    .map(|c| c.config.name.clone())
            })
            .unwrap_or_else(|| "选择连接".into())
    };
    let src_label = format!("源：{}", conn_name(&db.data_diff_source_conn_id));
    let tgt_label = format!("目标：{}", conn_name(&db.data_diff_target_conn_id));
    let data_diff_tgt_env = db
        .data_diff_target_conn_id
        .as_deref()
        .and_then(|cid| db.connections.iter().find(|c| c.config.id == cid))
        .map(|c| c.config.env.as_str())
        .unwrap_or("dev");

    let src_tables: Vec<String> = db
        .data_diff_source_conn_id
        .as_deref()
        .and_then(|cid| db.schema_by_conn.get(cid))
        .map(|s| s.tables.iter().map(|t| t.name.clone()).collect())
        .unwrap_or_default();
    let tgt_tables: Vec<String> = db
        .data_diff_target_conn_id
        .as_deref()
        .and_then(|cid| db.schema_by_conn.get(cid))
        .map(|s| s.tables.iter().map(|t| t.name.clone()).collect())
        .unwrap_or_default();

    let mut dml_lines: Vec<String> = Vec::new();
    let mut metrics_strip: Option<AnyElement> = None;
    let mut detail_list = v_flex().w_full().gap(px(6.0));

    if let Some((diff, plan)) = &db.data_diff_result {
        for w in &plan.warnings {
            dml_lines.push(format!("-- WARN: {w}"));
        }
        for s in &plan.statements {
            dml_lines.push(format!("{s};"));
        }

        metrics_strip = Some(
            h_flex()
                .flex_none()
                .w_full()
                .px(px(14.0))
                .py(px(10.0))
                .gap(px(20.0))
                .items_center()
                .flex_wrap()
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .child(
                    div()
                        .text_color(pal.live)
                        .child(format!("+ 仅源有 {}", diff.only_in_source.len())),
                )
                .child(
                    div()
                        .text_color(pal.syn_kw)
                        .child(format!("~ 字段变更 {}", diff.changed.len())),
                )
                .child(
                    div()
                        .text_color(pal.danger)
                        .child(format!("- 仅目标有 {}", diff.only_in_target.len())),
                )
                .child(
                    div()
                        .text_color(pal.text_3)
                        .child(format!("= 完全一致 {}", diff.identical)),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_color(pal.text_3)
                        .child(format!("主键：{}", diff.key_columns.join(", "))),
                )
                .into_any_element(),
        );

        if diff.is_identical() {
            detail_list = detail_list.child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("两侧数据完全一致，无需生成同步语句"),
            );
        } else {
            for row in diff.only_in_source.iter().take(40) {
                let preview = row
                    .iter()
                    .take(5)
                    .map(|v| v.to_display_string())
                    .collect::<Vec<_>>()
                    .join(" | ");
                detail_list = detail_list.child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.live)
                        .truncate()
                        .child(format!("+ [仅源有] {preview}")),
                );
            }
            if diff.only_in_source.len() > 40 {
                detail_list = detail_list.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(format!("… 其余 {} 行仅源有记录未展开", diff.only_in_source.len() - 40)),
                );
            }
            for delta in diff.changed.iter().take(40) {
                let key_s = format_key_tuple(&delta.key);
                let diffs_s = delta
                    .changes
                    .iter()
                    .take(4)
                    .map(|(col, dst_v, src_v)| {
                        format!(
                            "{col}: {} → {}",
                            dst_v.to_display_string(),
                            src_v.to_display_string()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                detail_list = detail_list.child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.syn_kw)
                        .truncate()
                        .child(format!("~ [PK={key_s}] {diffs_s}")),
                );
            }
            if diff.changed.len() > 40 {
                detail_list = detail_list.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(format!("… 其余 {} 行变更记录未展开", diff.changed.len() - 40)),
                );
            }
            for key in diff.only_in_target.iter().take(40) {
                let key_s = format_key_tuple(key);
                detail_list = detail_list.child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.danger)
                        .truncate()
                        .child(format!("- [仅目标有] PK={key_s}")),
                );
            }
            if diff.only_in_target.len() > 40 {
                detail_list = detail_list.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(format!("… 其余 {} 行仅目标有记录未展开", diff.only_in_target.len() - 40)),
                );
            }
        }
    } else {
        detail_list = detail_list.child(
            div()
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child("选择源、目标连接与表名后点击开始对比"),
        );
    }

    let dml_sql = dml_lines.join("\n\n");
    let has_sync_stmts = db
        .data_diff_result
        .as_ref()
        .is_some_and(|(_, p)| !p.statements.is_empty());

    let table_input = |inp: &Entity<InputState>| {
        div()
            .flex_none()
            .w(px(150.0))
            .child(v3_input_sm(inp, pal.bg_2, true))
    };

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(16.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .flex_wrap()
                .child({
                    let cur = db.data_diff_source_conn_id.clone().unwrap_or_default();
                    let conn_items: Vec<DropdownItem<String>> = db
                        .connections
                        .iter()
                        .map(|c| {
                            DropdownItem::new(
                                c.config.id.clone(),
                                c.config.name.clone(),
                                c.config.id == cur,
                            )
                            .meta(driver_short_label(&c.config.driver_id))
                        })
                        .collect();
                    v3_select(
                        "ddiff-src-sel",
                        src_label,
                        conn_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.data_diff_source_conn_id = Some(picked);
                            cx.notify();
                        },
                    )
                })
                .child(table_input(&db.data_diff_source_table_input))
                .when(!src_tables.is_empty(), |el| {
                    let cur_t = db
                        .data_diff_source_table_input
                        .read(cx)
                        .value()
                        .trim()
                        .to_owned();
                    let tbl_items: Vec<DropdownItem<String>> = src_tables
                        .iter()
                        .map(|t| DropdownItem::new(t.clone(), t.clone(), t.eq_ignore_ascii_case(&cur_t)))
                        .collect();
                    el.child(v3_select(
                        "ddiff-src-tbl-sel",
                        "选表",
                        tbl_items,
                        pal,
                        cx,
                        |this, next, window, cx| {
                            this.database
                                .data_diff_source_table_input
                                .update(cx, |i, cx| i.set_value(next.clone(), window, cx));
                            if this
                                .database
                                .data_diff_target_table_input
                                .read(cx)
                                .value()
                                .trim()
                                .is_empty()
                            {
                                this.database
                                    .data_diff_target_table_input
                                    .update(cx, |i, cx| i.set_value(next, window, cx));
                            }
                            cx.notify();
                        },
                    ))
                })
                .child(icon_14(Icon::ArrowRight, pal.text_3))
                .child({
                    let cur = db.data_diff_target_conn_id.clone().unwrap_or_default();
                    let conn_items: Vec<DropdownItem<String>> = db
                        .connections
                        .iter()
                        .map(|c| {
                            DropdownItem::new(
                                c.config.id.clone(),
                                c.config.name.clone(),
                                c.config.id == cur,
                            )
                            .meta(driver_short_label(&c.config.driver_id))
                        })
                        .collect();
                    v3_select(
                        "ddiff-tgt-sel",
                        tgt_label,
                        conn_items,
                        pal,
                        cx,
                        |this, picked, _, cx| {
                            this.database.data_diff_target_conn_id = Some(picked);
                            cx.notify();
                        },
                    )
                })
                .when_some(env_badge(data_diff_tgt_env, pal), |el, b| el.child(b))
                .child(table_input(&db.data_diff_target_table_input))
                .when(!tgt_tables.is_empty(), |el| {
                    let cur_t = db
                        .data_diff_target_table_input
                        .read(cx)
                        .value()
                        .trim()
                        .to_owned();
                    let tbl_items: Vec<DropdownItem<String>> = tgt_tables
                        .iter()
                        .map(|t| DropdownItem::new(t.clone(), t.clone(), t.eq_ignore_ascii_case(&cur_t)))
                        .collect();
                    el.child(v3_select(
                        "ddiff-tgt-tbl-sel",
                        "选表",
                        tbl_items,
                        pal,
                        cx,
                        |this, next, window, cx| {
                            this.database
                                .data_diff_target_table_input
                                .update(cx, |i, cx| i.set_value(next, window, cx));
                            cx.notify();
                        },
                    ))
                })
                .child(
                    v3_btn(
                        "ddiff-allow-del",
                        "含 DELETE",
                        None,
                        if db.data_diff_allow_delete {
                            BtnKind::Active
                        } else {
                            BtnKind::Secondary
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.data_diff_allow_delete =
                            !this.database.data_diff_allow_delete;
                        if let Some((diff, _)) = this.database.data_diff_result.as_ref() {
                            let tgt_d = this
                                .database
                                .data_diff_target_conn_id
                                .as_deref()
                                .and_then(|cid| this.database.workbench.connection(cid))
                                .and_then(|e| Dialect::from_driver_id(&e.config.driver_id))
                                .unwrap_or(Dialect::Sqlite);
                            let tgt_tbl_in = this
                                .database
                                .data_diff_target_table_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let src_tbl_in = this
                                .database
                                .data_diff_source_table_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let diff_cl = diff.clone();
                            let effective_tgt = if !tgt_tbl_in.is_empty() {
                                tgt_tbl_in
                            } else if !src_tbl_in.is_empty() {
                                src_tbl_in
                            } else {
                                diff_cl.table.clone()
                            };
                            let plan = plan_data_sync(
                                &diff_cl,
                                tgt_d,
                                &effective_tgt,
                                this.database.data_diff_allow_delete,
                            );
                            this.database.data_diff_result = Some((diff_cl, plan));
                        }
                        cx.notify();
                    })),
                )
                .child(
                    v3_btn(
                        "ddiff-run",
                        if db.is_busy() { "对比中" } else { "开始对比" },
                        Some(Icon::ArrowLeftRight),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(db.is_busy(), |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if !this.database.is_busy() {
                            this.db_run_data_diff(cx);
                        }
                    })),
                )
                .child(div().flex_1())
                .when(has_sync_stmts, |el| {
                    let sql_cl = dml_sql.clone();
                    el.child(
                        v3_btn(
                            "ddiff-to-sql",
                            "填入 SQL 草稿",
                            Some(Icon::PencilLine),
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if let Some(tgt_id) = this.database.data_diff_target_conn_id.clone()
                                && this.database.selected_conn_id != tgt_id
                            {
                                this.db_select_connection(tgt_id, cx);
                            }
                            this.database.load_sql_draft(
                                &sql_cl,
                                "来自数据对比".into(),
                                window,
                                cx,
                            );
                            cx.notify();
                        })),
                    )
                }),
        )
        .when_some(db.data_diff_error.as_ref(), |el, err| {
            el.child(
                h_flex()
                    .flex_none()
                    .w_full()
                    .px(px(14.0))
                    .py(px(10.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .bg(pal.danger_tint)
                    .border_1()
                    .border_color(pal.danger.opacity(0.35))
                    .child(icon_14(Icon::CircleAlert, pal.danger))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.0))
                            .text_color(pal.danger)
                            .child(err.clone()),
                    ),
            )
        })
        .when_some(metrics_strip, |el, strip| el.child(strip))
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .gap(px(16.0))
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_none()
                                .px(px(16.0))
                                .py(px(8.0))
                                .border_b_1()
                                .border_color(pal.line)
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_2)
                                .child("差异明细"),
                        )
                        .child(
                            div()
                                .id("db-ddiff-detail-scroll")
                                .flex_1()
                                .min_h_0()
                                .p(px(16.0))
                                .overflow_scroll()
                                .child(detail_list),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .flex_none()
                                .px(px(16.0))
                                .py(px(8.0))
                                .gap(px(8.0))
                                .items_center()
                                .border_b_1()
                                .border_color(pal.line)
                                .child(pencil_label("同步草稿预览", pal)),
                        )
                        .child(
                            div()
                                .id("db-ddiff-dml-scroll")
                                .flex_1()
                                .min_h_0()
                                .p(px(16.0))
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(20.0))
                                .text_color(pal.text_1)
                                .overflow_scroll()
                                .child(if dml_sql.is_empty() {
                                    "-- 暂无同步语句".into()
                                } else {
                                    dml_sql
                                }),
                        ),
                ),
        )
        .into_any_element()
}

fn render_data_transfer_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let find_conn = |id: &Option<String>| {
        id.as_deref()
            .and_then(|cid| db.connections.iter().find(|c| c.config.id == cid))
    };
    let src_conn = find_conn(&db.transfer_source_conn_id);
    let tgt_conn = find_conn(&db.transfer_target_conn_id);

    let src_label = src_conn
        .map(|c| {
            format!(
                "{} ({})",
                c.config.name,
                driver_short_label(&c.config.driver_id)
            )
        })
        .unwrap_or_else(|| "选择源连接".into());
    let tgt_label = tgt_conn
        .map(|c| {
            format!(
                "{} ({})",
                c.config.name,
                driver_short_label(&c.config.driver_id)
            )
        })
        .unwrap_or_else(|| "选择目标连接".into());
    let tgt_env = tgt_conn.map(|c| c.config.env.as_str()).unwrap_or("dev");

    let src_tables: Vec<String> = db
        .transfer_source_conn_id
        .as_deref()
        .and_then(|cid| db.schema_by_conn.get(cid))
        .map(|s| s.tables.iter().map(|t| t.name.clone()).collect())
        .unwrap_or_default();
    let tgt_tables: Vec<String> = db
        .transfer_target_conn_id
        .as_deref()
        .and_then(|cid| db.schema_by_conn.get(cid))
        .map(|s| s.tables.iter().map(|t| t.name.clone()).collect())
        .unwrap_or_default();

    let table_input = |inp: &Entity<InputState>| {
        div()
            .flex_none()
            .w(px(220.0))
            .child(v3_input(inp, pal.bg_1, true))
    };

    let mode_seg = seg_container(pal)
        .child(
            seg_item(
                "xfer-mode-append",
                "追加写入",
                db.transfer_mode == TransferMode::Append,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.transfer_mode = TransferMode::Append;
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "xfer-mode-trunc",
                "清空后写入",
                db.transfer_mode == TransferMode::TruncateFirst,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.database.transfer_mode = TransferMode::TruncateFirst;
                cx.notify();
            })),
        );

    let is_running = db.transfer_cancel.is_some();

    let mut status_lines = v_flex().w_full().gap(px(8.0));
    if let Some(prog) = &db.transfer_progress {
        status_lines = status_lines.child(
            h_flex()
                .gap(px(20.0))
                .items_center()
                .flex_wrap()
                .font_family(mono_font_family())
                .text_size(px(13.0))
                .child(
                    div()
                        .text_color(pal.text_1)
                        .child(format!("已读 {} 行", format_thousands(prog.rows_read as usize))),
                )
                .child(
                    div()
                        .text_color(pal.live)
                        .child(format!(
                            "已写 {} 行",
                            format_thousands(prog.rows_written as usize)
                        )),
                )
                .child(
                    div()
                        .text_color(pal.text_2)
                        .child(format!("批次 {}", prog.batches)),
                )
                .child(
                    div()
                        .text_color(pal.text_3)
                        .child(format!("耗时 {} ms", prog.elapsed_ms)),
                ),
        );
    }
    if let Some(report) = &db.transfer_report {
        status_lines = status_lines.child(
            h_flex()
                .gap(px(6.0))
                .items_center()
                .text_size(px(12.0))
                .text_color(pal.live)
                .child(icon_14(Icon::Check, pal.live))
                .child(if report.created_table {
                    "迁移已完成，已自动创建目标表"
                } else {
                    "迁移已完成"
                }),
        );
        for w in &report.warnings {
            status_lines = status_lines.child(
                h_flex()
                    .gap(px(6.0))
                    .items_start()
                    .child(div().mt(px(2.0)).child(icon_14(Icon::TriangleAlert, pal.ansi_yellow)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .child(w.clone()),
                    ),
            );
        }
    }
    if let Some(err) = &db.transfer_error {
        status_lines = status_lines.child(
            h_flex()
                .gap(px(6.0))
                .items_start()
                .text_size(px(12.0))
                .text_color(pal.danger)
                .child(div().mt(px(2.0)).child(icon_14(Icon::CircleAlert, pal.danger)))
                .child(div().flex_1().min_w_0().child(err.clone())),
        );
    }
    if db.transfer_progress.is_none() && db.transfer_report.is_none() && db.transfer_error.is_none()
    {
        status_lines = status_lines.child(
            div()
                .text_size(px(12.0))
                .text_color(pal.text_3)
                .child("分页读取源表并按目标方言批量写入，进度同步至任务中心"),
        );
    }

    div()
        .id("db-transfer-scroll")
        .size_full()
        .min_h_0()
        .overflow_y_scrollbar()
        .child(
            v_flex()
                .w_full()
                .p(px(20.0))
                .gap(px(16.0))
                .child(
                    v_flex()
                        .flex_none()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_size(px(15.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("跨库数据迁移"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("支持 SQLite / PostgreSQL / MySQL / ClickHouse 之间无损分页迁移"),
                        ),
                )
                .child(
                    v_flex()
                        .flex_none()
                        .w_full()
                        .p(px(16.0))
                        .gap(px(12.0))
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.line)
                .child(
                    h_flex()
                        .gap(px(10.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .w(px(72.0))
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("来源"),
                        )
                        .child({
                            let cur = db.transfer_source_conn_id.clone().unwrap_or_default();
                            let conn_items: Vec<DropdownItem<String>> = db
                                .connections
                                .iter()
                                .map(|c| {
                                    DropdownItem::new(
                                        c.config.id.clone(),
                                        c.config.name.clone(),
                                        c.config.id == cur,
                                    )
                                    .meta(driver_short_label(&c.config.driver_id))
                                })
                                .collect();
                            v3_select(
                                "xfer-src-conn-sel",
                                src_label,
                                conn_items,
                                pal,
                                cx,
                                |this, picked, _, cx| {
                                    this.database.transfer_source_conn_id = Some(picked);
                                    cx.notify();
                                },
                            )
                        })
                        .child(table_input(&db.transfer_source_table_input))
                        .when(!src_tables.is_empty(), |el| {
                            let cur_t = db
                                .transfer_source_table_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let tbl_items: Vec<DropdownItem<String>> = src_tables
                                .iter()
                                .map(|t| {
                                    DropdownItem::new(
                                        t.clone(),
                                        t.clone(),
                                        t.eq_ignore_ascii_case(&cur_t),
                                    )
                                })
                                .collect();
                            el.child(v3_select(
                                "xfer-src-tbl-sel",
                                "选表",
                                tbl_items,
                                pal,
                                cx,
                                |this, next, window, cx| {
                                    this.database
                                        .transfer_source_table_input
                                        .update(cx, |i, cx| i.set_value(next.clone(), window, cx));
                                    if this
                                        .database
                                        .transfer_target_table_input
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .is_empty()
                                    {
                                        this.database
                                            .transfer_target_table_input
                                            .update(cx, |i, cx| i.set_value(next, window, cx));
                                    }
                                    cx.notify();
                                },
                            ))
                        }),
                )
                .child(
                    h_flex()
                        .gap(px(10.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .w(px(72.0))
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("目标"),
                        )
                        .child({
                            let cur = db.transfer_target_conn_id.clone().unwrap_or_default();
                            let conn_items: Vec<DropdownItem<String>> = db
                                .connections
                                .iter()
                                .map(|c| {
                                    DropdownItem::new(
                                        c.config.id.clone(),
                                        c.config.name.clone(),
                                        c.config.id == cur,
                                    )
                                    .meta(driver_short_label(&c.config.driver_id))
                                })
                                .collect();
                            v3_select(
                                "xfer-tgt-conn-sel",
                                tgt_label,
                                conn_items,
                                pal,
                                cx,
                                |this, picked, _, cx| {
                                    this.database.transfer_target_conn_id = Some(picked);
                                    this.database.transfer_needs_confirm = false;
                                    cx.notify();
                                },
                            )
                        })
                        .when_some(env_badge(tgt_env, pal), |el, badge| el.child(badge))
                        .child(table_input(&db.transfer_target_table_input))
                        .when(!tgt_tables.is_empty(), |el| {
                            let cur_t = db
                                .transfer_target_table_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let tbl_items: Vec<DropdownItem<String>> = tgt_tables
                                .iter()
                                .map(|t| {
                                    DropdownItem::new(
                                        t.clone(),
                                        t.clone(),
                                        t.eq_ignore_ascii_case(&cur_t),
                                    )
                                })
                                .collect();
                            el.child(v3_select(
                                "xfer-tgt-tbl-sel",
                                "选表",
                                tbl_items,
                                pal,
                                cx,
                                |this, next, window, cx| {
                                    this.database
                                        .transfer_target_table_input
                                        .update(cx, |i, cx| i.set_value(next, window, cx));
                                    cx.notify();
                                },
                            ))
                        }),
                )
                .child(
                    h_flex()
                        .gap(px(12.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .w(px(72.0))
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child("写入模式"),
                        )
                        .child(mode_seg)
                        .child(
                            h_flex()
                                .gap(px(8.0))
                                .items_center()
                                .pl(px(8.0))
                                .child(
                                    toggle_switch(
                                        "xfer-create-target",
                                        db.transfer_create_target,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.database.transfer_create_target =
                                            !this.database.transfer_create_target;
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(pal.text_2)
                                        .child("目标表不存在时自动建表"),
                                ),
                        ),
                )
                .when(db.transfer_needs_confirm, |el| {
                    el.child(
                        h_flex()
                            .w_full()
                            .px(px(12.0))
                            .py(px(8.0))
                            .gap(px(10.0))
                            .items_center()
                            .rounded(dim::RAD_ROW)
                            .bg(pal.danger_tint)
                            .border_1()
                            .border_color(pal.danger.opacity(0.35))
                            .child(icon_16(Icon::TriangleAlert, pal.danger))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_1)
                                    .child("目标连接为生产环境，请再次确认后执行写入迁移"),
                            )
                            .child(
                                v3_btn(
                                    "xfer-confirm-prod",
                                    "确认迁移至生产",
                                    None,
                                    BtnKind::Danger,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.db_run_transfer(true, cx);
                                })),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .pt(px(4.0))
                        .gap(px(8.0))
                        .items_center()
                        .child(div().flex_1())
                        .when(is_running, |el| {
                            el.child(
                                v3_btn("xfer-cancel", "取消迁移", Some(Icon::X), BtnKind::Danger, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(flag) = &this.database.transfer_cancel {
                                            flag.store(true, Ordering::SeqCst);
                                            this.database.status_msg = "正在取消迁移任务".into();
                                            cx.notify();
                                        }
                                    })),
                            )
                        })
                        .when(!is_running, |el| {
                            el.child(
                                v3_btn("xfer-start", "开始迁移", Some(Icon::Upload), BtnKind::Primary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.db_run_transfer(false, cx);
                                    })),
                            )
                        }),
                ),
        )
        .child(
            v_flex()
                .flex_none()
                .w_full()
                .p(px(16.0))
                .gap(px(10.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_0)
                .border_1()
                .border_color(pal.line)
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_3)
                        .child("迁移状态与统计"),
                )
                .child(status_lines),
        ),
        )
        .into_any_element()
}

fn render_er_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let Some(graph) = &app.database.er_graph else {
        return v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("读取表结构后即可查看外键关系"),
            )
            .into_any_element();
    };

    let mut nodes = h_flex().gap(px(12.0)).flex_wrap().items_start();
    for (i, node) in graph.nodes.iter().enumerate() {
        let mut fields = v_flex().w_full().gap(px(4.0));
        for f in node.fields.iter().take(12) {
            let tag = if f.primary_key {
                "PK"
            } else if f.foreign_key {
                "FK"
            } else {
                ""
            };
            fields = fields.child(
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .child(
                        div()
                            .flex_none()
                            .w(px(20.0))
                            .text_color(pal.text_3)
                            .child(tag),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(pal.text_1)
                            .child(f.name.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .max_w(px(88.0))
                            .truncate()
                            .text_color(pal.text_3)
                            .child(f.data_type.clone()),
                    ),
            );
        }
        nodes = nodes.child(
            v_flex()
                .id(("er-node", i))
                .flex_none()
                .w(px(240.0))
                .p(px(12.0))
                .gap(px(8.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .child(
                    div()
                        .pb(px(6.0))
                        .border_b_1()
                        .border_color(pal.line)
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(node.title.clone()),
                )
                .child(fields),
        );
    }

    let mut edges = v_flex().w_full().gap(px(4.0));
    for e in &graph.edges {
        edges = edges.child(
            div()
                .flex_none()
                .font_family(mono_font_family())
                .text_size(px(12.0))
                .text_color(pal.text_2)
                .child(format!(
                    "{}.({}) → {}.({})",
                    e.from,
                    e.from_fields.join(", "),
                    e.to,
                    e.to_fields.join(", ")
                )),
        );
    }

    let er_is_all = app.database.er_focus_table.is_none();

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(16.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(pal.text_2)
                        .child(format!(
                            "{} 张表 · {} 条外键",
                            graph.nodes.len(),
                            graph.edges.len()
                        )),
                )
                .child(div().flex_1())
                .child(
                    v3_btn(
                        "er-all",
                        "全部表",
                        None,
                        if er_is_all {
                            BtnKind::Active
                        } else {
                            BtnKind::Secondary
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.er_focus_table = None;
                        this.database.refresh_table_tools();
                        cx.notify();
                    })),
                )
                .child(
                    v3_btn(
                        "er-focus",
                        "聚焦当前表",
                        None,
                        if !er_is_all {
                            BtnKind::Active
                        } else {
                            BtnKind::Secondary
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.database.er_focus_table =
                            this.database.selected_table_name.clone();
                        this.database.refresh_table_tools();
                        cx.notify();
                    })),
                ),
        )
        .child(
            div()
                .id("db-er-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(nodes),
        )
        .when(!graph.edges.is_empty(), |el| {
            el.child(
                v_flex()
                    .flex_none()
                    .w_full()
                    .max_h(px(160.0))
                    .p(px(12.0))
                    .gap(px(6.0))
                    .rounded(dim::RAD_CARD)
                    .bg(pal.bg_2)
                    .border_1()
                    .border_color(pal.line)
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child("外键关联"),
                    )
                    .child(
                        div()
                            .id("db-er-edges-scroll")
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_y_scrollbar()
                            .child(edges),
                    ),
            )
        })
        .into_any_element()
}

fn render_codegen_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let targets = [
        (CodegenTarget::RustSerde, "Rust serde"),
        (CodegenTarget::RustSqlx, "Rust sqlx"),
        (CodegenTarget::GoGorm, "Go GORM"),
        (CodegenTarget::JavaJpa, "Java JPA"),
        (CodegenTarget::TypeScript, "TypeScript"),
        (CodegenTarget::PythonPydantic, "Python"),
    ];
    let mut seg = seg_container(pal);
    for (t, label) in targets {
        let active = app.database.codegen_target == t;
        seg = seg.child(
            seg_item(SharedString::from(format!("cg-{t:?}")), label, active, pal).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.database.codegen_target = t;
                    this.database.refresh_table_tools();
                    cx.notify();
                }),
            ),
        );
    }

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(16.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .flex_wrap()
                .child(seg)
                .child(div().flex_1())
                .child(
                    v3_btn("cg-copy", "复制代码", Some(Icon::Copy), BtnKind::Primary, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(
                                this.database.codegen_output.clone(),
                            ));
                            this.database.status_msg = "已复制实体代码".into();
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("db-cg-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .p(px(16.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_0)
                .border_1()
                .border_color(pal.line)
                .font_family(mono_font_family())
                .text_size(px(13.0))
                .line_height(px(22.0))
                .text_color(pal.text_1)
                .overflow_scroll()
                .child(if app.database.codegen_output.is_empty() {
                    "// 请先在左侧选择数据表".into()
                } else {
                    app.database.codegen_output.clone()
                }),
        )
        .into_any_element()
}

fn render_faker_export_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let cur_rows = db.current_result.as_ref().map(|r| r.rows.len()).unwrap_or(0);
    let has_more_pages = db.current_result.as_ref().is_some_and(|r| r.has_more);
    let masking_on = db.effective_masking().enabled;
    let can_stream_all = !db.last_executed_sql.trim().is_empty();

    let mut fmt_seg = seg_container(pal);
    for &(fmt, label) in ExportFormatChoice::ALL {
        let active = db.export_format == fmt;
        fmt_seg = fmt_seg.child(
            seg_item(SharedString::from(format!("exp-{fmt:?}")), label, active, pal).on_click(
                cx.listener(move |this, _, window, cx| {
                    this.database.export_format = fmt;
                    this.database.export_overwrite_confirm_path = None;
                    let ext = match fmt {
                        ExportFormatChoice::Csv => "csv",
                        ExportFormatChoice::Json => "json",
                        ExportFormatChoice::Jsonl => "jsonl",
                        ExportFormatChoice::SqlInsert => "sql",
                        ExportFormatChoice::Markdown => "md",
                    };
                    let p = this
                        .paths
                        .data_dir
                        .join("db")
                        .join(format!("export.{ext}"))
                        .to_string_lossy()
                        .into_owned();
                    this.database
                        .export_path_input
                        .update(cx, |i, cx| i.set_value(p, window, cx));
                    this.database.refresh_export_preview();
                    cx.notify();
                }),
            ),
        );
    }

    // Read cached preview without recomputing full serialization on every render frame.
    let preview_text = if db.export_preview.is_empty() {
        "暂无可导出的查询结果，请先在「查询」页执行 SQL".to_string()
    } else {
        db.export_preview.clone()
    };

    let scope_note = if cur_rows == 0 {
        "当前无结果集".to_string()
    } else if has_more_pages {
        format!(
            "预览为当前页（{cur_rows} 行，仍有后续分页）· 点「流式导出全部」可导出最多 50,000 行{}",
            if masking_on { " · 脱敏已生效" } else { "" }
        )
    } else {
        format!(
            "当前页共 {cur_rows} 行{}",
            if masking_on { " · 脱敏已生效" } else { "" }
        )
    };

    h_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(20.0))
        .overflow_hidden()
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .h_full()
                .gap(px(12.0))
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .text_size(px(14.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("测试数据生成"),
                        )
                        .child(div().flex_1())
                        .child({
                            let row_items = vec![
                                DropdownItem::new(10usize, "10 行", db.faker_rows == 10),
                                DropdownItem::new(50usize, "50 行", db.faker_rows == 50),
                                DropdownItem::new(100usize, "100 行", db.faker_rows == 100),
                                DropdownItem::new(500usize, "500 行", db.faker_rows == 500),
                            ];
                            v3_select(
                                "fk-rows-sel",
                                format!("{} 行", db.faker_rows),
                                row_items,
                                pal,
                                cx,
                                |this, n, _, cx| {
                                    this.database.faker_rows = n;
                                    this.database.generate_faker_preview();
                                    cx.notify();
                                },
                            )
                        })
                        .child({
                            let loc_items = vec![
                                DropdownItem::new(
                                    FakerLocale::ZhCn,
                                    "中文",
                                    db.faker_locale == FakerLocale::ZhCn,
                                ),
                                DropdownItem::new(
                                    FakerLocale::EnUs,
                                    "英文",
                                    db.faker_locale == FakerLocale::EnUs,
                                ),
                            ];
                            v3_select(
                                "fk-loc-sel",
                                if db.faker_locale == FakerLocale::ZhCn { "中文" } else { "英文" },
                                loc_items,
                                pal,
                                cx,
                                |this, loc, _, cx| {
                                    this.database.faker_locale = loc;
                                    this.database.generate_faker_preview();
                                    cx.notify();
                                },
                            )
                        })
                        .child(
                            v3_btn("fk-gen", "生成", None, BtnKind::Secondary, false, pal).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.database.faker_seed =
                                        this.database.faker_seed.wrapping_add(1);
                                    this.database.generate_faker_preview();
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            v3_btn(
                                "fk-to-sql",
                                "填入编辑器",
                                Some(Icon::PencilLine),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                let sql = this.database.faker_sql_preview.clone();
                                if !sql.is_empty() {
                                    this.database.active_subtab = DbSubTab::Query;
                                    this.database
                                        .load_sql_draft(&sql, "来自测试数据生成".to_string(), window, cx);
                                    cx.notify();
                                }
                            })),
                        ),
                )
                .child(
                    div()
                        .id("db-fk-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .p(px(16.0))
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_1)
                        .overflow_scroll()
                        .child(if db.faker_sql_preview.is_empty() {
                            "-- 选择数据表后点击生成".into()
                        } else {
                            db.faker_sql_preview.clone()
                        }),
                ),
        )
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .h_full()
                .gap(px(10.0))
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .text_size(px(14.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("结果导出"),
                        )
                        .child(div().flex_1())
                        .child(fmt_seg),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(scope_note),
                        )
                        .when(db.export_preview_dirty, |el| {
                            el.child(
                                v3_btn("exp-refresh-prev", "刷新预览", Some(Icon::Sync), BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.database.refresh_export_preview();
                                        cx.notify();
                                    })),
                            )
                        }),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.0))
                                .child(v3_input_sm(
                                    &db.export_path_input,
                                    pal.bg_2,
                                    true,
                                )),
                        )
                        .child({
                            let default_dir = app.paths.data_dir.join("db");
                            let ext = match db.export_format {
                                ExportFormatChoice::Csv => "csv",
                                ExportFormatChoice::Json => "json",
                                ExportFormatChoice::Jsonl => "jsonl",
                                ExportFormatChoice::SqlInsert => "sql",
                                ExportFormatChoice::Markdown => "md",
                            };
                            let default_name = format!("export.{ext}");
                            browse_icon_btn(
                                "exp-path-browse",
                                "选择导出保存位置",
                                pal,
                            )
                            .on_click(cx.listener(move |_, _, window, cx| {
                                pick_save_file_for(
                                    default_dir.clone(),
                                    Some(default_name.clone()),
                                    window,
                                    cx,
                                    |this, path, window, cx| {
                                        this.database.export_path_input.update(cx, |i, cx| {
                                            i.set_value(path.to_string_lossy().into_owned(), window, cx);
                                        });
                                        this.database.export_overwrite_confirm_path = None;
                                        cx.notify();
                                    },
                                );
                            }))
                        })
                        .child(
                            v3_btn("exp-save", "导出当前页", Some(Icon::Download), BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.db_export_to_file(false, cx);
                                })),
                        )
                        .when(can_stream_all, |el| {
                            el.child(
                                v3_btn_state(
                                    "exp-save-all",
                                    if db.export_full_busy {
                                        "流式导出中"
                                    } else {
                                        "流式导出全部"
                                    },
                                    Some(Icon::Download),
                                    BtnKind::Primary,
                                    false,
                                    db.export_full_busy,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.db_export_full_streaming(false, cx);
                                })),
                            )
                        })
                        .child(
                            v3_btn("exp-copy", "复制", Some(Icon::Copy), BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Ok(txt) = this.database.build_export_text() {
                                        cx.write_to_clipboard(ClipboardItem::new_string(txt));
                                        this.database.status_msg = "已复制当前页导出内容".into();
                                        cx.notify();
                                    }
                                })),
                        ),
                )
                .when_some(db.export_overwrite_confirm_path.as_ref(), |el, path| {
                    el.child(
                        h_flex()
                            .flex_none()
                            .w_full()
                            .px(px(12.0))
                            .py(px(8.0))
                            .gap(px(8.0))
                            .items_center()
                            .flex_wrap()
                            .rounded(dim::RAD_ROW)
                            .bg(pal.danger_tint)
                            .border_1()
                            .border_color(pal.danger.opacity(0.35))
                            .child(icon_14(Icon::TriangleAlert, pal.danger))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_1)
                                    .child(format!("文件已存在：{path}")),
                            )
                            .child(
                                v3_btn("exp-ow-page", "覆盖导出当前页", None, BtnKind::Danger, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.db_export_to_file(true, cx);
                                    })),
                            )
                            .when(can_stream_all, |inner| {
                                inner.child(
                                    v3_btn("exp-ow-all", "覆盖并导出全部", None, BtnKind::Danger, false, pal)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.db_export_full_streaming(true, cx);
                                        })),
                                )
                            })
                            .child(
                                v3_btn("exp-ow-cancel", "取消", None, BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.database.export_overwrite_confirm_path = None;
                                        cx.notify();
                                    })),
                            ),
                    )
                })
                .child(
                    div()
                        .id("db-exp-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .p(px(16.0))
                        .rounded(dim::RAD_CARD)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_1)
                        .overflow_scroll()
                        .child(preview_text),
                ),
        )
        .into_any_element()
}

fn render_audit_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut rows = v_flex().w_full();
    if app.database.audit_entries.is_empty() {
        rows = rows.child(
            div()
                .p(px(16.0))
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child("暂无执行历史"),
        );
    } else {
        for (i, entry) in app.database.audit_entries.iter().take(50).enumerate() {
            let outcome = match &entry.outcome {
                AuditOutcome::Ok {
                    rows_returned,
                    affected_rows,
                } => format!(
                    "{rows_returned} 行 · {affected_rows} 影响 · {} ms",
                    entry.elapsed_ms
                ),
                AuditOutcome::Error { code, .. } => format!("失败 · {code}"),
                AuditOutcome::Blocked { reasons } => {
                    let r = reasons
                        .iter()
                        .map(format_safety_reason)
                        .collect::<Vec<_>>()
                        .join("；");
                    format!("已拦截 · {r}")
                }
                AuditOutcome::NeedsConfirmation { reasons } => {
                    let r = reasons
                        .iter()
                        .map(format_safety_reason)
                        .collect::<Vec<_>>()
                        .join("；");
                    format!("需确认 · {r}")
                }
            };
            let stmt = entry.statement.clone();
            let stmt_preview = entry
                .statement
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            rows = rows.child(
                h_flex()
                    .id(("aud", i))
                    .flex_none()
                    .w_full()
                    .px(px(14.0))
                    .py(px(10.0))
                    .gap(px(12.0))
                    .items_center()
                    .when(i > 0, |el| el.border_t_1().border_color(pal.line_row))
                    .child(
                        div()
                            .flex_none()
                            .w(px(120.0))
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .truncate()
                            .child(entry.connection_name.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_1)
                            .truncate()
                            .child(stmt_preview),
                    )
                    .child(
                        div()
                            .flex_none()
                            .max_w(px(220.0))
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(outcome),
                    )
                    .child(
                        v3_btn(("aud-load", i), "填入", Some(Icon::PencilLine), BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.database.active_subtab = DbSubTab::Query;
                                this.database
                                    .load_sql_draft(&stmt, "来自执行历史".to_string(), window, cx);
                                cx.notify();
                            })),
                    ),
            );
        }
    }

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(12.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .h(px(32.0))
                        .px(px(10.0))
                        .gap(px(8.0))
                        .items_center()
                        .rounded(dim::RAD_ROW)
                        .bg(pal.bg_2)
                        .border_1()
                        .border_color(pal.line)
                        .child(icon_16(Icon::Search, pal.text_3))
                        .child(bare_input_slot(&app.database.audit_search_input)),
                )
                .child(
                    v3_btn("aud-search", "刷新", None, BtnKind::Secondary, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            let q = this.database.audit_search_input.read(cx).value().to_string();
                            this.database.audit_entries = this
                                .database
                                .workbench
                                .audit()
                                .search(&q, None, 80)
                                .unwrap_or_default();
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(
            div()
                .id("db-audit-scroll")
                .flex_1()
                .min_h_0()
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .overflow_y_scrollbar()
                .child(rows),
        )
        .into_any_element()
}

fn render_ai_sql_tab(
    app: &AtelierApp,
    ai_excluded: bool,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    if ai_excluded {
        return v_flex()
            .size_full()
            .p(px(24.0))
            .child(
                h_flex()
                    .w_full()
                    .p(px(16.0))
                    .gap(px(12.0))
                    .items_start()
                    .rounded(dim::RAD_CARD)
                    .bg(pal.bg_2)
                    .border_1()
                    .border_color(pal.line)
                    .child(div().mt(px(2.0)).child(icon_16(Icon::EyeOff, pal.text_3)))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_1)
                                    .child("仅本机 · 不发给 AI"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(pal.text_2)
                                    .child("当前连接已禁止外发结构与采样数据，AI 助手不可用"),
                            ),
                    ),
            )
            .into_any_element();
    }

    let ctx_card = app.database.ai_context.as_ref().map(|ctx| {
        let ddl_chars: usize = ctx.ddl.iter().map(|(_, s)| s.len()).sum();
        let omit_note = if ctx.omitted_tables > 0 {
            format!("，另省略 {} 张", ctx.omitted_tables)
        } else {
            String::new()
        };
        let mut lines = vec![format!(
            "表结构 {} 张表（共 {} 字符{omit_note}）· 采样表 {} 张",
            ctx.ddl.len(),
            ddl_chars,
            ctx.samples.len()
        )];
        for s in &ctx.samples {
            lines.push(format!(
                "{} · {} 行 · 已遮蔽列：{}",
                s.table,
                s.rows.len(),
                if s.masked_columns.is_empty() {
                    "无".into()
                } else {
                    s.masked_columns.join(", ")
                }
            ));
        }
        let show_ddl = app.database.ai_show_ddl_preview;
        let ddl_text = if show_ddl {
            ctx.ddl
                .iter()
                .map(|(tbl, ddl)| format!("-- {tbl}\n{ddl}"))
                .collect::<Vec<_>>()
                .join("\n\n")
        } else {
            String::new()
        };
        v_flex()
            .flex_none()
            .w_full()
            .p(px(12.0))
            .gap(px(6.0))
            .rounded(dim::RAD_ROW)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line)
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child("脱敏上下文预览"),
                    )
                    .child(
                        v3_btn(
                            "ai-toggle-ddl",
                            if show_ddl { "收起 DDL 原文" } else { "查看 DDL 原文" },
                            None,
                            BtnKind::Ghost,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.database.ai_show_ddl_preview =
                                !this.database.ai_show_ddl_preview;
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_2)
                    .child(lines.join("\n")),
            )
            .when(show_ddl && !ddl_text.is_empty(), |el| {
                el.child(
                    div()
                        .id("ai-ddl-preview-scroll")
                        .w_full()
                        .max_h(px(200.0))
                        .p(px(10.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .font_family(mono_font_family())
                        .text_size(px(11.0))
                        .line_height(px(17.0))
                        .text_color(pal.text_1)
                        .overflow_scroll()
                        .child(ddl_text),
                )
            })
    });

    let answer_box = app.database.ai_answer.as_ref().map(|ans| {
        let mut blk = v_flex()
            .flex_none()
            .w_full()
            .p(px(16.0))
            .gap(px(10.0))
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line)
            .child(
                div()
                    .text_size(px(13.0))
                    .line_height(px(21.0))
                    .text_color(pal.text_1)
                    .child(ans.raw.clone()),
            );
        for (i, sql) in ans.sql_blocks.iter().enumerate() {
            let sql_cl = sql.clone();
            blk = blk.child(
                v_flex()
                    .w_full()
                    .p(px(12.0))
                    .gap(px(8.0))
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_0)
                    .child(
                        div()
                            .id(("ai-sql-blk", i))
                            .w_full()
                            .overflow_x_scroll()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(20.0))
                            .text_color(pal.text_1)
                            .child(sql.clone()),
                    )
                    .child(
                        h_flex().justify_end().child(
                            v3_btn(
                                ("ai-fill", i),
                                "填入编辑器",
                                Some(Icon::PencilLine),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.database.active_subtab = DbSubTab::Query;
                                this.database
                                    .load_sql_draft(&sql_cl, "来自 AI 助手".to_string(), window, cx);
                                cx.notify();
                            })),
                        ),
                    ),
            );
        }
        blk
    });

    div()
        .id("db-ai-scroll")
        .size_full()
        .min_h_0()
        .overflow_y_scrollbar()
        .child(
            v_flex()
                .w_full()
                .p(px(20.0))
                .gap(px(12.0))
                .child(
                    div()
                        .flex_none()
                        .w_full()
                        .h(px(96.0))
                        .child(v3_textarea(&app.database.ai_question_input, pal.bg_2, false)),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .flex_wrap()
                        .child(
                            v3_btn(
                                "ai-sample-toggle",
                                if app.database.ai_include_samples {
                                    "附带脱敏采样"
                                } else {
                                    "仅发结构"
                                },
                                Some(Icon::EyeOff),
                                if app.database.ai_include_samples {
                                    BtnKind::Active
                                } else {
                                    BtnKind::Secondary
                                },
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.database.ai_include_samples = !this.database.ai_include_samples;
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn("ai-preview-ctx", "预览上下文", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.db_ask_ai_sql(false, cx);
                                })),
                        )
                        .when_some(app.provider_for_role("sql"), |el, p| {
                            el.child(
                                div()
                                    .min_w_0()
                                    .max_w(px(260.0))
                                    .font_family(mono_font_family())
                                    .text_size(px(12.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(format!("SQL 模型：{} · {}", p.name, p.chat_model)),
                            )
                        })
                        .child(div().flex_1())
                        .child(
                            v3_btn(
                                "ai-send",
                                if app.database.is_busy() { "生成中" } else { "生成 SQL" },
                                Some(Icon::Send),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .when(app.database.is_busy(), |el| el.opacity(0.55))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.database.is_busy() {
                                    this.db_ask_ai_sql(true, cx);
                                }
                            })),
                        ),
                )
                .when_some(ctx_card, |el, c| el.child(c))
                .when_some(answer_box, |el, a| el.child(a)),
        )
        .into_any_element()
}

fn render_sessions_kv_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let db = &app.database;
    let driver = db
        .current_connection()
        .map(|c| c.config.driver_id.as_str())
        .unwrap_or("drv-sqlite");
    let is_kv_or_doc = matches!(driver, "drv-redis" | "drv-mongodb");

    // Allow Redis & MongoDB connections to switch between their primary browser and Active Sessions!
    let subview_switcher: Option<AnyElement> = is_kv_or_doc.then(|| {
        let primary_label = if driver == "drv-redis" {
            "键值浏览"
        } else {
            "文档查询"
        };
        seg_container(pal)
            .child(
                seg_item(
                    "skv-sub-primary",
                    primary_label,
                    db.sessions_kv_subview == SessionsKvSubView::Primary,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.database.sessions_kv_subview = SessionsKvSubView::Primary;
                    cx.notify();
                })),
            )
            .child(
                seg_item(
                    "skv-sub-sessions",
                    "活跃会话",
                    db.sessions_kv_subview == SessionsKvSubView::Sessions,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.database.sessions_kv_subview = SessionsKvSubView::Sessions;
                    cx.notify();
                })),
            )
            .into_any_element()
    });

    if driver == "drv-redis" && db.sessions_kv_subview == SessionsKvSubView::Primary {
        let children = db.redis_tree.children(&db.redis_prefix);
        let has_prefix = !db.redis_prefix.is_empty();
        let masking = db.effective_masking();
        let mut tree_el = v_flex().w_full().gap(px(2.0));
        if children.is_empty() {
            tree_el = tree_el.child(
                div()
                    .p(px(12.0))
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("点击扫描键浏览键值"),
            );
        }
        for (i, item) in children.into_iter().take(80).enumerate() {
            let full_prefix = item.full_prefix.clone();
            let leaf_key = item.key.clone();
            let is_dir = !item.is_leaf;
            tree_el = tree_el.child(
                sidebar_row(
                    ("rk", i),
                    Some(if is_dir { Icon::Folder } else { Icon::Key }),
                    item.segment,
                    if is_dir {
                        Some(SharedString::from(item.descendant_keys.to_string()))
                    } else {
                        None
                    },
                    false,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if is_dir {
                        this.database.redis_prefix = full_prefix.clone();
                        cx.notify();
                    } else if let Some(key) = leaf_key.clone() {
                        let conn_id = this.database.selected_conn_id.clone();
                        let wb = this.database.workbench.clone();
                        let tx = this.database.async_tx.clone();
                        let wake = this.wake_notify.clone();
                        this.database.begin_op();
                        this.database.runtime.spawn(async move {
                            let res = wb
                                .key_detail(&conn_id, &key)
                                .await
                                .map_err(|e| e.to_string());
                            let _ = tx.send(DbAsyncEvent::RedisKeyDetail {
                                conn_id,
                                result: res,
                            });
                            wake.notify_waiters();
                        });
                        cx.notify();
                    }
                })),
            );
        }

        let redis_val_display = db
            .redis_detail
            .as_ref()
            .map(|d| {
                let mut shown = d.clone();
                if masking.enabled {
                    masking.mask_kv_detail(&mut shown);
                }
                format!(
                    "{} [{}] TTL={}s{}\n\n{}",
                    shown.key,
                    shown.key_type,
                    shown.ttl_secs,
                    if masking.enabled { " · 脱敏" } else { "" },
                    shown.value_preview
                )
            })
            .unwrap_or_else(|| "点击左侧键查看内容".into());

        return v_flex()
            .size_full()
            .p(px(20.0))
            .gap(px(12.0))
            .overflow_hidden()
            .child(
                h_flex()
                    .flex_none()
                    .gap(px(8.0))
                    .items_center()
                    .flex_wrap()
                    .when_some(subview_switcher, |el, s| el.child(s))
                    .child(
                        div()
                            .flex_none()
                            .w(px(220.0))
                            .child(v3_input_sm(
                                &db.redis_pattern_input,
                                pal.bg_2,
                                true,
                            )),
                    )
                    .child(
                        v3_btn("redis-scan", "扫描键", Some(Icon::Search), BtnKind::Primary, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                let Some(entry) = this.database.current_connection().cloned() else {
                                    return;
                                };
                                let conn_id = entry.config.id.clone();
                                let cfg = entry.config;
                                let pat_raw = this
                                    .database
                                    .redis_pattern_input
                                    .read(cx)
                                    .value()
                                    .trim()
                                    .to_owned();
                                let pat = if pat_raw.is_empty() {
                                    "*".into()
                                } else {
                                    pat_raw
                                };
                                let pattern_changed = pat != this.database.redis_last_pattern;
                                let cursor = if pattern_changed {
                                    0
                                } else {
                                    this.database.redis_next_cursor
                                };
                                let hub = this.database.workbench.hub().clone();
                                let tx = this.database.async_tx.clone();
                                let wake = this.wake_notify.clone();
                                this.database.begin_op();
                                this.database.runtime.spawn(async move {
                                    match hub.scan_keys(&cfg, &pat, cursor, 100).await {
                                        Ok((next_cursor, keys)) => {
                                            let _ = tx.send(DbAsyncEvent::RedisScanned {
                                                conn_id,
                                                pattern: pat,
                                                reset: pattern_changed,
                                                keys,
                                                next_cursor,
                                                error: None,
                                            });
                                        }
                                        Err(e) => {
                                            let _ = tx.send(DbAsyncEvent::RedisScanned {
                                                conn_id,
                                                pattern: pat,
                                                reset: false,
                                                keys: Vec::new(),
                                                next_cursor: 0,
                                                error: Some(e.to_string()),
                                            });
                                        }
                                    }
                                    wake.notify_waiters();
                                });
                                cx.notify();
                            })),
                    )
                    .when(has_prefix, |el| {
                        el.child(
                            v3_btn(
                                "redis-up",
                                "上级",
                                Some(Icon::ChevronLeft),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                let parent = this
                                    .database
                                    .redis_prefix
                                    .rsplit_once(':')
                                    .map(|(p, _)| p.to_string())
                                    .unwrap_or_default();
                                this.database.redis_prefix = parent;
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn("redis-root", "根目录", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.database.redis_prefix.clear();
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.text_3)
                                .child(format!("{}:*", db.redis_prefix)),
                        )
                    }),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .gap(px(16.0))
                    .overflow_hidden()
                    .child(
                        div()
                            .id("db-redis-tree-scroll")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .p(px(8.0))
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_2)
                            .border_1()
                            .border_color(pal.line)
                            .overflow_y_scrollbar()
                            .child(tree_el),
                    )
                    .child(
                        div()
                            .id("db-redis-val-scroll")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .p(px(16.0))
                            .rounded(dim::RAD_CARD)
                            .bg(pal.bg_0)
                            .border_1()
                            .border_color(pal.line)
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(20.0))
                            .text_color(pal.text_1)
                            .overflow_scroll()
                            .child(redis_val_display),
                    ),
            )
            .into_any_element();
    }

    if driver == "drv-mongodb" && db.sessions_kv_subview == SessionsKvSubView::Primary {
        let masking = db.effective_masking();
        let mongo_preview = db.mongo_result.as_ref().map(|page| {
            let mut p = page.clone();
            if masking.enabled {
                masking.mask_page(&mut p);
            }
            let mut lines = Vec::new();
            for (ri, row) in p.rows.iter().take(50).enumerate() {
                let row_str = row
                    .iter()
                    .map(|v| v.to_display_string())
                    .collect::<Vec<_>>()
                    .join("  ");
                lines.push(format!("#{}  {row_str}", ri + 1));
            }
            if lines.is_empty() {
                "0 条匹配文档".to_string()
            } else {
                lines.join("\n\n")
            }
        });

        return v_flex()
            .size_full()
            .p(px(20.0))
            .gap(px(12.0))
            .overflow_hidden()
            .child(
                h_flex()
                    .flex_none()
                    .gap(px(8.0))
                    .items_center()
                    .flex_wrap()
                    .when_some(subview_switcher, |el, s| el.child(s))
                    .child(
                        div()
                            .flex_none()
                            .w(px(200.0))
                            .child(v3_input_sm(
                                &db.mongo_collection_input,
                                pal.bg_2,
                                true,
                            )),
                    )
                    .child(
                        v3_btn(
                            "mongo-find",
                            if db.is_busy() { "查询中" } else { "运行查询" },
                            Some(Icon::Play),
                            BtnKind::Primary,
                            false,
                            pal,
                        )
                        .when(db.is_busy(), |b| b.opacity(0.55))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.database.is_busy() {
                                return;
                            }
                            let conn_id = this.database.selected_conn_id.clone();
                            let col = this
                                .database
                                .mongo_collection_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            let q = this
                                .database
                                .mongo_query_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_owned();
                            if col.is_empty() {
                                this.database.mongo_error = Some("请填写集合名称".into());
                                cx.notify();
                                return;
                            }
                            if q.starts_with('[') && mod_db::doc_tools::contains_write_stage(&q) {
                                let msg = "已拦截：聚合预览不允许包含 $out / $merge 写入阶段".to_string();
                                this.database.mongo_error = Some(msg.clone());
                                this.database.status_msg = msg;
                                cx.notify();
                                return;
                            }
                            this.database.mongo_error = None;
                            let wb = this.database.workbench.clone();
                            let tx = this.database.async_tx.clone();
                            let wake = this.wake_notify.clone();
                            this.database.begin_op();
                            this.database.runtime.spawn(async move {
                                let res = if q.starts_with('[') {
                                    wb.aggregate(&conn_id, &col, &q).await
                                } else {
                                    wb.find_documents(&conn_id, &col, &q, 50).await
                                }
                                .map_err(|e| e.to_string());
                                let _ = tx.send(DbAsyncEvent::MongoResult {
                                    conn_id,
                                    result: res,
                                });
                                wake.notify_waiters();
                            });
                            cx.notify();
                        })),
                    )
                    .when(db.mongo_result.is_some(), |el| {
                        el.child(
                            v3_btn("mongo-open-grid", "在表格中查看", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.database.active_subtab = DbSubTab::Query;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .when_some(db.mongo_error.as_ref(), |el, err| {
                el.child(
                    h_flex()
                        .flex_none()
                        .w_full()
                        .px(px(12.0))
                        .py(px(8.0))
                        .gap(px(8.0))
                        .items_center()
                        .rounded(dim::RAD_ROW)
                        .bg(pal.danger_tint)
                        .border_1()
                        .border_color(pal.danger.opacity(0.35))
                        .child(icon_14(Icon::CircleAlert, pal.danger))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .text_color(pal.danger)
                                .child(err.clone()),
                        ),
                )
            })
            .child(
                div()
                    .flex_none()
                    .h(px(140.0))
                    .w_full()
                    .child(v3_textarea(&db.mongo_query_input, pal.bg_2, true)),
            )
            .child(
                div()
                    .id("db-mongo-res-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .p(px(14.0))
                    .rounded(dim::RAD_CARD)
                    .bg(pal.bg_0)
                    .border_1()
                    .border_color(pal.line)
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(19.0))
                    .text_color(pal.text_1)
                    .overflow_scroll()
                    .child(mongo_preview.unwrap_or_else(|| "运行过滤条件或聚合管道后在此查看文档结果".into())),
            )
            .into_any_element();
    }

    // Active sessions & lock-blocking monitor (works for SQL engines AND Redis/Mongo when selected!)
    let read_only_locked = db.is_effective_read_only();
    let cur_conn = db.current_connection();
    let cur_conn_name = cur_conn
        .map(|c| c.config.name.clone())
        .unwrap_or_else(|| "当前连接".into());
    let cur_conn_env = cur_conn.map(|c| c.config.env.as_str()).unwrap_or("dev");

    let pending_kill_bar = db
        .pending_kill_session
        .as_ref()
        .filter(|(cid, _, _)| cid == &db.selected_conn_id)
        .map(|(_, sid, qprev)| {
            let sid_confirm = sid.clone();
            h_flex()
                .flex_none()
                .w_full()
                .px(px(14.0))
                .py(px(10.0))
                .gap(px(10.0))
                .items_center()
                .flex_wrap()
                .rounded(dim::RAD_ROW)
                .bg(pal.danger_tint)
                .border_1()
                .border_color(pal.danger.opacity(0.35))
                .child(icon_16(Icon::TriangleAlert, pal.danger))
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(format!("确认终止会话 #{sid}（{cur_conn_name}）")),
                )
                .when_some(env_badge(cur_conn_env, pal), |el, b| el.child(b))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_2)
                        .child(qprev.clone()),
                )
                .child(
                    v3_btn("kill-sess-cancel", "取消", None, BtnKind::Secondary, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.database.pending_kill_session = None;
                            cx.notify();
                        })),
                )
                .child(
                    v3_btn(
                        "kill-sess-confirm",
                        "确认终止",
                        None,
                        BtnKind::Danger,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.db_kill_session(sid_confirm.clone(), true, cx);
                    })),
                )
        });

    let mut rows = v_flex().w_full();
    if db.sessions.is_empty() {
        rows = rows.child(
            div()
                .p(px(16.0))
                .text_size(px(13.0))
                .text_color(pal.text_3)
                .child("点击刷新查看活跃会话与锁等待"),
        );
    } else {
        for (i, s) in db.sessions.iter().enumerate() {
            let sid = s.id.clone();
            let qprev = s.query_preview.clone();
            let is_pending = db
                .pending_kill_session
                .as_ref()
                .is_some_and(|(cid, psid, _)| cid == &db.selected_conn_id && psid == &s.id);
            rows = rows.child(
                h_flex()
                    .id(("sess", i))
                    .flex_none()
                    .w_full()
                    .px(px(14.0))
                    .py(px(10.0))
                    .gap(px(12.0))
                    .items_center()
                    .when(i > 0, |el| el.border_t_1().border_color(pal.line_row))
                    .child(
                        div()
                            .flex_none()
                            .w(px(72.0))
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_1)
                            .child(s.id.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(100.0))
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .truncate()
                            .child(s.user.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .truncate()
                            .child(s.query_preview.clone()),
                    )
                    .when_some(s.blocked_by.as_ref(), |el, blk| {
                        el.child(
                            div()
                                .flex_none()
                                .text_size(px(12.0))
                                .text_color(pal.danger)
                                .child(format!("阻塞于 {blk}")),
                        )
                    })
                    .child(
                        v3_btn(
                            ("kill-sess", i),
                            if read_only_locked {
                                "只读锁定"
                            } else if is_pending {
                                "待确认"
                            } else {
                                "终止"
                            },
                            None,
                            if read_only_locked {
                                BtnKind::Ghost
                            } else {
                                BtnKind::Danger
                            },
                            false,
                            pal,
                        )
                        .when(read_only_locked, |b| b.opacity(0.45))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.database.is_effective_read_only() {
                                this.database.status_msg = "只读模式已锁定，禁止终止会话".into();
                                cx.notify();
                                return;
                            }
                            let cid = this.database.selected_conn_id.clone();
                            this.database.pending_kill_session =
                                Some((cid, sid.clone(), qprev.clone()));
                            cx.notify();
                        })),
                    ),
            );
        }
    }

    v_flex()
        .size_full()
        .p(px(20.0))
        .gap(px(12.0))
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .when_some(subview_switcher, |el, s| el.child(s))
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("活跃会话"),
                )
                .when(read_only_locked, |el| {
                    el.child(
                        h_flex()
                            .gap(px(4.0))
                            .items_center()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(icon_12(Icon::Lock, pal.text_3))
                            .child("只读已锁定"),
                    )
                })
                .child(div().flex_1())
                .child(
                    v3_btn("sess-refresh", "刷新", Some(Icon::Sync), BtnKind::Secondary, false, pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let Some(entry) = this.database.current_connection().cloned() else {
                                return;
                            };
                            let conn_id = entry.config.id.clone();
                            let cfg = entry.config;
                            let hub = this.database.workbench.hub().clone();
                            let tx = this.database.async_tx.clone();
                            let wake = this.wake_notify.clone();
                            this.database.begin_op();
                            this.database.runtime.spawn(async move {
                                let res = hub.sessions(&cfg).await.map_err(|e| e.to_string());
                                let _ = tx.send(DbAsyncEvent::SessionsLoaded {
                                    conn_id,
                                    result: res,
                                });
                                wake.notify_waiters();
                            });
                            cx.notify();
                        })),
                ),
        )
        .when_some(pending_kill_bar, |el, b| el.child(b))
        .child(
            div()
                .id("db-sess-scroll")
                .flex_1()
                .min_h_0()
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line)
                .overflow_y_scrollbar()
                .child(rows),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn filter_builder_generates_safe_quoted_sql() {
        let c1 = format_filter_clause(Dialect::Sqlite, "status", FilterOp::Eq, "paid");
        let c2 = format_filter_clause(Dialect::Sqlite, "total_cents", FilterOp::Gt, "5000");
        let c3 = format_filter_clause(Dialect::Sqlite, "email", FilterOp::Like, "alice");
        let c4 = format_filter_clause(Dialect::Sqlite, "deleted_at", FilterOp::IsNull, "");
        let sql = build_filter_select_sql(Dialect::Sqlite, "orders", &[c1, c2, c3, c4], 100);
        assert_eq!(
            sql,
            r#"SELECT * FROM "orders" WHERE "status" = 'paid' AND "total_cents" > 5000 AND "email" LIKE '%alice%' AND "deleted_at" IS NULL LIMIT 100;"#
        );
    }

    #[::core::prelude::v1::test]
    fn format_sql_pretty_formats_clauses_and_preserves_strings_and_comments() {
        let raw = "select c.id, c.name, count(*) as cnt from customers c left join orders o on c.id = o.customer_id where c.status = 'select a from b where 1=1' and o.total >= 100 and o.age between 18 and 30 group by c.id, c.name order by cnt desc limit 10;";
        let formatted = format_sql_pretty(raw);
        let expected = concat!(
            "SELECT c.id, c.name, COUNT(*) AS cnt\n",
            "FROM customers c\n",
            "LEFT JOIN orders o\n",
            "  ON c.id = o.customer_id\n",
            "WHERE c.status = 'select a from b where 1=1'\n",
            "  AND o.total >= 100\n",
            "  AND o.age BETWEEN 18 AND 30\n",
            "GROUP BY c.id, c.name\n",
            "ORDER BY cnt DESC\n",
            "LIMIT 10;"
        );
        assert_eq!(formatted, expected);
        // Formatting must be idempotent
        assert_eq!(format_sql_pretty(&formatted), expected);

        // Comments and Postgres casts/operators must remain intact
        let with_comments = "-- keep from where untouched\nselect /* select from */ a::text, b != 1 from items where price > -5;";
        let fmt_comments = format_sql_pretty(with_comments);
        assert!(fmt_comments.contains("-- keep from where untouched"));
        assert!(fmt_comments.contains("/* select from */"));
        assert!(fmt_comments.contains("a::text"));
        assert!(fmt_comments.contains("b != 1"));
        assert!(fmt_comments.contains("-5;"));
    }

    #[::core::prelude::v1::test]
    fn schema_completion_matches_tables_columns_and_applies_cleanly() {
        let make_col = |name: &str, ty: &str| ColumnDef {
            name: name.into(),
            data_type: ty.into(),
            nullable: true,
            primary_key: name == "id",
            default_expr: None,
            comment: None,
        };
        let tables = vec![
            TableSchema {
                database: "main".into(),
                name: "customers".into(),
                engine: None,
                row_estimate: None,
                comment: None,
                columns: vec![
                    make_col("id", "INTEGER"),
                    make_col("email", "TEXT"),
                    make_col("full_name", "TEXT"),
                    make_col("status", "TEXT"),
                ],
                indexes: vec![],
                foreign_keys: vec![],
            },
            TableSchema {
                database: "main".into(),
                name: "orders".into(),
                engine: None,
                row_estimate: None,
                comment: None,
                columns: vec![
                    make_col("id", "INTEGER"),
                    make_col("customer_id", "INTEGER"),
                    make_col("total_cents", "INTEGER"),
                    make_col("order_note", "TEXT"),
                ],
                indexes: vec![],
                foreign_keys: vec![],
            },
        ];

        // 1. Table prefix match
        let c1 = match_schema_completions("SELECT * FROM cu", &tables, 6);
        assert!(!c1.is_empty());
        assert_eq!(c1[0].label, "customers");
        assert!(c1[0].is_table);
        assert_eq!(
            apply_sql_completion("SELECT * FROM cu", &c1[0].label),
            "SELECT * FROM customers"
        );

        // 2. Qualified `table.col` prefix match
        let c2 = match_schema_completions("SELECT customers.em", &tables, 6);
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].label, "customers.email");
        assert!(!c2[0].is_table);
        assert_eq!(
            apply_sql_completion("SELECT customers.em", &c2[0].label),
            "SELECT customers.email"
        );

        // 3. Trailing dot lists columns of the table
        let c3 = match_schema_completions("SELECT orders.", &tables, 6);
        assert_eq!(c3.len(), 4);
        assert!(c3.iter().any(|x| x.label == "orders.total_cents"));

        // 4. Alias resolution (`FROM orders o WHERE o.tot`)
        let c4 = match_schema_completions("SELECT * FROM orders o WHERE o.tot", &tables, 6);
        assert_eq!(c4.len(), 1);
        assert_eq!(c4[0].label, "o.total_cents");
        assert_eq!(
            apply_sql_completion("SELECT * FROM orders o WHERE o.tot", &c4[0].label),
            "SELECT * FROM orders o WHERE o.total_cents"
        );

        // 5. Respects top-N limit
        let c5 = match_schema_completions("SELECT ", &tables, 2);
        assert!(c5.len() <= 2);
    }

    #[::core::prelude::v1::test]
    fn build_explain_sql_wraps_dialect_and_avoids_double_prefix() {
        assert_eq!(
            build_explain_sql(Dialect::Sqlite, "SELECT * FROM customers;").unwrap(),
            "EXPLAIN QUERY PLAN SELECT * FROM customers"
        );
        assert_eq!(
            build_explain_sql(Dialect::Postgres, "SELECT 1; SELECT 2;").unwrap(),
            "EXPLAIN SELECT 1"
        );
        assert_eq!(
            build_explain_sql(Dialect::MySql, "EXPLAIN SELECT 1;").unwrap(),
            "EXPLAIN SELECT 1"
        );
        assert!(build_explain_sql(Dialect::Sqlite, "   ").is_err());
    }

    #[::core::prelude::v1::test]
    fn vault_secret_source_and_ai_exclude_enforced_in_workbench() {
        let root = std::env::temp_dir().join(format!(
            "atelier-db-ui-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut vm = VaultManager::new(root.join("vault.enc"), std::time::Duration::from_secs(300));
        vm.initialize_with_passphrase("master-test-pass").unwrap();
        let db_sec = vm
            .put_secret(
                None,
                "pg-pass",
                SecretScope::Db,
                SecretValue::new("secret-db-pw"),
            )
            .unwrap();
        let vault = Arc::new(Mutex::new(vm));

        let hub = Arc::new(DriverHub::new(
            DriverHubConfig {
                include_exe_dir: false,
                ..DriverHubConfig::default()
            },
            Arc::new(VaultSecretSource::new(vault)),
        ));
        let wb = DbWorkbench::open(&root, hub).unwrap();

        // Plaintext password must be rejected
        let mut bad_cfg = ConnectionConfig {
            id: "bad_pg".into(),
            name: "Bad PG".into(),
            driver_id: "drv-postgres".into(),
            env: "prod".into(),
            project_id: None,
            params: BTreeMap::from([
                ("host".into(), "127.0.0.1".into()),
                ("password".into(), "plain".into()),
            ]),
            ssh_tunnel_host_id: None,
            read_only: false,
            ai_exclude: false,
        };
        assert!(wb.upsert_connection(DbConnectionEntry::new(bad_cfg.clone())).is_err());

        // Vault secret reference succeeds & ai_exclude blocks AI context
        bad_cfg.params.remove("password");
        bad_cfg.params.insert("password_secret_id".into(), db_sec.id);
        bad_cfg.ai_exclude = true;
        wb.upsert_connection(DbConnectionEntry::new(bad_cfg)).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(wb.ai_sql_context("bad_pg", "count users", &[], &AiSqlOptions::default()))
            .unwrap_err();
        assert!(matches!(err, mod_db::ai_sql::AiSqlError::ExcludedByPrivacy { .. }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[::core::prelude::v1::test]
    fn desktop_db_workbench_e2e_with_real_drv_sqlite() {
        // Locate prebuilt `drv-sqlite` next to the test binary (target/debug/drv-sqlite).
        let hub_cfg = DriverHubConfig {
            include_exe_dir: true,
            ..DriverHubConfig::default()
        };
        let root = std::env::temp_dir().join(format!(
            "atelier-db-e2e-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut vm = VaultManager::new(root.join("vault.enc"), std::time::Duration::from_secs(300));
        vm.initialize_with_passphrase("master-e2e-pass").unwrap();
        let vault = Arc::new(Mutex::new(vm));

        let hub = Arc::new(DriverHub::new(hub_cfg, Arc::new(VaultSecretSource::new(vault))));
        if hub.locate("drv-sqlite").is_err() {
            // Skip gracefully when `drv-sqlite` binary has not been built yet in isolated crate tests.
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let wb = DbWorkbench::open(&root, hub).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // 1. Starter Demo SQLite auto-seeds and introspects 5 tables
            let snap = wb.schema(DEMO_CONNECTION_ID, true).await.unwrap();
            assert!(snap.tables.len() >= 5, "expected demo tables, got {}", snap.tables.len());

            // 2. Find in DB works across cached tables/columns
            let hits = wb.find_in_db("customer", 20);
            assert!(!hits.is_empty());

            // 3. Query + Demo Masking + Row Inspector + Exporter
            wb.set_demo_masking(DEMO_CONNECTION_ID, true);
            let run = wb
                .run_script(
                    DEMO_CONNECTION_ID,
                    "SELECT * FROM customers LIMIT 5;",
                    RunOptions::default(),
                )
                .await
                .unwrap();
            assert!(run.succeeded());
            let StatementOutcome::Rows(page) = &run.runs[0].outcome else {
                panic!("expected rows");
            };
            assert!(!page.rows.is_empty());

            let cust_schema = snap
                .tables
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case("customers"))
                .unwrap();
            let fields = wb.inspect_row(
                DEMO_CONNECTION_ID,
                &page.columns,
                &page.rows[0],
                Some(cust_schema),
            );
            assert!(fields.iter().any(|f| f.masked), "expected sensitive column masked in demo mode");

            // 4. Entity codegen & ER graph & Faker & Export
            let rust_code = generate_entity(
                cust_schema,
                Dialect::Sqlite,
                CodegenTarget::RustSerde,
                &CodegenOptions::default(),
            );
            assert!(rust_code.contains("struct Customer"));
            let er = build_er_graph(&snap.tables, None, 2);
            assert!(!er.nodes.is_empty() && !er.edges.is_empty());

            let (fcols, frows) = generate_rows(
                &FakerSpec {
                    table: cust_schema,
                    rows: 3,
                    seed: 42,
                    locale: FakerLocale::ZhCn,
                    fk_pools: BTreeMap::new(),
                    skip_auto_pk: true,
                },
                Dialect::Sqlite,
            );
            assert_eq!(frows.len(), 3);
            assert!(!copy_as_insert(Dialect::Sqlite, "customers", &fcols, &frows).is_empty());

            // 5. Read-only lock blocks writes & writes audit history
            wb.set_read_only_lock(DEMO_CONNECTION_ID, true);
            let blocked = wb
                .run_script(
                    DEMO_CONNECTION_ID,
                    "DELETE FROM customers WHERE id = 1;",
                    RunOptions::default(),
                )
                .await
                .unwrap();
            assert!(matches!(blocked.runs[0].outcome, StatementOutcome::Blocked(_)));
            assert!(!wb.audit().search("customers", None, 20).unwrap().is_empty());

            wb.hub().shutdown_all().await;
        });

        let _ = std::fs::remove_dir_all(&root);
    }

    #[::core::prelude::v1::test]
    fn filter_clause_quotes_non_finite_floats_and_multi_schema_sorted_sql() {
        assert_eq!(
            format_filter_clause(Dialect::Postgres, "score", FilterOp::Eq, "NaN"),
            r#""score" = 'NaN'"#
        );
        assert_eq!(
            format_filter_clause(Dialect::Postgres, "score", FilterOp::Gt, "inf"),
            r#""score" > 'inf'"#
        );
        assert_eq!(
            format_filter_clause(Dialect::Postgres, "score", FilterOp::Lt, "-inf"),
            r#""score" < '-inf'"#
        );
        assert_eq!(
            format_filter_clause(Dialect::Postgres, "score", FilterOp::Gt, "3.14"),
            r#""score" > 3.14"#
        );

        let sql = build_filter_select_sql_sorted(
            Dialect::Postgres,
            "analytics.events",
            &[r#""status" = 'ok'"#.into()],
            Some("created_at"),
            true,
            100,
        );
        assert_eq!(
            sql,
            r#"SELECT * FROM "analytics"."events" WHERE "status" = 'ok' ORDER BY "created_at" DESC LIMIT 100;"#
        );
    }

    #[::core::prelude::v1::test]
    fn sql_completion_at_cursor_preserves_trailing_sql() {
        let sql = "SELECT * FROM cu WHERE id = 1;";
        let cursor = "SELECT * FROM cu".len();
        let (updated, new_cursor) = apply_sql_completion_at_cursor(sql, cursor, "customers");
        assert_eq!(updated, "SELECT * FROM customers WHERE id = 1;");
        assert_eq!(new_cursor, "SELECT * FROM customers".len());
    }

    #[::core::prelude::v1::test]
    fn typed_cell_value_validates_types_and_not_null() {
        let int_col = ColumnDef {
            name: "age".into(),
            data_type: "INTEGER".into(),
            nullable: false,
            primary_key: false,
            default_expr: None,
            comment: None,
        };
        assert_eq!(
            parse_typed_cell_value("42", Some(&int_col), &DbValue::Int64(10)).unwrap(),
            DbValue::Int64(42)
        );
        assert!(parse_typed_cell_value("abc", Some(&int_col), &DbValue::Int64(10)).is_err());
        assert!(parse_typed_cell_value("NULL", Some(&int_col), &DbValue::Int64(10)).is_err());

        let float_col = ColumnDef {
            name: "ratio".into(),
            data_type: "DOUBLE PRECISION".into(),
            nullable: true,
            primary_key: false,
            default_expr: None,
            comment: None,
        };
        assert!(parse_typed_cell_value("NaN", Some(&float_col), &DbValue::Float64(1.0)).is_err());
        assert_eq!(
            parse_typed_cell_value("NULL", Some(&float_col), &DbValue::Float64(1.0)).unwrap(),
            DbValue::Null
        );
    }

    #[::core::prelude::v1::test]
    fn url_host_port_round_trip_for_clickhouse_and_mongo() {
        let (h, p) = split_url_host_port("http://10.0.0.8:9000/default", "8123");
        assert_eq!(h, "http://10.0.0.8/default");
        assert_eq!(p, "9000");
        assert_eq!(
            apply_port_to_url(&h, "http", "8124", "8123"),
            "http://10.0.0.8:8124/default"
        );

        let (mh, mp) = split_url_host_port("mongodb://127.0.0.1:27018/app", "27017");
        assert_eq!(mh, "mongodb://127.0.0.1/app");
        assert_eq!(mp, "27018");
        assert_eq!(
            apply_port_to_url(&mh, "mongodb", "27019", "27017"),
            "mongodb://127.0.0.1:27019/app"
        );
    }

    #[::core::prelude::v1::test]
    fn in_memory_sort_and_keyword_completions_and_col_widths() {
        use std::cmp::Ordering;

        // Null sorts last; numbers compare numerically; strings case-insensitively.
        assert_eq!(compare_db_values(&DbValue::Int64(2), &DbValue::Int64(10)), Ordering::Less);
        assert_eq!(compare_db_values(&DbValue::Null, &DbValue::Int64(1)), Ordering::Greater);
        assert_eq!(compare_db_values(&DbValue::Int64(1), &DbValue::Null), Ordering::Less);
        assert_eq!(
            compare_db_values(&DbValue::Text("alpha".into()), &DbValue::Text("Beta".into())),
            Ordering::Less
        );

        // SQL keyword completion works even when no schema is cached yet.
        let kw_hits = match_schema_completions("SEL", &[], 6);
        assert!(kw_hits.iter().any(|it| it.label == "SELECT"));
        let ord_hits = match_schema_completions("SELECT * FROM t ORD", &[], 6);
        assert!(ord_hits.iter().any(|it| it.label == "ORDER BY"));

        // Smart default column widths stay within comfortable readable bounds.
        assert!(default_db_col_width("id", true) < default_db_col_width("created_at", false));
        assert!(default_db_col_width("email", false) >= 180.0);
    }
}
