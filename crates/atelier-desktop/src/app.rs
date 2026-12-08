use crate::icons::{Icon, icon_14, icon_14_hover, icon_16, icon_18};
use crate::theme::{AtelierPalette, apply_atelier_theme, dim, format_thousands, mono_font_family, palette};
use crate::ui::{self, icon_btn_tip, kbd, prod_tick, status_bar, status_dot};
use crate::views;
use atelier_host_core::{
    AppPaths, HostConfig, HostEngine, HostMetricsSnapshot, TaskCenter, TaskStatus, project_matches,
};
use atelier_modman::{
    InstalledModuleRecord, ModuleManager, RegistryManifest, builtin_preview_registry,
};
use atelier_protocol::EnvironmentLevel;
use atelier_vault::{SecretMetadata, SecretScope, SecretValue, VaultManager};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::menu::PopupMenuItem;
use gpui_component::notification::{Notification, NotificationType};
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::{WindowExt as _, h_flex, v_flex};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

actions!(
    atelier,
    [
        ToggleCommandPalette,
        ToggleSidebar,
        ToggleSplit,
        OpenSettings,
        CloseActiveTab,
        NextTab,
        PrevTab,
        SaveDocument,
        KnowledgeFindInDoc,
        KnowledgeToggleBold,
        SshComposeSend,
        SshCanvasTab,
        SshCanvasShiftTab,
        SshHistoryPrev,
        SshHistoryNext,
        SshSearch,
        DbRunSql,
        DbCompletionNext,
        DbCompletionPrev,
        DbCompletionApply,
        DbCompletionDismiss,
        DevToolRun,
        RdpCanvasTab,
        RdpCanvasShiftTab,
        PaletteMoveUp,
        PaletteMoveDown,
        CloseOverlay
    ]
);

/// Interactive drag-to-resize target across the desktop shell and modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeTarget {
    Sidebar,
    SplitWorkspace,
    KnowledgeSplitPreview,
    SshDualPane,
    DbSqlEditor,
    DbRowInspector,
    DbGridColumn(usize),
    DevToolsSplit,
}

#[derive(Debug, Clone, Copy)]
pub struct ActiveResizeDrag {
    pub target: ResizeTarget,
    pub start_x: f32,
    pub start_y: f32,
    pub start_value: f32,
    pub container_span: f32,
}

/// Real MRU recent activity target shown on Launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecentActivityTarget {
    KnowledgeDoc(String),
    SshHost(String),
    DbConn(String),
    RdpHost(String),
}

#[derive(Debug, Clone)]
pub struct RecentActivityItem {
    pub key: String,
    pub icon: Icon,
    pub title: String,
    pub meta: String,
    pub env: Option<String>,
    pub target: RecentActivityTarget,
}

#[derive(Debug, Clone)]
pub enum PaletteEntryTarget {
    Preset(String),
    SwitchProject(Option<String>),
    KnowledgeDoc(String),
    SshCommand { title: String, rendered: String },
    SshHost(String),
    RdpHost(String),
    DbConn(String),
    DbTable { conn_id: String, table_name: String },
    AppAction(&'static str),
}

#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub group: &'static str,
    pub id: SharedString,
    pub icon: Icon,
    pub title: String,
    pub meta: String,
    pub env: Option<String>,
    pub target: PaletteEntryTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainSection {
    Launcher,
    Split,
    KnowledgeSlot,
    SshSlot,
    Database,
    Rdp,
    DevTools,
    ModuleStore,
    Settings,
}

/// Which module list is displayed in the unified 248px sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarModule {
    Knowledge,
    Ssh,
    Database,
    Rdp,
}

impl SidebarModule {
    pub const NAV_ITEMS: &'static [(Self, Icon, &'static str)] = &[
        (Self::Knowledge, Icon::BookOpen, "知识库"),
        (Self::Ssh, Icon::Terminal, "终端"),
        (Self::Database, Icon::Database, "数据库"),
        (Self::Rdp, Icon::Monitor, "远程桌面"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Projects,
    Vault,
    RemoteAi,
    Mcp,
    Network,
    Sync,
    Modules,
    Diagnostics,
}

impl SettingsTab {
    pub const ALL: &'static [(Self, Icon, &'static str)] = &[
        (Self::General, Icon::Settings, "通用"),
        (Self::Projects, Icon::Folder, "项目"),
        (Self::Vault, Icon::KeyRound, "保险库"),
        (Self::RemoteAi, Icon::MessageSquare, "AI 服务"),
        (Self::Mcp, Icon::Plug, "本地 MCP"),
        (Self::Network, Icon::Globe, "网络"),
        (Self::Sync, Icon::Sync, "同步与备份"),
        (Self::Modules, Icon::Package, "模块"),
        (Self::Diagnostics, Icon::Activity, "诊断"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DevToolKind {
    Json,
    Timestamp,
    Jwt,
    Base64,
    Uuid,
    Cron,
    Url,
    Regex,
    Http,
}

impl DevToolKind {
    pub const ALL: &'static [(Self, Icon, &'static str)] = &[
        (Self::Json, Icon::Braces, "JSON"),
        (Self::Timestamp, Icon::Clock, "时间戳"),
        (Self::Jwt, Icon::KeyRound, "JWT"),
        (Self::Base64, Icon::Hash, "Base64"),
        (Self::Uuid, Icon::Hash, "UUID"),
        (Self::Cron, Icon::History, "Cron"),
        (Self::Url, Icon::Link, "URL"),
        (Self::Regex, Icon::Search, "正则"),
        (Self::Http, Icon::Globe, "HTTP"),
    ];
}

pub struct AtelierApp {
    pub engine: HostEngine,
    pub wake_notify: Arc<Notify>,
    pub paths: AppPaths,
    pub config: HostConfig,
    pub tasks: TaskCenter,

    // Core platform managers
    pub vault: Arc<Mutex<VaultManager>>,
    pub vault_locked: bool,
    pub vault_secrets: Vec<SecretMetadata>,
    pub vault_status_msg: String,

    pub registry: RegistryManifest,
    pub installed_modules: Vec<InstalledModuleRecord>,
    pub store_status_msg: String,

    // Navigation, tabs, sidebar & overlays (v3 shell)
    pub focus_handle: FocusHandle,
    pub active_section: MainSection,
    pub last_non_split_section: MainSection,
    pub sidebar_module: SidebarModule,
    pub sidebar_collapsed: bool,
    pub user_sidebar_collapsed: bool,
    pub sidebar_width: f32,
    pub knowledge_preview_ratio: f32,
    pub ssh_dual_ratio: f32,
    pub devtools_split_ratio: f32,
    pub db_editor_height: f32,
    pub db_inspector_width: f32,
    pub db_col_widths: std::collections::HashMap<usize, f32>,
    pub active_resize: Option<ActiveResizeDrag>,
    pub open_tabs: Vec<MainSection>,
    pub project_menu_open: bool,
    pub active_settings_tab: SettingsTab,
    pub active_project_id: Option<String>,
    pub palette_open: bool,
    pub palette_entries: Vec<PaletteEntry>,
    pub palette_selected_idx: usize,
    pub palette_scroll: ScrollHandle,
    pub recent_items: Vec<RecentActivityItem>,

    // Launcher / Palette search state
    pub search_input: Entity<InputState>,
    pub search_query: String,
    pub status_banner: String,
    pub status_banner_at: Option<Instant>,

    // Dev Micro-Tools state
    pub active_devtool: DevToolKind,
    pub devtool_input: Entity<InputState>,
    pub devtool_output: String,

    // Vault UI inputs
    pub vault_pass_input: Entity<InputState>,
    pub secret_label_input: Entity<InputState>,
    pub secret_val_input: Entity<InputState>,
    pub secret_scope_selected: SecretScope,
    pub vault_search_input: Entity<InputState>,
    pub vault_scope_filter: Option<SecretScope>,
    pub rotating_secret_id: Option<String>,
    pub rotating_secret_val_input: Entity<InputState>,
    pub vault_keyring_enabled: bool,
    pub confirm_delete_secret_id: Option<String>,
    pub vault_copied_secret_id: Option<(String, Instant)>,

    // Network settings & route tester inputs
    pub proxy_input: Entity<InputState>,
    pub no_proxy_rules_input: Entity<InputState>,
    pub custom_ca_input: Entity<InputState>,
    pub no_proxy_test_input: Entity<InputState>,
    pub no_proxy_test_result: String,
    pub network_status_msg: String,
    pub network_status_is_err: bool,
    pub confirm_hibernate_sidecar: bool,

    // Module Store mirror input
    pub mirror_input: Entity<InputState>,

    // Formal Knowledge Hub & SSH Terminal view states
    pub knowledge: views::knowledge::KnowledgeViewState,
    pub ssh: views::ssh::SshViewState,
    pub pending_db_sql: Option<(String, String)>,
    pub split_sent_steps: Vec<(String, usize, String)>,

    // Formal Database Studio (`mod-db`), RDP Desktop (`mod-rdp`) & E2E Sync (`atelier-sync`)
    pub database: views::database::DatabaseViewState,
    pub rdp: views::rdp::RdpWorkspaceState,
    pub sync: views::settings_sync::SyncViewState,

    // Phase 2: Editable AI Settings, Local MCP Server, Real Module Store & Extended DevTools
    pub ai_settings: views::settings_ai::AiSettingsViewState,
    pub project_settings: views::settings_projects::ProjectSettingsViewState,
    pub mcp: views::settings_mcp::McpViewState,
    pub store_state: views::store::ModuleStoreViewState,
    pub devtools_extra: views::devtools::DevToolsExtraState,

    _subscriptions: Vec<Subscription>,
    last_idle_check: Instant,
    last_auto_sync_attempt: Option<Instant>,
}

impl AtelierApp {
    pub fn new(
        engine: HostEngine,
        wake_notify: Arc<Notify>,
        paths: AppPaths,
        config: HostConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut vault_mgr = VaultManager::new(
            &paths.vault_path,
            Duration::from_secs(config.vault_idle_lock_mins * 60),
        );
        vault_mgr.set_os_keyring_enabled(config.vault_keyring_enabled);
        let vault_exists = vault_mgr.exists_on_disk();
        let vault = Arc::new(Mutex::new(vault_mgr));

        let modman_mgr = ModuleManager::open(&paths.modules_dir, config.modman.clone())
            .expect("initialize module manager");
        let installed_modules = modman_mgr.installed_modules();

        let tasks = TaskCenter::default();
        let boot_task = tasks.push_task(
            "atelier-host",
            "工作台已启动",
            format!("数据目录 {}", paths.data_dir.display()),
        );
        tasks.update_task(&boot_task, TaskStatus::Completed, None);

        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("搜索笔记、主机和数据库，或输入动作")
        });
        let devtool_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(
                    r#"{"workbench":"Atelier","platforms":["macOS","Windows"]}"#,
                )
                .placeholder("粘贴 JSON、时间戳、JWT 或 Base64 内容")
        });
        let vault_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(if vault_exists {
                    "输入主口令解锁保险库"
                } else {
                    "设置主口令以初始化保险库"
                })
        });
        let secret_label_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("凭据名称，例如生产 4A 私钥")
        });
        let secret_val_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("口令、私钥或令牌")
        });
        let vault_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("按名称、ID 或用途筛选凭据")
        });
        let rotating_secret_val_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("输入新凭据内容（保持原密钥 ID 不变）")
        });
        let proxy_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891");
            if let Some(p) = &config.network.proxy_url {
                s = s.default_value(p.clone());
            }
            s
        });
        let no_proxy_rules_default = config.network.no_proxy_rules.join(", ");
        let no_proxy_rules_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(no_proxy_rules_default)
                .placeholder("例如 localhost, 127.0.0.1, 10., *.corp.internal")
        });
        let custom_ca_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("企业根证书 PEM 文件绝对路径，例如 /etc/ssl/corp-ca.pem")
        });
        let no_proxy_test_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("ugate.corp.internal")
                .placeholder("输入域名、IP 或完整 URL 测试")
        });
        let mirror_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("可选镜像前缀，留空直连 GitHub Releases");
            if let Some(m) = &config.modman.mirror_prefix {
                s = s.default_value(m.clone());
            }
            s
        });

        let sub_search =
            cx.subscribe_in(&search_input, window, |this, input, event: &InputEvent, window, cx| {
                match event {
                    InputEvent::Change => {
                        this.search_query = input.read(cx).value().to_string();
                        this.palette_selected_idx = 0;
                        if this.palette_open {
                            this.rebuild_palette_entries();
                        }
                        cx.notify();
                    }
                    InputEvent::PressEnter { secondary } if this.palette_open => {
                        this.execute_palette_selection(*secondary, window, cx);
                    }
                    _ => {}
                }
            });
        let sub_vault_pass = cx.subscribe_in(
            &vault_pass_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.unlock_or_init_vault_passphrase(window, cx);
                }
            },
        );
        let sub_devtool_input = cx.subscribe_in(
            &devtool_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::Change)
                    && this.active_section == MainSection::DevTools
                    && !matches!(this.active_devtool, DevToolKind::Uuid | DevToolKind::Http)
                {
                    this.run_devtool_action(false, window, cx);
                }
            },
        );
        let sub_vault_search = cx.subscribe(&vault_search_input, |_, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                cx.notify();
            }
        });
        let sub_rotate_secret = cx.subscribe_in(
            &rotating_secret_val_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.rotate_vault_secret(window, cx);
                }
            },
        );
        let sub_sec_lbl = cx.subscribe_in(
            &secret_label_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.add_vault_secret(window, cx);
                }
            },
        );
        let sub_sec_val = cx.subscribe_in(
            &secret_val_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.add_vault_secret(window, cx);
                }
            },
        );
        let sub_proxy = cx.subscribe_in(&proxy_input, window, |this, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.save_network_proxy(cx);
            }
        });
        let sub_noproxy = cx.subscribe_in(
            &no_proxy_rules_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.save_no_proxy_rules(cx);
                }
            },
        );
        let sub_ca = cx.subscribe_in(
            &custom_ca_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.add_custom_ca_cert(window, cx);
                }
            },
        );
        let sub_route = cx.subscribe_in(
            &no_proxy_test_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.test_network_route(cx);
                }
            },
        );
        let sub_mirror =
            cx.subscribe_in(&mirror_input, window, |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.trigger_remote_registry_refresh(cx);
                }
            });

        let wake_watch = wake_notify.clone();
        cx.spawn(async move |this, cx| {
            loop {
                wake_watch.notified().await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();

        // Lightweight PTY screen refresh watcher: only triggers repaint when SSH tab receives new bytes.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                let keep_going = this.update(cx, |app, cx| {
                    if matches!(app.active_section, MainSection::SshSlot | MainSection::Split)
                        && app.ssh.has_alive_sessions()
                    {
                        let total = app.ssh.total_bytes_received();
                        if total != app.ssh.last_local_bytes {
                            app.ssh.last_local_bytes = total;
                            cx.notify();
                        }
                    }
                });
                if keep_going.is_err() {
                    break;
                }
            }
        })
        .detach();

        let registry = builtin_preview_registry();
        let default_json_out = atelier_host_core::devtools::format_json(
            r#"{"workbench":"Atelier","platforms":["macOS","Windows"]}"#,
            true,
        )
        .unwrap_or_default();

        let knowledge = views::knowledge::KnowledgeViewState::new(&paths, window, cx);
        let ssh = views::ssh::SshViewState::new(&paths, wake_notify.clone(), window, cx);
        let database = views::database::DatabaseViewState::new(
            &paths,
            config.modman.clone(),
            vault.clone(),
            wake_notify.clone(),
            window,
            cx,
        );
        let rdp = views::rdp::RdpWorkspaceState::new(&paths.data_dir, window, cx);
        let sync = views::settings_sync::SyncViewState::new(&paths, &config, window, cx);
        let ai_settings = views::settings_ai::AiSettingsViewState::new(window, cx);
        let project_settings = views::settings_projects::ProjectSettingsViewState::new(window, cx);
        let mcp = views::settings_mcp::McpViewState::new(&config, window, cx);
        let mut store_state = views::store::ModuleStoreViewState::new(window, cx);
        store_state.refresh_located_drivers(&registry, database.workbench.hub());
        let devtools_extra =
            views::devtools::DevToolsExtraState::new(default_json_out.clone(), window, cx);

        let restored_section = section_from_key(&config.window_layout.last_section);
        let user_sidebar_collapsed = config.window_layout.sidebar_collapsed;
        let restored_sidebar_collapsed = if restored_section == MainSection::Launcher {
            true
        } else {
            user_sidebar_collapsed
        };
        let restored_tabs: Vec<MainSection> = if config.window_layout.open_tabs.is_empty() {
            vec![
                MainSection::Launcher,
                MainSection::Split,
                MainSection::KnowledgeSlot,
                MainSection::SshSlot,
                MainSection::Database,
                MainSection::Rdp,
            ]
        } else {
            let mut list: Vec<MainSection> = Vec::new();
            for k in &config.window_layout.open_tabs {
                let sec = section_from_key(k);
                if !list.contains(&sec) {
                    list.push(sec);
                }
            }
            if !list.contains(&MainSection::Launcher) {
                list.insert(0, MainSection::Launcher);
            }
            if !list.contains(&restored_section) {
                list.push(restored_section);
            }
            list
        };
        let restored_project_id = config
            .window_layout
            .active_project_id
            .clone()
            .filter(|pid| !pid.trim().is_empty() && config.find_project(pid).is_some());
        let vault_keyring_enabled = config.vault_keyring_enabled;
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle);

        let mut app = Self {
            engine,
            wake_notify,
            paths,
            config,
            tasks,
            vault,
            vault_locked: true,
            vault_secrets: Vec::new(),
            vault_status_msg: if vault_exists {
                "已锁定，输入主口令或使用系统钥匙串解锁".into()
            } else {
                "尚未初始化，设置主口令后开始保存凭据".into()
            },
            registry,
            installed_modules,
            store_status_msg: format!(
                "当前平台 {}",
                crate::views::store::friendly_target_label(atelier_modman::current_target_triple())
            ),
            focus_handle,
            active_section: restored_section,
            last_non_split_section: if restored_section == MainSection::Split {
                MainSection::KnowledgeSlot
            } else {
                restored_section
            },
            sidebar_module: match restored_section {
                MainSection::SshSlot => SidebarModule::Ssh,
                MainSection::Database => SidebarModule::Database,
                MainSection::Rdp => SidebarModule::Rdp,
                _ => SidebarModule::Knowledge,
            },
            sidebar_collapsed: restored_sidebar_collapsed,
            user_sidebar_collapsed,
            sidebar_width: f32::from(dim::SIDEBAR_W),
            knowledge_preview_ratio: 0.50,
            ssh_dual_ratio: 0.50,
            devtools_split_ratio: 0.50,
            db_editor_height: 176.0,
            db_inspector_width: 312.0,
            db_col_widths: std::collections::HashMap::new(),
            active_resize: None,
            open_tabs: restored_tabs,
            project_menu_open: false,
            active_settings_tab: SettingsTab::Vault,
            active_project_id: None,
            palette_open: false,
            palette_entries: Vec::new(),
            palette_selected_idx: 0,
            palette_scroll: ScrollHandle::new(),
            recent_items: Vec::new(),
            search_input,
            search_query: String::new(),
            status_banner: String::new(),
            status_banner_at: None,
            active_devtool: DevToolKind::Json,
            devtool_input,
            devtool_output: default_json_out,
            vault_pass_input,
            secret_label_input,
            secret_val_input,
            secret_scope_selected: SecretScope::Ssh,
            vault_search_input,
            vault_scope_filter: None,
            rotating_secret_id: None,
            rotating_secret_val_input,
            vault_keyring_enabled,
            confirm_delete_secret_id: None,
            vault_copied_secret_id: None,
            proxy_input,
            no_proxy_rules_input,
            custom_ca_input,
            no_proxy_test_input,
            no_proxy_test_result: "ugate.corp.internal 走内网直连".into(),
            network_status_msg: String::new(),
            network_status_is_err: false,
            confirm_hibernate_sidecar: false,
            mirror_input,
            knowledge,
            ssh,
            pending_db_sql: None,
            split_sent_steps: Vec::new(),
            database,
            rdp,
            sync,
            ai_settings,
            project_settings,
            mcp,
            store_state,
            devtools_extra,
            _subscriptions: vec![
                sub_search,
                sub_vault_pass,
                sub_devtool_input,
                sub_vault_search,
                sub_rotate_secret,
                sub_sec_lbl,
                sub_sec_val,
                sub_proxy,
                sub_noproxy,
                sub_ca,
                sub_route,
                sub_mirror,
            ],
            last_idle_check: Instant::now(),
            last_auto_sync_attempt: None,
        };
        if let Some(pid) = restored_project_id {
            app.active_project_id = Some(pid.clone());
            app.knowledge.set_project_filter(Some(pid));
        }
        app.mcp_autostart_if_configured();
        app
    }

    pub fn save_config(&self) {
        let _ = self.config.save(&self.paths.config_path);
    }

    pub fn persist_window_layout(&mut self) {
        self.config.window_layout.sidebar_collapsed = self.user_sidebar_collapsed;
        self.config.window_layout.last_section = section_to_key(self.active_section).into();
        self.config.window_layout.open_tabs = self
            .open_tabs
            .iter()
            .map(|&s| section_to_key(s).to_string())
            .collect();
        self.save_config();
    }

    pub fn set_active_project(&mut self, project_id: Option<String>) {
        let normalized = project_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self.active_project_id = normalized.clone();
        self.knowledge.set_project_filter(normalized.clone());
        if self.config.window_layout.active_project_id != normalized {
            self.config.window_layout.active_project_id = normalized;
            self.save_config();
        }
        if self.palette_open {
            self.rebuild_palette_entries();
        }
    }

    /// Navigates straight to `设置 → 项目`.
    pub fn open_project_management(&mut self, cx: &mut Context<Self>) {
        self.project_menu_open = false;
        self.active_settings_tab = SettingsTab::Projects;
        self.clear_settings_pending_confirms();
        self.navigate_to(MainSection::Settings, cx);
    }

    /// Navigates to `设置 → 项目` with the create-project form opened and focused.
    pub fn open_project_management_new(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.project_menu_open = false;
        self.active_settings_tab = SettingsTab::Projects;
        self.clear_settings_pending_confirms();
        self.project_settings.open_create(window, cx);
        self.navigate_to(MainSection::Settings, cx);
    }

    /// Friendly display label for any project ID (returns configured name, or the raw ID if custom).
    pub fn project_label_for(&self, project_id: &str) -> String {
        let trimmed = project_id.trim();
        if trimmed.is_empty() {
            return "未归属".into();
        }
        if let Some(p) = self.config.find_project(trimmed) {
            return p.display_name().to_owned();
        }
        trimmed.to_owned()
    }

    pub fn set_status_banner(&mut self, msg: impl Into<String>) {
        self.status_banner = msg.into();
        self.status_banner_at = Some(Instant::now());
    }

    /// Shows an immediate toast notification via `gpui_component::Root` and mirrors it in the status bar.
    pub fn push_toast(
        &mut self,
        kind: NotificationType,
        msg: impl Into<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = msg.into();
        self.set_status_banner(text.clone());
        let note = Notification::new()
            .with_type(kind)
            .message(text)
            .autohide(true);
        window.push_notification(note, cx);
    }

    /// Records a real MRU recent item for the Launcher list (most recent first, max 12).
    pub fn record_recent(&mut self, item: RecentActivityItem) {
        self.recent_items.retain(|r| r.key != item.key);
        self.recent_items.insert(0, item);
        self.recent_items.truncate(12);
    }

    pub fn is_resizing(&self, target: ResizeTarget) -> bool {
        self.active_resize.is_some_and(|d| d.target == target)
    }

    /// Starts an interactive mouse-drag resize operation.
    pub fn begin_resize(
        &mut self,
        target: ResizeTarget,
        pos: Point<Pixels>,
        start_value: f32,
        container_span: f32,
        cx: &mut Context<Self>,
    ) {
        self.active_resize = Some(ActiveResizeDrag {
            target,
            start_x: pos.x.into(),
            start_y: pos.y.into(),
            start_value,
            container_span: container_span.max(120.0),
        });
        cx.notify();
    }

    /// Updates the active drag-resize target smoothly as the mouse moves.
    pub fn update_resize(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(drag) = self.active_resize else {
            return;
        };
        let cur_x: f32 = pos.x.into();
        let cur_y: f32 = pos.y.into();
        let dx = cur_x - drag.start_x;
        let dy = cur_y - drag.start_y;
        match drag.target {
            ResizeTarget::Sidebar => {
                self.sidebar_width = (drag.start_value + dx).clamp(180.0, 420.0);
            }
            ResizeTarget::SplitWorkspace => {
                let pct = (drag.start_value + (dx / drag.container_span) * 100.0).clamp(20.0, 80.0);
                self.config.window_layout.split_ratio_pct = pct.round() as u8;
            }
            ResizeTarget::KnowledgeSplitPreview => {
                self.knowledge_preview_ratio =
                    (drag.start_value + dx / drag.container_span).clamp(0.25, 0.75);
            }
            ResizeTarget::SshDualPane => {
                self.ssh_dual_ratio =
                    (drag.start_value + dx / drag.container_span).clamp(0.25, 0.75);
            }
            ResizeTarget::DbSqlEditor => {
                self.db_editor_height = (drag.start_value + dy).clamp(96.0, 520.0);
            }
            ResizeTarget::DbRowInspector => {
                self.db_inspector_width = (drag.start_value - dx).clamp(240.0, 540.0);
            }
            ResizeTarget::DbGridColumn(ci) => {
                let next_w = (drag.start_value + dx).clamp(64.0, 560.0);
                self.db_col_widths.insert(ci, next_w);
            }
            ResizeTarget::DevToolsSplit => {
                self.devtools_split_ratio =
                    (drag.start_value + dx / drag.container_span).clamp(0.25, 0.75);
            }
        }
        cx.notify();
    }

    /// Ends the active mouse-drag resize and persists layout if needed.
    pub fn end_resize(&mut self, cx: &mut Context<Self>) {
        if let Some(drag) = self.active_resize.take() {
            if drag.target == ResizeTarget::SplitWorkspace {
                self.save_config();
            }
            cx.notify();
        }
    }

    /// Closes every open tab except `Launcher` and `keep`.
    pub fn close_other_tabs(&mut self, keep: MainSection, cx: &mut Context<Self>) {
        self.open_tabs
            .retain(|&s| s == MainSection::Launcher || s == keep);
        if !self.open_tabs.contains(&self.active_section) {
            self.navigate_to(keep, cx);
            return;
        }
        self.persist_window_layout();
        cx.notify();
    }

    /// Cycles active tab forward or backward (`Ctrl+Tab` / `Ctrl+Shift+Tab`).
    pub fn step_open_tab(&mut self, delta: isize, cx: &mut Context<Self>) {
        let len = self.open_tabs.len();
        if len <= 1 {
            return;
        }
        let cur = self
            .open_tabs
            .iter()
            .position(|&s| s == self.active_section)
            .unwrap_or(0);
        let next_idx = (cur as isize + delta).rem_euclid(len as isize) as usize;
        if let Some(&sec) = self.open_tabs.get(next_idx) {
            self.navigate_to(sec, cx);
        }
    }

    /// Scrolls the Command Palette result list so `palette_selected_idx` stays inside the viewport.
    pub fn scroll_palette_to_selected(&self) {
        if self.palette_entries.is_empty() {
            return;
        }
        // Compute vertical y-position of the selected item accounting for group headers (32px) and rows (40px).
        let mut y = 0.0f32;
        let mut last_group: Option<&'static str> = None;
        for (i, entry) in self.palette_entries.iter().enumerate() {
            if last_group != Some(entry.group) {
                last_group = Some(entry.group);
                y += 32.0;
            }
            if i == self.palette_selected_idx {
                break;
            }
            y += 40.0;
        }
        let item_top = y;
        let item_bottom = y + 40.0;
        let bounds_h: f32 = self.palette_scroll.bounds().size.height.into();
        let viewport_h = if bounds_h > 40.0 { bounds_h } else { 320.0 };
        let cur_offset = self.palette_scroll.offset();
        let scroll_top = -f32::from(cur_offset.y);
        let scroll_bottom = scroll_top + viewport_h;
        if item_top < scroll_top + 8.0 {
            self.palette_scroll
                .set_offset(point(cur_offset.x, px(-(item_top - 8.0).max(0.0))));
        } else if item_bottom > scroll_bottom - 8.0 {
            let max_y: f32 = self.palette_scroll.max_offset().height.into();
            let target = (item_bottom - viewport_h + 8.0).clamp(0.0, max_y.max(0.0));
            self.palette_scroll
                .set_offset(point(cur_offset.x, px(-target)));
        }
    }

    pub fn active_status_banner(&self) -> Option<&str> {
        if self.status_banner.is_empty() {
            return None;
        }
        let fresh = self
            .status_banner_at
            .is_none_or(|t| t.elapsed() < Duration::from_secs(6));
        fresh.then_some(self.status_banner.as_str())
    }

    pub fn apply_workspace_preset(&mut self, preset_id: &str, cx: &mut Context<Self>) {
        let Some(preset) = self.config.presets.iter().find(|p| p.id == preset_id).cloned() else {
            return;
        };
        self.config.active_preset_id = preset.id.clone();
        self.set_active_project(preset.active_project_id.clone());
        let has_split = preset.split_left.is_some() || preset.split_right.is_some();
        if let Some(l) = preset.split_left {
            self.config.window_layout.split_left = l;
        }
        if let Some(r) = preset.split_right {
            self.config.window_layout.split_right = r;
        }
        let mut target = section_from_key(&preset.active_section);
        // Clicking "恢复场景" on Launcher when the selected preset's default section is itself Launcher
        // should launch straight into its paired Split workspace (or Knowledge) rather than doing nothing.
        if target == MainSection::Launcher && self.active_section == MainSection::Launcher {
            target = if has_split {
                MainSection::Split
            } else {
                MainSection::KnowledgeSlot
            };
        }
        self.navigate_to(target, cx);
    }

    /// Switches active workspace section, ensuring its tab is open and updating sidebar mode.
    pub fn navigate_to(&mut self, section: MainSection, cx: &mut Context<Self>) {
        let target = if section == MainSection::ModuleStore {
            self.active_settings_tab = SettingsTab::Modules;
            MainSection::Settings
        } else {
            section
        };
        if self.active_section != MainSection::Split && target == MainSection::Split {
            self.last_non_split_section = self.active_section;
        }
        if !self.open_tabs.contains(&target) {
            self.open_tabs.push(target);
        }
        self.active_section = target;
        // Dismiss transient menus when switching views so no hidden menu traps Escape later.
        self.project_menu_open = false;
        self.knowledge.close_popovers();
        self.ssh.more_menu_open = false;
        self.database.tools_menu_open = false;
        self.database.more_menu_open = false;
        self.database.confirm_delete_conn_id = None;
        self.clear_settings_pending_confirms();

        match target {
            MainSection::KnowledgeSlot => {
                self.sidebar_module = SidebarModule::Knowledge;
                self.sidebar_collapsed = self.user_sidebar_collapsed;
            }
            MainSection::SshSlot => {
                self.sidebar_module = SidebarModule::Ssh;
                self.sidebar_collapsed = self.user_sidebar_collapsed;
            }
            MainSection::Database => {
                self.sidebar_module = SidebarModule::Database;
                self.sidebar_collapsed = self.user_sidebar_collapsed;
            }
            MainSection::Rdp => {
                self.sidebar_module = SidebarModule::Rdp;
                self.sidebar_collapsed = self.user_sidebar_collapsed;
            }
            MainSection::Settings | MainSection::Split | MainSection::DevTools => {
                self.sidebar_collapsed = self.user_sidebar_collapsed;
            }
            MainSection::Launcher => {
                self.sidebar_collapsed = true;
            }
            MainSection::ModuleStore => {}
        }
        self.persist_window_layout();
        cx.notify();
    }

    pub fn close_tab(&mut self, section: MainSection, window: &mut Window, cx: &mut Context<Self>) {
        if section == MainSection::Launcher {
            return;
        }
        // Auto-save Knowledge edits before closing the Knowledge tab to prevent silent data loss.
        if section == MainSection::KnowledgeSlot
            && self.knowledge.pane_mode != views::knowledge::KnowledgePaneMode::Reader
            && self.knowledge.is_editor_dirty(cx)
        {
            self.knowledge.save_current_document(window, cx);
        }
        if let Some(pos) = self.open_tabs.iter().position(|s| *s == section) {
            self.open_tabs.remove(pos);
            if self.active_section == section {
                let next = self
                    .open_tabs
                    .get(pos.saturating_sub(1))
                    .copied()
                    .unwrap_or(MainSection::Launcher);
                self.navigate_to(next, cx);
                return;
            }
        }
        self.persist_window_layout();
        cx.notify();
    }

    pub fn close_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.palette_open = false;
        window.focus(&self.focus_handle);
        cx.notify();
    }

    pub fn open_palette_with_prefix(
        &mut self,
        prefix: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.project_menu_open = false;
        self.knowledge.close_popovers();
        self.ssh.more_menu_open = false;
        self.database.tools_menu_open = false;
        self.database.more_menu_open = false;
        self.database.confirm_delete_conn_id = None;

        self.palette_open = true;
        self.search_query = prefix.to_string();
        self.palette_selected_idx = 0;
        self.rebuild_palette_entries();
        let val = prefix.to_string();
        self.search_input.update(cx, |inp, cx| {
            inp.set_value(val, window, cx);
            inp.focus(window, cx);
        });
        cx.notify();
    }

    /// Switches to an existing live SSH tab for `host_id` or initiates a new connection, then opens SSH.
    pub fn open_ssh_host(&mut self, host_id: &str, cx: &mut Context<Self>) {
        if let Some(host) = self
            .ssh
            .store
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .cloned()
        {
            self.record_recent(RecentActivityItem {
                key: format!("ssh:{}", host.id),
                icon: Icon::Terminal,
                title: host.name.clone(),
                meta: format!("{}@{}", host.username, host.hostname),
                env: Some(host.env.clone()),
                target: RecentActivityTarget::SshHost(host.id.clone()),
            });
            self.ssh.selected_host_id = Some(host.id.clone());
            if let Some(live_tab_id) = self
                .ssh
                .tabs
                .iter()
                .find(|t| {
                    t.is_alive()
                        && (t.host_id.as_deref() == Some(host.id.as_str())
                            || (t.host_id.is_none() && t.title == host.name))
                })
                .map(|t| t.id.clone())
            {
                self.ssh.select_tab(live_tab_id);
            } else if let Some(tofu_tab_id) = self
                .ssh
                .pending_tofu
                .as_ref()
                .filter(|c| c.host.id == host.id)
                .map(|c| c.session_id.clone())
                .filter(|sid| self.ssh.tabs.iter().any(|t| t.id == *sid))
            {
                // Keep existing TOFU confirmation tab focused instead of spawning duplicate attempts
                self.ssh.select_tab(tofu_tab_id);
            } else {
                // Replace any stale failed tab for the same host rather than piling up dead tabs
                let stale_ids: Vec<String> = self
                    .ssh
                    .tabs
                    .iter()
                    .filter(|t| !t.is_alive() && t.host_id.as_deref() == Some(host.id.as_str()))
                    .map(|t| t.id.clone())
                    .collect();
                for sid in stale_ids {
                    self.ssh.close_tab(&sid);
                }
                self.ssh
                    .connect_host_by_id(host_id, self.vault.clone(), self.wake_notify.clone());
            }
        }
        self.navigate_to(MainSection::SshSlot, cx);
    }

    /// Clears transient confirmation prompts across all Settings tabs.
    pub fn clear_settings_pending_confirms(&mut self) {
        self.confirm_delete_secret_id = None;
        self.confirm_hibernate_sidecar = false;
        self.ai_settings.confirm_delete_provider_id = None;
        self.project_settings.confirm_delete_id = None;
        self.mcp.confirm_rotate_token = false;
        self.sync.clear_pending_confirms();
        self.store_state.clear_pending_confirms();
    }

    pub fn save_network_proxy(&mut self, cx: &mut Context<Self>) {
        let raw = self.proxy_input.read(cx).value().to_string();
        match atelier_host_core::NetworkProfile::validate_proxy_url(&raw) {
            Ok(valid) => {
                self.config.network.proxy_url = valid;
                self.config.modman.network = self.config.network.to_ai_client_config();
                self.save_config();
                self.network_status_is_err = false;
                self.network_status_msg = if self.config.network.proxy_url.is_some() {
                    "全局代理已保存并同步至 AI、同步、模块下载与 HTTP 探测".into()
                } else {
                    "已清除全局代理，所有请求恢复直连".into()
                };
            }
            Err(err) => {
                self.network_status_is_err = true;
                self.network_status_msg = err;
            }
        }
        cx.notify();
    }

    pub fn save_no_proxy_rules(&mut self, cx: &mut Context<Self>) {
        let raw = self.no_proxy_rules_input.read(cx).value().to_string();
        let mut rules: Vec<String> = Vec::new();
        for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let trimmed = token.trim();
            if !trimmed.is_empty() && !rules.iter().any(|r| r.eq_ignore_ascii_case(trimmed)) {
                rules.push(trimmed.to_owned());
            }
        }
        self.config.network.no_proxy_rules = rules;
        self.config.modman.network = self.config.network.to_ai_client_config();
        self.save_config();
        self.network_status_is_err = false;
        self.network_status_msg = format!(
            "已保存 {} 条内网直连规则",
            self.config.network.no_proxy_rules.len()
        );
        cx.notify();
    }

    pub fn reset_no_proxy_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let defaults = atelier_host_core::NetworkProfile::default().no_proxy_rules;
        let joined = defaults.join(", ");
        self.config.network.no_proxy_rules = defaults;
        self.config.modman.network = self.config.network.to_ai_client_config();
        self.save_config();
        self.no_proxy_rules_input
            .update(cx, |i, cx| i.set_value(joined, window, cx));
        self.network_status_is_err = false;
        self.network_status_msg = "已恢复默认内网直连规则".into();
        cx.notify();
    }

    pub fn add_custom_ca_cert(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.custom_ca_input.read(cx).value().trim().to_owned();
        if raw.is_empty() {
            self.network_status_is_err = true;
            self.network_status_msg = "请输入 PEM 根证书文件的绝对路径".into();
            cx.notify();
            return;
        }
        let path = std::path::PathBuf::from(&raw);
        if !path.is_file() {
            self.network_status_is_err = true;
            self.network_status_msg = format!("未找到证书文件：{raw}");
            cx.notify();
            return;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            self.network_status_is_err = true;
            self.network_status_msg = format!("无法读取证书文件：{raw}");
            cx.notify();
            return;
        };
        let text = String::from_utf8_lossy(&bytes);
        if !text.contains("BEGIN CERTIFICATE") {
            self.network_status_is_err = true;
            self.network_status_msg = "文件内容不是有效的 PEM 证书（缺少 BEGIN CERTIFICATE）".into();
            cx.notify();
            return;
        }
        if !self.config.network.custom_ca_pem_paths.contains(&path) {
            self.config.network.custom_ca_pem_paths.push(path);
            self.config.modman.network = self.config.network.to_ai_client_config();
            self.save_config();
        }
        self.custom_ca_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.network_status_is_err = false;
        self.network_status_msg = "已添加企业自定义根证书".into();
        cx.notify();
    }

    pub fn remove_custom_ca_cert(&mut self, index: usize, cx: &mut Context<Self>) {
        if index < self.config.network.custom_ca_pem_paths.len() {
            self.config.network.custom_ca_pem_paths.remove(index);
            self.config.modman.network = self.config.network.to_ai_client_config();
            self.save_config();
            self.network_status_is_err = false;
            self.network_status_msg = "已移除自定义根证书".into();
            cx.notify();
        }
    }

    pub fn test_network_route(&mut self, cx: &mut Context<Self>) {
        let raw = self.no_proxy_test_input.read(cx).value().trim().to_owned();
        if raw.is_empty() {
            self.no_proxy_test_result = "请输入要测试的域名、IP 或 URL".into();
            cx.notify();
            return;
        }
        let host = atelier_host_core::NetworkProfile::extract_host(&raw);
        let bypass = self.config.network.should_bypass_proxy(&raw);
        let has_proxy = self
            .config
            .network
            .proxy_url
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());
        self.no_proxy_test_result = if bypass {
            format!("{host} 命中内网直连规则（不走代理）")
        } else if has_proxy {
            format!("{host} 走全局代理")
        } else {
            format!("{host} 未命中直连规则，但当前未配置全局代理（实际直连）")
        };
        cx.notify();
    }

    pub fn restart_host_engine(&mut self, cx: &mut Context<Self>) {
        self.confirm_hibernate_sidecar = false;
        let fresh = HostEngine::start();
        let wake = self.wake_notify.clone();
        fresh.set_wake_callback(Arc::new(move || {
            wake.notify_waiters();
        }));
        self.engine = fresh;
        let tid = self
            .tasks
            .push_task("atelier-host", "后台引擎已重新启动", "恢复本地通道与索引服务");
        self.tasks.update_task(&tid, TaskStatus::Completed, None);
        self.set_status_banner("后台索引引擎已重新启动");
        cx.notify();
    }

    /// Reloads `HostConfig` and live module stores from disk after an E2E Sync pull or backup restore
    /// so stale in-memory state NEVER overwrites freshly restored files.
    pub fn reload_after_sync_or_restore(
        &mut self,
        synced_at: Option<chrono::DateTime<chrono::Utc>>,
        remote_device: Option<String>,
        vault_updated: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut reloaded = HostConfig::load_or_default(&self.paths.config_path);
        if let Some(ts) = synced_at {
            reloaded.sync.last_synced_at = Some(ts);
        }
        if let Some(dev) = remote_device {
            reloaded.sync.last_remote_device = Some(dev);
        }
        let theme_changed = reloaded.dark_mode != self.config.dark_mode;
        self.config = reloaded;
        self.vault_keyring_enabled = self.config.vault_keyring_enabled;
        let _ = self.config.save(&self.paths.config_path);

        if theme_changed {
            apply_atelier_theme(self.config.dark_mode, Some(window), cx);
        }
        if let Ok(mut v) = self.vault.lock() {
            v.set_idle_timeout(Duration::from_secs(self.config.vault_idle_lock_mins * 60));
            v.set_os_keyring_enabled(self.config.vault_keyring_enabled);
            if vault_updated {
                // Force fresh decrypt of the newly pulled `vault.enc` so old RAM secrets cannot clobber it.
                v.lock();
            }
        }
        self.sync_vault_state();

        // Sync UI text inputs with reloaded config
        let proxy_val = self.config.network.proxy_url.clone().unwrap_or_default();
        self.proxy_input
            .update(cx, |i, cx| i.set_value(proxy_val, window, cx));
        let noproxy_val = self.config.network.no_proxy_rules.join(", ");
        self.no_proxy_rules_input
            .update(cx, |i, cx| i.set_value(noproxy_val, window, cx));
        let mirror_val = self.config.modman.mirror_prefix.clone().unwrap_or_default();
        self.mirror_input
            .update(cx, |i, cx| i.set_value(mirror_val, window, cx));
        self.sync
            .refresh_inputs_from_config(&self.config, window, cx);

        // Reload module asset stores from disk
        if let Ok(fresh_ssh) =
            mod_ssh::assets::SshAssetStore::load_or_starter(&self.paths.data_dir.join("ssh_assets.toml"))
        {
            self.ssh.store = fresh_ssh.clone();
            self.rdp.ssh_store = fresh_ssh;
        }
        if let Ok(fresh_rdp) =
            mod_rdp::assets::RdpAssetStore::load_or_starter(&self.paths.data_dir.join("rdp_assets.toml"))
        {
            self.rdp.store = fresh_rdp;
        }
        if self.database.workbench.reload_connections().is_ok() {
            self.database.connections = self.database.workbench.connections();
        }
        self.knowledge.reload_from_index_preserving_dirty(true, window, cx);
        self.project_settings.confirm_delete_id = None;
        if let Some(active) = self.active_project_id.clone()
            && self.config.find_project(&active).is_none()
            && !self
                .knowledge
                .all_projects
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&active))
        {
            self.set_active_project(None);
        }
        cx.notify();
    }

    pub fn set_devtool_output(&mut self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.devtool_output = text.clone();
        self.devtools_extra
            .tool_outputs
            .insert(self.active_devtool, text.clone());
        self.devtools_extra
            .output_view_input
            .update(cx, |i, cx| i.set_value(text, window, cx));
    }

    /// Switches DevTools sub-tool preserving each tool's independent input/output buffers and
    /// seeding a valid sample only on first visit.
    pub fn switch_devtool(
        &mut self,
        kind: DevToolKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev = self.active_devtool;
        let cur_input = self.devtool_input.read(cx).value().to_string();
        self.devtools_extra.tool_inputs.insert(prev, cur_input);
        self.devtools_extra
            .tool_outputs
            .insert(prev, self.devtool_output.clone());

        self.active_devtool = kind;
        self.devtools_extra.copy_feedback_at = None;

        let next_input = self
            .devtools_extra
            .tool_inputs
            .entry(kind)
            .or_insert_with(|| views::devtools::default_sample_for_devtool(kind))
            .clone();
        self.devtool_input
            .update(cx, |i, cx| i.set_value(next_input.clone(), window, cx));

        if let Some(saved_out) = self.devtools_extra.tool_outputs.get(&kind).cloned() {
            self.set_devtool_output(saved_out, window, cx);
            cx.notify();
            return;
        }

        if kind == DevToolKind::Http {
            self.set_devtool_output(
                "输入接口地址后点击「发送请求」（按 Enter 快速发送），支持自动分流与敏感头脱敏".into(),
                window,
                cx,
            );
            cx.notify();
            return;
        }
        if kind == DevToolKind::Jwt && next_input.trim().is_empty() {
            self.set_devtool_output(
                "粘贴三段式 JWT（header.payload.signature）后点击「解码」".into(),
                window,
                cx,
            );
            cx.notify();
            return;
        }
        self.run_devtool_action(false, window, cx);
    }

    pub fn toggle_theme_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.config.dark_mode = !self.config.dark_mode;
        apply_atelier_theme(self.config.dark_mode, Some(window), cx);
        self.save_config();
        cx.notify();
    }

    pub fn active_project_label(&self) -> String {
        if let Some(pid) = self
            .active_project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self.project_label_for(pid);
        }
        "全部项目".into()
    }

    pub fn sync_vault_state(&mut self) {
        if let Ok(mut v) = self.vault.lock() {
            v.check_idle_lock();
            self.vault_locked = v.is_locked();
            if self.vault_locked {
                self.vault_secrets.clear();
            } else if let Ok(list) = v.peek_metadata() {
                self.vault_secrets = list;
            }
        }
    }

    pub fn unlock_or_init_vault_passphrase(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pass = self.vault_pass_input.read(cx).value().to_string();
        if pass.trim().len() < 4 {
            self.vault_status_msg = "请输入至少 4 位主口令".into();
            cx.notify();
            return;
        }
        let res = if let Ok(mut v) = self.vault.lock() {
            if v.exists_on_disk() {
                v.unlock_with_passphrase(&pass)
            } else {
                v.initialize_with_passphrase(&pass)
            }
        } else {
            return;
        };
        match res {
            Ok(()) => {
                self.vault_status_msg = "已解锁".into();
                self.vault_pass_input.update(cx, |i, cx| {
                    i.set_value(String::new(), window, cx);
                });
                self.sync_vault_state();
                self.mcp_autostart_if_configured();
            }
            Err(e) => {
                self.vault_status_msg = format!("解锁失败：{e}");
            }
        }
        cx.notify();
    }

    pub fn unlock_vault_keyring(&mut self, cx: &mut Context<Self>) {
        let res = if let Ok(mut v) = self.vault.lock() {
            v.unlock_or_init_with_os_keyring()
        } else {
            return;
        };
        match res {
            Ok(()) => {
                self.vault_status_msg = "已通过系统钥匙串解锁".into();
                self.sync_vault_state();
                self.mcp_autostart_if_configured();
            }
            Err(e) => {
                self.vault_status_msg = format!("系统钥匙串不可用，请改用主口令：{e}");
            }
        }
        cx.notify();
    }

    pub fn lock_vault_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Ok(mut v) = self.vault.lock() {
            v.lock();
        }
        // Clear sensitive in-memory UI input buffers immediately on lock.
        self.confirm_delete_secret_id = None;
        self.rotating_secret_id = None;
        self.rotating_secret_val_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.secret_val_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.knowledge.clear_github_pat_input(window, cx);
        self.ai_settings.clear_api_key_input(window, cx);
        self.ssh.clear_sensitive_inputs(window, cx);
        self.database.clear_sensitive_inputs(window, cx);
        self.rdp.clear_sensitive_inputs(window, cx);
        if !self.mcp.is_knowledge_running() && !self.mcp.is_db_running() {
            self.mcp.active_token = None;
        }
        self.sync
            .passphrase_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.sync
            .webdav_pass_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.vault_status_msg = "已锁定并清除内存密钥".into();
        self.sync_vault_state();
        cx.notify();
    }

    pub fn add_vault_secret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let label = self.secret_label_input.read(cx).value().trim().to_owned();
        let val = self.secret_val_input.read(cx).value().to_string();
        if label.is_empty() || val.is_empty() {
            self.vault_status_msg = "请填写名称与内容".into();
            cx.notify();
            return;
        }
        let scope = self.secret_scope_selected;
        let res = if let Ok(mut v) = self.vault.lock() {
            v.put_secret(None, label.clone(), scope, SecretValue::new(val))
        } else {
            return;
        };
        match res {
            Ok(meta) => {
                self.vault_status_msg = format!("已保存「{}」", meta.label);
                self.secret_label_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.secret_val_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.sync_vault_state();
            }
            Err(e) => {
                self.vault_status_msg = format!("保存失败：{e}");
            }
        }
        cx.notify();
    }

    pub fn rotate_vault_secret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(sec_id) = self.rotating_secret_id.clone() else {
            return;
        };
        let Some(meta) = self.vault_secrets.iter().find(|s| s.id == sec_id).cloned() else {
            self.rotating_secret_id = None;
            cx.notify();
            return;
        };
        let new_val = self.rotating_secret_val_input.read(cx).value().to_string();
        if new_val.is_empty() {
            self.vault_status_msg = "请输入新的凭据内容".into();
            cx.notify();
            return;
        }
        let res = if let Ok(mut v) = self.vault.lock() {
            v.put_secret(
                Some(meta.id.clone()),
                meta.label.clone(),
                meta.scope,
                SecretValue::new(new_val),
            )
        } else {
            return;
        };
        match res {
            Ok(_) => {
                self.rotating_secret_id = None;
                self.rotating_secret_val_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.sync_vault_state();
                self.vault_status_msg = format!("已更新「{}」的凭据内容", meta.label);
                self.push_toast(
                    NotificationType::Success,
                    format!("已轮换凭据「{}」", meta.label),
                    window,
                    cx,
                );
            }
            Err(e) => {
                self.vault_status_msg = format!("更新凭据失败：{e}");
            }
        }
        cx.notify();
    }

    pub fn delete_vault_secret(&mut self, id: &str, cx: &mut Context<Self>) {
        if let Ok(mut v) = self.vault.lock() {
            match v.delete_secret(id) {
                Ok(()) => self.vault_status_msg = "已移除凭据".into(),
                Err(e) => self.vault_status_msg = format!("删除失败：{e}"),
            }
        }
        self.sync_vault_state();
        cx.notify();
    }

    /// Cross-module Runbook dispatch: Knowledge Hub -> SSH Compose Bar (NEVER auto-executes).
    pub fn dispatch_runbook_to_ssh(
        &mut self,
        rendered_cmd: &str,
        title: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.dispatch_runbook_to_ssh_with_confirm(rendered_cmd, title, false, window, cx);
    }

    pub fn dispatch_runbook_to_ssh_with_confirm(
        &mut self,
        rendered_cmd: &str,
        title: &str,
        force_confirm: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let split_has_ssh = self.active_section == MainSection::Split
            && (self.config.window_layout.split_left.eq_ignore_ascii_case("ssh")
                || self.config.window_layout.split_left.eq_ignore_ascii_case("terminal")
                || self.config.window_layout.split_right.eq_ignore_ascii_case("ssh")
                || self.config.window_layout.split_right.eq_ignore_ascii_case("terminal"));
        if !split_has_ssh {
            self.navigate_to(MainSection::SshSlot, cx);
        }
        self.ssh.ensure_default_local_session();
        self.ssh
            .fill_compose_bar_with_confirm(rendered_cmd, title, force_confirm, window, cx);
        self.push_toast(
            NotificationType::Info,
            format!("已填入终端草稿 · 来自 {title}"),
            window,
            cx,
        );
        cx.notify();
    }

    /// Cross-module Runbook dispatch: Knowledge Hub -> Database Studio (opens as pencil draft, NEVER auto-executes).
    pub fn dispatch_runbook_to_db(
        &mut self,
        rendered_sql: &str,
        title: &str,
        cx: &mut Context<Self>,
    ) {
        let split_has_db = self.active_section == MainSection::Split
            && (self.config.window_layout.split_left.eq_ignore_ascii_case("database")
                || self.config.window_layout.split_left.eq_ignore_ascii_case("db")
                || self.config.window_layout.split_right.eq_ignore_ascii_case("database")
                || self.config.window_layout.split_right.eq_ignore_ascii_case("db"));
        if !split_has_db {
            self.navigate_to(MainSection::Database, cx);
        }
        self.pending_db_sql = Some((title.to_string(), rendered_sql.to_string()));
        cx.write_to_clipboard(ClipboardItem::new_string(rendered_sql.to_string()));
        self.set_status_banner(format!("已填入编辑器草稿 · 来自 {title}"));
        self.knowledge.status_msg = format!("已填入数据库草稿「{title}」");
        cx.notify();
    }

    pub fn run_devtool_action(
        &mut self,
        secondary: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut input = self.devtool_input.read(cx).value().to_string();
        if self.active_devtool == DevToolKind::Timestamp && secondary {
            let now_ts = chrono::Utc::now().timestamp().to_string();
            self.devtool_input
                .update(cx, |i, cx| i.set_value(now_ts.clone(), window, cx));
            input = now_ts;
        }
        self.devtools_extra
            .tool_inputs
            .insert(self.active_devtool, input.clone());
        let res = match self.active_devtool {
            DevToolKind::Json => atelier_host_core::devtools::format_json(&input, !secondary),
            DevToolKind::Timestamp => {
                if secondary {
                    atelier_host_core::devtools::convert_timestamp("")
                } else {
                    atelier_host_core::devtools::convert_timestamp(&input)
                }
            }
            DevToolKind::Jwt => atelier_host_core::devtools::decode_jwt(&input),
            DevToolKind::Base64 => {
                if secondary {
                    atelier_host_core::devtools::base64_decode(&input)
                } else {
                    Ok(atelier_host_core::devtools::base64_encode(&input))
                }
            }
            DevToolKind::Uuid => Ok(atelier_host_core::devtools::generate_uuids(if secondary {
                10
            } else {
                5
            })),
            DevToolKind::Cron => atelier_host_core::devtools::preview_cron(
                &input,
                if secondary { 15 } else { 8 },
            ),
            DevToolKind::Url => {
                if secondary {
                    atelier_host_core::devtools::url_decode(&input)
                } else {
                    Ok(atelier_host_core::devtools::url_encode(&input))
                }
            }
            DevToolKind::Regex => {
                let pat = self.devtools_extra.regex_pattern_input.read(cx).value().to_string();
                atelier_host_core::devtools::test_regex(&pat, &input)
            }
            DevToolKind::Http => Ok(self.devtool_output.clone()),
        };
        let out = match res {
            Ok(ok) => ok,
            Err(err) => format!("错误：{err}"),
        };
        self.set_devtool_output(out, window, cx);
        cx.notify();
    }

    pub fn trigger_remote_registry_refresh(&mut self, cx: &mut Context<Self>) {
        if self.store_state.refreshing_registry {
            return;
        }
        let mirror = self.mirror_input.read(cx).value().trim().to_owned();
        self.config.modman.mirror_prefix = if mirror.is_empty() {
            None
        } else {
            Some(mirror)
        };
        self.config.modman.network = self.config.network.to_ai_client_config();
        self.save_config();

        let task_id = self.tasks.push_task(
            "atelier-modman",
            "更新模块清单与主程序版本",
            self.config.modman.registry_url.clone(),
        );
        self.tasks
            .update_task(&task_id, TaskStatus::Running { percent: 25 }, None);
        self.store_state.refreshing_registry = true;
        self.store_status_msg = "正在检查远端模块清单与主程序更新".into();
        cx.notify();

        let modman_cfg = self.config.modman.clone();
        let modules_dir = self.paths.modules_dir.clone();
        let tx = self.store_state.async_tx.clone();
        let wake = self.wake_notify.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("modman fetch rt");
            let outcome = rt.block_on(async move {
                let mgr = ModuleManager::open(&modules_dir, modman_cfg)
                    .map_err(|e| e.to_string())?;
                let reg = mgr.fetch_registry().await.map_err(|e| e.to_string())?;
                let plan = mgr.check_host_update(env!("CARGO_PKG_VERSION"), &reg);
                Ok::<_, String>((reg, plan))
            });
            let _ = tx.send(views::store::StoreAsyncEvent::RegistryFetched {
                task_id,
                result: outcome,
            });
            wake.notify_waiters();
        });
    }

    // ------------------------------------------------------------------------
    // Unified 248px Left Sidebar (`docs/design/src/sides.mjs`)
    // ------------------------------------------------------------------------

    fn render_sidebar(&self, pal: &AtelierPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let in_settings = self.active_section == MainSection::Settings;

        // Top 44px drag header: macOS traffic-light room + collapse button
        let sb_shortcut = if cfg!(target_os = "macos") {
            "⌘B"
        } else {
            "⌃⇧B"
        };
        let side_top = h_flex()
            .flex_none()
            .w_full()
            .h(dim::BAR_H)
            .pl(px(16.0))
            .pr(px(8.0))
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            )
            .child(
                icon_btn_tip(
                    "sb-collapse",
                    Icon::Sidebar,
                    false,
                    "收起侧栏",
                    Some(sb_shortcut),
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sidebar_collapsed = true;
                    this.user_sidebar_collapsed = true;
                    this.persist_window_layout();
                    cx.notify();
                })),
            );

        // Second row: Settings title OR 4-icon module switcher + New (+) button
        let side_head: AnyElement = if in_settings {
            h_flex()
                .flex_none()
                .w_full()
                .h(px(36.0))
                .px(px(16.0))
                .items_center()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child("设置")
                .into_any_element()
        } else {
            let mut nav = h_flex()
                .flex_none()
                .w_full()
                .h(px(36.0))
                .px(px(12.0))
                .gap(px(4.0))
                .items_center();

            for &(sm, ic, label) in SidebarModule::NAV_ITEMS {
                let active = self.sidebar_module == sm;
                nav = nav.child(
                    icon_btn_tip(
                        SharedString::from(format!("sb-nav-{sm:?}")),
                        ic,
                        active,
                        label,
                        None,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.sidebar_module = sm;
                        let target = match sm {
                            SidebarModule::Knowledge => MainSection::KnowledgeSlot,
                            SidebarModule::Ssh => MainSection::SshSlot,
                            SidebarModule::Database => MainSection::Database,
                            SidebarModule::Rdp => MainSection::Rdp,
                        };
                        this.navigate_to(target, cx);
                    })),
                );
            }

            let cur_mod = self.sidebar_module;
            let new_tip = match cur_mod {
                SidebarModule::Knowledge => "新建笔记",
                SidebarModule::Ssh => "新建 SSH 主机",
                SidebarModule::Database => "新建数据库连接",
                SidebarModule::Rdp => "新建远程桌面主机",
            };
            nav.child(div().flex_1())
                .child(
                    icon_btn_tip("sb-new-item", Icon::Plus, false, new_tip, None, pal).on_click(
                        cx.listener(move |this, _, window, cx| match cur_mod {
                            SidebarModule::Knowledge => {
                                this.navigate_to(MainSection::KnowledgeSlot, cx);
                                this.knowledge.create_document(
                                    mod_knowledge::model::KnowledgeKind::Note,
                                    window,
                                    cx,
                                );
                                cx.notify();
                            }
                            SidebarModule::Ssh => {
                                this.navigate_to(MainSection::SshSlot, cx);
                                if this.ssh.add_host_open && this.ssh.editing_host_id.is_none() {
                                    this.ssh.close_host_drawer(window, cx);
                                } else {
                                    let proj = this.active_project_id.clone();
                                    this.ssh.open_add_host_drawer(proj, window, cx);
                                }
                                cx.notify();
                            }
                            SidebarModule::Database => {
                                this.navigate_to(MainSection::Database, cx);
                                this.database.tools_menu_open = false;
                                this.database.more_menu_open = false;
                                this.database.confirm_delete_conn_id = None;
                                if this.database.show_conn_form {
                                    this.database.close_conn_form(window, cx);
                                } else {
                                    this.db_reset_new_connection_form(window, cx);
                                }
                                cx.notify();
                            }
                            SidebarModule::Rdp => {
                                this.navigate_to(MainSection::Rdp, cx);
                                if this.rdp.host_drawer_open && this.rdp.editing_host_id.is_none() {
                                    this.rdp.close_drawers();
                                } else {
                                    let proj = this.active_project_id.clone();
                                    this.rdp.open_new_host_drawer(proj, window, cx);
                                }
                                cx.notify();
                            }
                        }),
                    ),
                )
                .into_any_element()
        };

        // Module-specific sidebar body (filter + list)
        let body: AnyElement = if in_settings {
            views::settings::render_settings_sidebar(self, pal, cx)
        } else {
            match self.sidebar_module {
                SidebarModule::Knowledge => {
                    views::knowledge::render_knowledge_sidebar(self, pal, cx)
                }
                SidebarModule::Ssh => views::ssh::render_ssh_sidebar(self, pal, cx),
                SidebarModule::Database => views::database::render_database_sidebar(self, pal, cx),
                SidebarModule::Rdp => views::rdp::render_rdp_sidebar(self, pal, cx),
            }
        };

        // Bottom 44px footer: project selector + settings gear
        let proj_label = self.active_project_label();
        let hover_bg = pal.raise;
        let side_foot = h_flex()
            .flex_none()
            .w_full()
            .h(dim::BAR_H)
            .px(px(8.0))
            .gap(px(4.0))
            .items_center()
            .border_t_1()
            .border_color(pal.line)
            .child(
                h_flex()
                    .id("sb-project-btn")
                    .flex_1()
                    .min_w_0()
                    .h(dim::ROW_H)
                    .px(px(8.0))
                    .gap(px(8.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .text_size(px(13.0))
                    .text_color(pal.text_2)
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = !this.project_menu_open;
                        if next {
                            this.knowledge.close_popovers();
                        }
                        this.project_menu_open = next;
                        cx.notify();
                    }))
                    .child(icon_16(Icon::Folder, pal.text_3))
                    .child(div().flex_1().min_w_0().truncate().child(proj_label))
                    .child(icon_14(Icon::ChevronsUpDown, pal.text_3)),
            )
            .child(
                icon_btn_tip(
                    "sb-open-settings",
                    Icon::Settings,
                    in_settings,
                    "设置",
                    Some(if cfg!(target_os = "macos") { "⌘," } else { "⌃," }),
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.navigate_to(MainSection::Settings, cx);
                })),
            );

        v_flex()
            .flex_none()
            .w(px(self.sidebar_width))
            .h_full()
            .bg(pal.bg_0)
            .overflow_hidden()
            .child(side_top)
            .child(side_head)
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body),
            )
            .child(side_foot)
    }

    fn render_project_menu_overlay(
        &self,
        pal: &AtelierPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut rows = v_flex().w_full().gap(px(2.0));
        let all_on = self.active_project_id.is_none();
        rows = rows.child(
            ui::sidebar_row("pm-all", Some(Icon::Layers), "全部项目", None, all_on, pal).on_click(
                cx.listener(|this, _, _, cx| {
                    this.set_active_project(None);
                    this.project_menu_open = false;
                    cx.notify();
                }),
            ),
        );
        for (i, proj) in self.config.projects.iter().enumerate() {
            let pid = proj.id.clone();
            let on = self
                .active_project_id
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&proj.id));
            let meta = if proj.env == EnvironmentLevel::Prod {
                Some(SharedString::from("生产"))
            } else if !proj.display_name().eq_ignore_ascii_case(&proj.id) {
                Some(SharedString::from(proj.id.clone()))
            } else {
                None
            };
            rows = rows.child(
                ui::sidebar_row(
                    ("pm-item", i),
                    Some(Icon::Folder),
                    proj.display_name().to_owned(),
                    meta,
                    on,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_active_project(Some(pid.clone()));
                    this.project_menu_open = false;
                    cx.notify();
                })),
            );
        }
        rows = rows
            .child(div().w_full().h(px(1.0)).my(px(4.0)).bg(pal.line))
            .child(
                ui::sidebar_row(
                    "pm-manage",
                    Some(Icon::Settings),
                    "管理项目",
                    None,
                    false,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_project_management(cx);
                })),
            );

        div()
            .id("pm-backdrop")
            .absolute()
            .inset_0()
            .on_click(cx.listener(|this, _, _, cx| {
                this.project_menu_open = false;
                cx.notify();
            }))
            .child(
                div()
                    .id("pm-popover")
                    .absolute()
                    .left(px(8.0))
                    .bottom(px(50.0))
                    .w(px(232.0))
                    .max_h(px(280.0))
                    .p(px(4.0))
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_2)
                    .border_1()
                    .border_color(pal.line_2)
                    .shadow_lg()
                    .occlude()
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(rows)
                    .overflow_y_scrollbar(),
            )
    }

    // ------------------------------------------------------------------------
    // Top Cross-Module Tab Bar (`.bar`, 44px)
    // ------------------------------------------------------------------------

    pub fn effective_split_kinds(
        &self,
    ) -> (views::split::SplitPaneKind, views::split::SplitPaneKind) {
        let l = views::split::SplitPaneKind::from_key(&self.config.window_layout.split_left);
        let r_raw = views::split::SplitPaneKind::from_key(&self.config.window_layout.split_right);
        let r = if r_raw == l {
            match l {
                views::split::SplitPaneKind::Ssh => views::split::SplitPaneKind::Runbook,
                _ => views::split::SplitPaneKind::Ssh,
            }
        } else {
            r_raw
        };
        (l, r)
    }

    fn tab_descriptor(&self, sec: MainSection, cx: &Context<Self>) -> (Icon, String, bool) {
        match sec {
            MainSection::Launcher => (Icon::Home, "启动台".into(), false),
            MainSection::Split => {
                let (l, r) = self.effective_split_kinds();
                let has_ssh = l == views::split::SplitPaneKind::Ssh
                    || r == views::split::SplitPaneKind::Ssh;
                let has_db = l == views::split::SplitPaneKind::Database
                    || r == views::split::SplitPaneKind::Database;
                let ssh_prod = has_ssh
                    && self.ssh.active_tab().is_some_and(|t| {
                        t.env.eq_ignore_ascii_case("prod")
                            || t.env.eq_ignore_ascii_case("production")
                    });
                let db_prod = has_db
                    && self.database.current_connection().is_some_and(|c| {
                        c.config.env.eq_ignore_ascii_case("prod")
                            || c.config.env.eq_ignore_ascii_case("production")
                    });
                (
                    Icon::Columns2,
                    format!("{} · {}", l.label(), r.label()),
                    ssh_prod || db_prod,
                )
            }
            MainSection::KnowledgeSlot => {
                let mut label = self
                    .knowledge
                    .selected_parsed
                    .as_ref()
                    .map(|p| p.frontmatter.title.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "知识库".into());
                if self.knowledge.pane_mode != views::knowledge::KnowledgePaneMode::Reader
                    && self.knowledge.is_editor_dirty(cx)
                {
                    label.push_str(" ·");
                }
                (Icon::BookOpen, label, false)
            }
            MainSection::SshSlot => {
                if let Some(t) = self.ssh.active_tab() {
                    let is_prod = t.env.eq_ignore_ascii_case("prod")
                        || t.env.eq_ignore_ascii_case("production");
                    (Icon::Terminal, t.title.clone(), is_prod)
                } else {
                    (Icon::Terminal, "终端".into(), false)
                }
            }
            MainSection::Database => {
                if let Some(conn) = self.database.current_connection() {
                    let is_prod = conn.config.env.eq_ignore_ascii_case("prod")
                        || conn.config.env.eq_ignore_ascii_case("production");
                    (Icon::Database, conn.config.name.clone(), is_prod)
                } else {
                    (Icon::Database, "数据库".into(), false)
                }
            }
            MainSection::Rdp => {
                if let Some(host) = self.rdp.selected_asset() {
                    (Icon::Monitor, host.name.clone(), host.is_prod())
                } else {
                    (Icon::Monitor, "远程桌面".into(), false)
                }
            }
            MainSection::DevTools => (Icon::Wrench, "小工具".into(), false),
            MainSection::Settings | MainSection::ModuleStore => {
                (Icon::Settings, "设置".into(), false)
            }
        }
    }

    fn render_tab_bar(
        &self,
        pal: &AtelierPalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut bar = h_flex()
            .flex_none()
            .w_full()
            .h(dim::BAR_H)
            .pl(if self.sidebar_collapsed {
                px(16.0)
            } else {
                px(8.0)
            })
            .pr(px(12.0))
            .gap(px(8.0))
            .items_center()
            .border_b_1()
            .border_color(pal.line);

        // When sidebar is collapsed: show macOS traffic-light spacer + expand sidebar button
        if self.sidebar_collapsed {
            let mut lead = h_flex().flex_none().items_center().gap(px(12.0));
            if cfg!(target_os = "macos") {
                lead = lead.child(
                    div()
                        .w(px(64.0))
                        .h(dim::BAR_H)
                        .window_control_area(WindowControlArea::Drag),
                );
            }
            let sb_shortcut = if cfg!(target_os = "macos") {
                "⌘B"
            } else {
                "⌃⇧B"
            };
            lead = lead.child(
                icon_btn_tip(
                    "bar-expand-sb",
                    Icon::Sidebar,
                    false,
                    "展开侧栏",
                    Some(sb_shortcut),
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sidebar_collapsed = false;
                    if this.active_section != MainSection::Launcher {
                        this.user_sidebar_collapsed = false;
                    }
                    this.persist_window_layout();
                    cx.notify();
                })),
            );
            bar = bar.child(lead);
        }

        // Cross-module tabs (scrollable on narrow viewports so rightmost tabs are never unreachable)
        let mut tab_items = h_flex()
            .id("top-tabs-scroll")
            .flex_shrink()
            .min_w_0()
            .h_full()
            .gap(px(2.0))
            .items_center()
            .overflow_x_scroll();

        let app_weak_tabs = cx.entity().downgrade();
        for &sec in &self.open_tabs {
            let active = self.active_section == sec;
            let (ic, label, is_prod) = self.tab_descriptor(sec, cx);
            let bg = if active {
                pal.raise_2
            } else {
                Hsla::transparent_black()
            };
            let hover_bg = if active { pal.raise_2 } else { pal.raise };
            let fg = if active { pal.text_1 } else { pal.text_3 };
            let ic_col = if active { pal.text_2 } else { pal.text_3 };
            let can_close = sec != MainSection::Launcher;
            let tab_grp: SharedString = format!("top-tab-grp-{sec:?}").into();

            let mut tab = h_flex()
                .id(SharedString::from(format!("top-tab-{sec:?}")))
                .group(tab_grp.clone())
                .flex_shrink()
                .min_w(px(64.0))
                .max_w(px(196.0))
                .h(px(28.0))
                .px(px(10.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(bg)
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(fg)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.navigate_to(sec, cx);
                }))
                .when(can_close, |el| {
                    el.on_mouse_down(
                        MouseButton::Middle,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(sec, window, cx);
                        }),
                    )
                });

            if is_prod {
                tab = tab.child(prod_tick(pal));
            }
            tab = tab
                .child(icon_16(ic, ic_col))
                .child(div().flex_1().min_w_0().truncate().child(label.clone()));

            if can_close {
                let close_hover = pal.text_1;
                let close_grp: SharedString = format!("top-tab-x-grp-{sec:?}").into();
                let close_btn = div()
                    .id(SharedString::from(format!("top-tab-x-{sec:?}")))
                    .group(close_grp.clone())
                    .flex()
                    .flex_none()
                    .mr(px(-4.0))
                    .size(px(16.0))
                    .items_center()
                    .justify_center()
                    .rounded(px(4.0))
                    .text_color(pal.text_3)
                    .cursor_pointer()
                    .when(!active, |el| {
                        el.opacity(0.0)
                            .group_hover(tab_grp.clone(), |s| s.opacity(1.0))
                    })
                    .hover(move |s| s.text_color(close_hover))
                    .tooltip(ui::tip("关闭标签（也可中键点击）"))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.close_tab(sec, window, cx);
                    }))
                    .child(icon_14_hover(Icon::X, pal.text_3, close_grp, close_hover));
                tab = tab.child(close_btn);
            }

            let weak_ctx = app_weak_tabs.clone();
            let wrapped_tab = ui::with_context_menu_inline(
                SharedString::from(format!("top-tab-ctx-{sec:?}")),
                tab,
                move |mut menu, _window, _cx| {
                    if can_close {
                        let w1 = weak_ctx.clone();
                        menu = menu.item(PopupMenuItem::new("关闭标签").on_click(
                            move |_, window, cx| {
                                let _ = w1.update(cx, |this, cx| this.close_tab(sec, window, cx));
                            },
                        ));
                    }
                    let w2 = weak_ctx.clone();
                    menu = menu.item(PopupMenuItem::new("关闭其他标签").on_click(
                        move |_, _window, cx| {
                            let _ = w2.update(cx, |this, cx| this.close_other_tabs(sec, cx));
                        },
                    ));
                    let split_key = match sec {
                        MainSection::KnowledgeSlot => Some("knowledge"),
                        MainSection::SshSlot => Some("ssh"),
                        MainSection::Database => Some("database"),
                        _ => None,
                    };
                    if let Some(sk) = split_key {
                        let w3 = weak_ctx.clone();
                        menu = menu.separator().item(
                            PopupMenuItem::new("在分屏中并排打开").on_click(
                                move |_, _window, cx| {
                                    let _ = w3.update(cx, |this, cx| {
                                        this.config.window_layout.split_left = sk.into();
                                        if this
                                            .config
                                            .window_layout
                                            .split_right
                                            .eq_ignore_ascii_case(sk)
                                        {
                                            this.config.window_layout.split_right = if sk == "ssh" {
                                                "runbook".into()
                                            } else {
                                                "ssh".into()
                                            };
                                        }
                                        this.navigate_to(MainSection::Split, cx);
                                    });
                                },
                            ),
                        );
                    }
                    menu
                },
            );
            tab_items = tab_items.child(wrapped_tab);
        }

        let kbd_label = if cfg!(target_os = "macos") {
            "⌘K"
        } else {
            "⌃⇧K"
        };
        let split_kbd = if cfg!(target_os = "macos") {
            "⌘\\"
        } else {
            "⌃⇧\\"
        };

        let tabs_row = h_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .gap(px(4.0))
            .items_center()
            .overflow_hidden()
            .child(tab_items)
            .child(
                icon_btn_tip(
                    "bar-new-tab",
                    Icon::Plus,
                    false,
                    "打开或跳转",
                    Some(kbd_label),
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_palette_with_prefix("", window, cx);
                })),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(24.0))
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            );

        // Quick jump search capsule (216px)
        let jump_hover = pal.raise_2;
        let jump = h_flex()
            .id("bar-jump-palette")
            .flex_none()
            .w(px(216.0))
            .h(px(28.0))
            .pl(px(8.0))
            .pr(px(6.0))
            .gap(px(8.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .bg(pal.raise)
            .text_size(px(13.0))
            .text_color(pal.text_3)
            .cursor_pointer()
            .hover(move |s| s.bg(jump_hover))
            .tooltip(ui::tip_kbd("全局命令面板与搜索", kbd_label))
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_palette_with_prefix("", window, cx);
            }))
            .child(icon_16(Icon::Search, pal.text_3))
            .child(div().flex_1().min_w_0().truncate().child("搜索或跳转"))
            .child(kbd(kbd_label, pal));

        // Split toggle icon button
        let split_on = self.active_section == MainSection::Split;
        let split_btn = icon_btn_tip(
            "bar-split-toggle",
            Icon::Columns2,
            split_on,
            if split_on { "退出分屏" } else { "分屏并排" },
            Some(split_kbd),
            pal,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            if this.active_section == MainSection::Split {
                let prev = this.last_non_split_section;
                this.navigate_to(prev, cx);
            } else {
                this.navigate_to(MainSection::Split, cx);
            }
        }));

        bar = bar.child(tabs_row).child(jump).child(split_btn);

        // Windows / Linux window control buttons on the far right (`system.html` §09)
        if !cfg!(target_os = "macos") {
            let is_max = window.is_maximized();
            let h_bg = pal.raise;
            let d_bg = pal.danger;
            let mut controls = h_flex().flex_none().h_full().items_center().ml(px(4.0));

            let min_btn = div()
                .id("win-ctl-min")
                .flex()
                .size(px(28.0))
                .items_center()
                .justify_center()
                .rounded(dim::RAD_BTN)
                .text_color(pal.text_3)
                .cursor_pointer()
                .hover(move |s| s.bg(h_bg))
                .when(cfg!(target_os = "windows"), |el| {
                    el.window_control_area(WindowControlArea::Min)
                })
                .when(cfg!(target_os = "linux"), |el| {
                    el.on_click(|_, window, _| window.minimize_window())
                })
                .child("–");

            let max_btn = div()
                .id("win-ctl-max")
                .flex()
                .size(px(28.0))
                .items_center()
                .justify_center()
                .rounded(dim::RAD_BTN)
                .text_color(pal.text_3)
                .cursor_pointer()
                .hover(move |s| s.bg(h_bg))
                .when(cfg!(target_os = "windows"), |el| {
                    el.window_control_area(WindowControlArea::Max)
                })
                .when(cfg!(target_os = "linux"), |el| {
                    el.on_click(|_, window, _| window.zoom_window())
                })
                .child(if is_max { "❐" } else { "□" });

            let d_fg = pal.danger_fg;
            let close_btn = div()
                .id("win-ctl-close")
                .flex()
                .size(px(28.0))
                .items_center()
                .justify_center()
                .rounded(dim::RAD_BTN)
                .text_color(pal.text_3)
                .cursor_pointer()
                .hover(move |s| s.bg(d_bg).text_color(d_fg))
                .when(cfg!(target_os = "windows"), |el| {
                    el.window_control_area(WindowControlArea::Close)
                })
                .when(cfg!(target_os = "linux"), |el| {
                    el.on_click(|_, window, _| window.remove_window())
                })
                .child("×");

            controls = controls.child(min_btn).child(max_btn).child(close_btn);
            bar = bar.child(controls);
        }

        bar
    }

    // ------------------------------------------------------------------------
    // Bottom Status Bar (`.status`, 28px)
    // ------------------------------------------------------------------------

    fn render_status_bar(
        &self,
        m: &HostMetricsSnapshot,
        pal: &AtelierPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let hover_fg = pal.text_1;
        let vault_chip = h_flex()
            .id("status-vault")
            .flex_none()
            .whitespace_nowrap()
            .gap(px(6.0))
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.text_color(hover_fg))
            .on_click(cx.listener(|this, _, _, cx| {
                this.active_settings_tab = SettingsTab::Vault;
                this.navigate_to(MainSection::Settings, cx);
            }))
            .child(icon_14(
                if self.vault_locked {
                    Icon::Lock
                } else {
                    Icon::LockOpen
                },
                pal.text_3,
            ))
            .child(if self.vault_locked {
                "保险库已锁定"
            } else {
                "保险库已解锁"
            });

        let bar = status_bar(pal);
        match self.active_section {
            MainSection::Launcher => {
                let recent_tasks = self.tasks.snapshot();
                let running_tasks = recent_tasks
                    .iter()
                    .filter(|t| matches!(t.status, TaskStatus::Running { .. }))
                    .count();
                let failed_tasks = recent_tasks
                    .iter()
                    .take(10)
                    .filter(|t| matches!(t.status, TaskStatus::Failed(_)))
                    .count();
                let installed_cnt = self.installed_modules.len();
                let task_chip = h_flex()
                    .id("status-tasks")
                    .flex_none()
                    .whitespace_nowrap()
                    .gap(px(6.0))
                    .items_center()
                    .cursor_pointer()
                    .hover(move |s| s.text_color(hover_fg))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_settings_tab = SettingsTab::Diagnostics;
                        this.navigate_to(MainSection::Settings, cx);
                    }))
                    .child(status_dot(failed_tasks == 0, pal))
                    .child(if running_tasks > 0 {
                        format!("{running_tasks} 个后台任务进行中")
                    } else if failed_tasks > 0 {
                        format!("{failed_tasks} 个任务异常 · 点击诊断")
                    } else if installed_cnt > 0 {
                        format!("已安装 {installed_cnt} 个模块")
                    } else {
                        "工作台就绪".into()
                    });

                bar.child(task_chip)
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .font_family(mono_font_family())
                            .child(format!("内存 {:.1} MB", m.host_rss_mb)),
                    )
                    .when_some(self.active_status_banner(), |el, msg| {
                        el.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(pal.text_2)
                                .child(msg.to_string()),
                        )
                    })
                    .when(self.active_status_banner().is_none(), |el| {
                        el.child(div().flex_1())
                    })
                    .child(vault_chip)
            }

            MainSection::Split => {
                let (l, r) = self.effective_split_kinds();
                let has_kn = matches!(
                    l,
                    views::split::SplitPaneKind::Knowledge | views::split::SplitPaneKind::Runbook
                ) || matches!(
                    r,
                    views::split::SplitPaneKind::Knowledge | views::split::SplitPaneKind::Runbook
                );
                let has_db = l == views::split::SplitPaneKind::Database
                    || r == views::split::SplitPaneKind::Database;
                let has_ssh = l == views::split::SplitPaneKind::Ssh
                    || r == views::split::SplitPaneKind::Ssh;
                let kn_dirty = has_kn
                    && self.knowledge.pane_mode != views::knowledge::KnowledgePaneMode::Reader
                    && self.knowledge.is_editor_dirty(cx);

                let split_msg: Option<(String, bool)> = if let Some(b) = self.active_status_banner() {
                    Some((b.to_string(), false))
                } else if kn_dirty {
                    let sc = if cfg!(target_os = "macos") { "⌘S" } else { "⌃S" };
                    Some((format!("笔记未保存 · {sc} 保存"), true))
                } else if has_db
                    && !self.database.status_msg.is_empty()
                    && self.database.status_msg != "就绪"
                {
                    Some((self.database.status_msg.clone(), false))
                } else if has_ssh
                    && !self.ssh.status_msg.is_empty()
                    && self.ssh.status_msg != "就绪"
                    && self.ssh.status_msg != "已就绪"
                {
                    Some((self.ssh.status_msg.clone(), false))
                } else if has_kn
                    && !self.knowledge.status_msg.is_empty()
                    && self.knowledge.status_msg != "已保存"
                {
                    Some((self.knowledge.status_msg.clone(), false))
                } else {
                    None
                };

                bar.child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .child(format!("分屏 · {} / {}", l.label(), r.label())),
                )
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .child(format!("比例 {}%", self.config.window_layout.split_ratio_pct)),
                )
                .when_some(split_msg, |el, (msg, is_accent)| {
                    el.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(if is_accent { pal.accent_ink } else { pal.text_2 })
                            .child(msg),
                    )
                })
                .when(
                    self.active_status_banner().is_none()
                        && !kn_dirty
                        && !(has_db
                            && !self.database.status_msg.is_empty()
                            && self.database.status_msg != "就绪")
                        && !(has_ssh
                            && !self.ssh.status_msg.is_empty()
                            && self.ssh.status_msg != "就绪"
                            && self.ssh.status_msg != "已就绪")
                        && !(has_kn
                            && !self.knowledge.status_msg.is_empty()
                            && self.knowledge.status_msg != "已保存"),
                    |el| el.child(div().flex_1()),
                )
                .child(vault_chip)
            }

            MainSection::KnowledgeSlot => {
                let hl_count = self.knowledge.selected_highlights.len();
                let is_dirty = self.knowledge.pane_mode
                    != views::knowledge::KnowledgePaneMode::Reader
                    && self.knowledge.is_editor_dirty(cx);
                let chars = if self.knowledge.pane_mode
                    == views::knowledge::KnowledgePaneMode::Reader
                {
                    self.knowledge
                        .selected_parsed
                        .as_ref()
                        .map(|p| p.body.chars().filter(|c| !c.is_whitespace()).count())
                        .unwrap_or(0)
                } else {
                    self.knowledge
                        .editor_body_input
                        .read(cx)
                        .value()
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .count()
                };
                let left_el = if let Some(b) = self.active_status_banner() {
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(pal.text_2)
                        .child(b.to_string())
                } else if is_dirty {
                    let shortcut = if cfg!(target_os = "macos") { "⌘S" } else { "⌃S" };
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(pal.accent_ink)
                        .child(format!("未保存 · {shortcut} 保存"))
                } else {
                    let left_msg = if self.knowledge.status_msg.is_empty() {
                        "已保存".to_string()
                    } else {
                        self.knowledge.status_msg.clone()
                    };
                    div().flex_1().min_w_0().truncate().child(left_msg)
                };
                bar.child(left_el)
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .child(format!("{hl_count} 处划线")),
                    )
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .font_family(mono_font_family())
                            .child(format!("{} 字", format_thousands(chars))),
                    )
            }

            MainSection::SshSlot => {
                let active = self.ssh.active_tab();
                let conn_state = active
                    .map(|t| {
                        if t.is_alive() {
                            "已连接"
                        } else {
                            "未连接"
                        }
                    })
                    .unwrap_or("未连接");
                let via = active
                    .map(|t| {
                        if t.is_4a_bastion {
                            "经 4A 网关"
                        } else if t.is_remote() {
                            "直连 SSH"
                        } else {
                            "本机终端"
                        }
                    })
                    .unwrap_or("就绪");
                let mon = active
                    .map(|t| {
                        if t.is_4a_bastion {
                            "监控已暂停"
                        } else if t.monitor_policy.is_ok() {
                            "监控已开启"
                        } else {
                            "本机模式"
                        }
                    })
                    .unwrap_or("");
                let log_kb = active
                    .map(|t| format!("接收 {:.1} KB", t.bytes_received() as f64 / 1024.0))
                    .unwrap_or_else(|| "无输出".into());
                let has_log = active.is_some_and(|t| t.log_path.is_some());
                let metrics_text = active.and_then(|t| {
                    if t.is_4a_bastion
                        || t.metrics.probe_disabled_reason.is_some()
                        || t.metrics.mem_total_mb == 0
                    {
                        return None;
                    }
                    let mem_pct = (t.metrics.mem_used_mb as f64 / t.metrics.mem_total_mb as f64)
                        * 100.0;
                    Some(format!(
                        "CPU {:.0}% · 内存 {:.0}%",
                        t.metrics.cpu_pct, mem_pct
                    ))
                });
                let ssh_msg = self
                    .active_status_banner()
                    .map(str::to_string)
                    .or_else(|| {
                        (!self.ssh.status_msg.is_empty()
                            && self.ssh.status_msg != "就绪"
                            && self.ssh.status_msg != "已就绪")
                            .then(|| self.ssh.status_msg.clone())
                    });
                let has_ssh_msg = ssh_msg.is_some();
                bar.child(div().flex_none().whitespace_nowrap().child(conn_state))
                    .child(div().flex_none().whitespace_nowrap().child(via))
                    .when(!mon.is_empty(), |el| {
                        el.child(div().flex_none().whitespace_nowrap().child(mon))
                    })
                    .when_some(metrics_text, |el, mt| {
                        el.child(
                            div()
                                .flex_none()
                                .whitespace_nowrap()
                                .font_family(mono_font_family())
                                .child(mt),
                        )
                    })
                    .when(has_log, |el| {
                        el.child(div().flex_none().whitespace_nowrap().child("日志已记录"))
                    })
                    .when_some(ssh_msg, |el, msg| {
                        el.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(pal.text_2)
                                .child(msg),
                        )
                    })
                    .when(!has_ssh_msg, |el| el.child(div().flex_1()))
                    .child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .font_family(mono_font_family())
                            .child(log_kb),
                    )
                    .child(div().flex_none().whitespace_nowrap().child("UTF-8"))
            }

            MainSection::Database => {
                let conn = self.database.current_connection();
                let cname = conn
                    .map(|c| c.config.name.clone())
                    .unwrap_or_else(|| "未选择连接".into());
                let engine: String = conn
                    .map(|c| match c.config.driver_id.as_str() {
                        "drv-postgres" => "PostgreSQL".into(),
                        "drv-mysql" => "MySQL".into(),
                        "drv-sqlite" => "SQLite".into(),
                        "drv-redis" => "Redis".into(),
                        "drv-clickhouse" => "ClickHouse".into(),
                        "drv-mongodb" => "MongoDB".into(),
                        other => other.to_string(),
                    })
                    .unwrap_or_else(|| "SQLite".into());
                let has_tunnel = conn.is_some_and(|c| c.config.ssh_tunnel_host_id.is_some());
                let ro = self
                    .database
                    .workbench
                    .toggles(&self.database.selected_conn_id)
                    .read_only_lock;
                let res_metrics = self
                    .database
                    .current_result
                    .as_ref()
                    .map(|r| format!("{} 行 · {} ms", format_thousands(r.rows.len()), r.elapsed_ms));
                let db_msg = self
                    .active_status_banner()
                    .map(str::to_string)
                    .or_else(|| {
                        (!self.database.status_msg.is_empty()
                            && self.database.status_msg != "就绪")
                            .then(|| self.database.status_msg.clone())
                    });
                let has_db_msg = db_msg.is_some();
                bar.child(
                    div()
                        .flex_none()
                        .max_w(px(180.0))
                        .truncate()
                        .child(cname),
                )
                .child(div().flex_none().whitespace_nowrap().child(engine))
                .when(has_tunnel, |el| {
                    el.child(div().flex_none().whitespace_nowrap().child("经 SSH 隧道"))
                })
                .when_some(db_msg, |el, msg| {
                    el.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(pal.text_2)
                            .child(msg),
                    )
                })
                .when(!has_db_msg, |el| el.child(div().flex_1()))
                .when(ro, |el| {
                    el.child(div().flex_none().whitespace_nowrap().child("只读事务"))
                })
                .when_some(res_metrics, |el, rm| {
                    el.child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .font_family(mono_font_family())
                            .child(rm),
                    )
                })
            }

            MainSection::Rdp => {
                let live = self.rdp.connected_session_count();
                let total = self.rdp.active_sessions.len();
                let share_label = if self.rdp.folder_policy.is_enabled() {
                    "共享目录已开启（仅当前主机）"
                } else {
                    "共享目录已关闭"
                };
                let left = if live > 0 {
                    format!("{live} 个远程桌面已连接")
                } else if total > 0 {
                    format!("{total} 个远程窗口打开中")
                } else {
                    "就绪".into()
                };
                bar.child(div().flex_none().whitespace_nowrap().child(left))
                    .when_some(self.active_status_banner(), |el, msg| {
                        el.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(pal.text_2)
                                .child(msg.to_string()),
                        )
                    })
                    .when(self.active_status_banner().is_none(), |el| {
                        el.child(div().flex_1())
                    })
                    .child(div().flex_none().whitespace_nowrap().child(share_label))
            }

            MainSection::DevTools => {
                let banner = self.active_status_banner().map(str::to_string);
                let has_b = banner.is_some();
                if self.active_devtool == DevToolKind::Http {
                    bar.child(div().flex_none().whitespace_nowrap().child("接口调试"))
                        .child(div().flex_none().whitespace_nowrap().child("遵循系统代理与直连规则"))
                        .when_some(banner, |el, msg| {
                            el.child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(pal.text_2)
                                    .child(msg),
                            )
                        })
                        .when(!has_b, |el| el.child(div().flex_1()))
                        .child(div().flex_none().whitespace_nowrap().child("UTF-8"))
                } else {
                    bar.child(div().flex_none().whitespace_nowrap().child("本机运算"))
                        .child(div().flex_none().whitespace_nowrap().child("离线可用"))
                        .when_some(banner, |el, msg| {
                            el.child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(pal.text_2)
                                    .child(msg),
                            )
                        })
                        .when(!has_b, |el| el.child(div().flex_1()))
                        .child(div().flex_none().whitespace_nowrap().child("UTF-8"))
                }
            }

            MainSection::Settings | MainSection::ModuleStore => {
                let banner = self.active_status_banner().map(str::to_string);
                let has_b = banner.is_some();
                bar.child(
                    h_flex()
                        .flex_none()
                        .whitespace_nowrap()
                        .gap(px(6.0))
                        .items_center()
                        .child(icon_14(Icon::Atelier, pal.text_3))
                        .child(concat!("Atelier ", env!("CARGO_PKG_VERSION"))),
                )
                .when_some(banner, |el, msg| {
                    el.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(pal.text_2)
                            .child(msg),
                    )
                })
                .when(!has_b, |el| el.child(div().flex_1()))
                .child(vault_chip)
            }
        }
    }

    // ------------------------------------------------------------------------
    // Command Palette Overlay (`docs/design/src/kit.mjs` + `palette.html`)
    // ------------------------------------------------------------------------

    pub fn rebuild_palette_entries(&mut self) {
        let q_raw = self.search_query.trim().to_string();
        let (mode_prefix, q_body) = if let Some(rest) = q_raw.strip_prefix('/') {
            (Some('/'), rest.trim().to_lowercase())
        } else if let Some(rest) = q_raw.strip_prefix('@') {
            (Some('@'), rest.trim().to_lowercase())
        } else if let Some(rest) = q_raw.strip_prefix('#') {
            (Some('#'), rest.trim().to_lowercase())
        } else if let Some(rest) = q_raw.strip_prefix('>') {
            (Some('>'), rest.trim().to_lowercase())
        } else {
            (None, q_raw.to_lowercase())
        };

        let mut entries: Vec<PaletteEntry> = Vec::new();

        // 1. 场景与项目切换
        if matches!(mode_prefix, None | Some('>')) {
            for (i, p) in self.config.presets.iter().enumerate() {
                if q_body.is_empty()
                    || p.name.to_lowercase().contains(&q_body)
                    || p.description.to_lowercase().contains(&q_body)
                    || "分屏 场景 runbook".contains(&q_body)
                {
                    let meta = if p.description.is_empty() {
                        "工作场景".into()
                    } else {
                        p.description.chars().take(24).collect()
                    };
                    entries.push(PaletteEntry {
                        group: "场景",
                        id: SharedString::from(format!("pal-preset-{i}")),
                        icon: Icon::Columns2,
                        title: p.name.clone(),
                        meta,
                        env: None,
                        target: PaletteEntryTarget::Preset(p.id.clone()),
                    });
                }
            }

            if !q_body.is_empty() || mode_prefix == Some('>') {
                if self.active_project_id.is_some()
                    && (q_body.is_empty() || "全部项目 清除筛选 project".contains(&q_body))
                {
                    entries.push(PaletteEntry {
                        group: "项目",
                        id: SharedString::from("pal-proj-all"),
                        icon: Icon::Layers,
                        title: "全部项目".into(),
                        meta: "取消项目筛选".into(),
                        env: None,
                        target: PaletteEntryTarget::SwitchProject(None),
                    });
                }
                for (i, proj) in self.config.projects.iter().enumerate() {
                    if q_body.is_empty()
                        || proj.id.to_lowercase().contains(&q_body)
                        || proj.name.to_lowercase().contains(&q_body)
                        || proj.description.to_lowercase().contains(&q_body)
                        || proj.tags.iter().any(|t| t.to_lowercase().contains(&q_body))
                        || "项目 project".contains(&q_body)
                    {
                        let counts = self.project_asset_counts(&proj.id).summary_line();
                        let meta = if counts.is_empty() {
                            proj.id.clone()
                        } else {
                            counts
                        };
                        let env = match proj.env {
                            EnvironmentLevel::Prod => Some("prod".into()),
                            EnvironmentLevel::Staging => Some("staging".into()),
                            EnvironmentLevel::Dev => None,
                        };
                        entries.push(PaletteEntry {
                            group: "项目",
                            id: SharedString::from(format!("pal-proj-{i}")),
                            icon: Icon::Folder,
                            title: proj.display_name().to_owned(),
                            meta,
                            env,
                            target: PaletteEntryTarget::SwitchProject(Some(proj.id.clone())),
                        });
                    }
                }
            }
        }

        // 2. 知识库（Stage-1 标题 + Stage-2 全文 FTS5 深度命中，仅在打开或改词时执行一次）
        if matches!(mode_prefix, None | Some('/')) {
            let mut seen_ids = std::collections::HashSet::new();
            let mut kn_count = 0usize;
            let active_proj = self.active_project_id.as_deref();
            let mut kn_candidates: Vec<_> = self
                .knowledge
                .all_docs
                .iter()
                .filter(|d| {
                    q_body.is_empty()
                        || d.title.to_lowercase().contains(&q_body)
                        || d.rel_path.to_lowercase().contains(&q_body)
                        || d.project.to_lowercase().contains(&q_body)
                })
                .collect();
            if active_proj.is_some() {
                kn_candidates.sort_by_key(|d| {
                    let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
                    usize::from(!project_matches(dp, active_proj))
                });
            }
            for d in kn_candidates {
                if seen_ids.insert(d.id.clone()) {
                    let ic = if d.ai_exclude {
                        Icon::EyeOff
                    } else {
                        Icon::BookOpen
                    };
                    let meta = if d.ai_exclude {
                        "仅本机".to_string()
                    } else {
                        match d.kind {
                            mod_knowledge::model::KnowledgeKind::Runbook => "Runbook".into(),
                            mod_knowledge::model::KnowledgeKind::Clip => "剪藏".into(),
                            mod_knowledge::model::KnowledgeKind::Feed => "订阅".into(),
                            _ => "笔记".into(),
                        }
                    };
                    entries.push(PaletteEntry {
                        group: "知识库",
                        id: SharedString::from(format!("pal-kn-{kn_count}")),
                        icon: ic,
                        title: d.title.clone(),
                        meta,
                        env: None,
                        target: PaletteEntryTarget::KnowledgeDoc(d.id.clone()),
                    });
                    kn_count += 1;
                    if kn_count >= 5 {
                        break;
                    }
                }
            }

            if !q_body.is_empty()
                && kn_count < 8
                && let Some(idx) = &self.knowledge.index
                && let Ok(fts_hits) = idx.search_lexical(&q_body, 6)
            {
                for hit in fts_hits {
                    if seen_ids.insert(hit.doc_id.clone()) {
                        let ic = if hit.ai_exclude {
                            Icon::EyeOff
                        } else {
                            Icon::FileText
                        };
                        let meta = if hit.ai_exclude {
                            "正文命中 · 仅本机".to_string()
                        } else {
                            "正文全文命中".to_string()
                        };
                        entries.push(PaletteEntry {
                            group: "知识库",
                            id: SharedString::from(format!("pal-kn-{kn_count}")),
                            icon: ic,
                            title: hit.title,
                            meta,
                            env: None,
                            target: PaletteEntryTarget::KnowledgeDoc(hit.doc_id),
                        });
                        kn_count += 1;
                        if kn_count >= 8 {
                            break;
                        }
                    }
                }
            }
        }

        // 3. 指令、SSH 主机与 RDP 远程桌面
        if matches!(mode_prefix, None | Some('@')) {
            for (i, s) in self
                .knowledge
                .ssh_quick_commands()
                .iter()
                .filter(|s| {
                    q_body.is_empty()
                        || s.title.to_lowercase().contains(&q_body)
                        || s.code.to_lowercase().contains(&q_body)
                })
                .take(3)
                .enumerate()
            {
                let rendered = s.render_command(&std::collections::BTreeMap::new());
                entries.push(PaletteEntry {
                    group: "指令",
                    id: SharedString::from(format!("pal-cmd-{i}")),
                    icon: Icon::Terminal,
                    title: s.title.clone(),
                    meta: "填入终端草稿".into(),
                    env: None,
                    target: PaletteEntryTarget::SshCommand {
                        title: s.title.clone(),
                        rendered,
                    },
                });
            }

            let active_proj = self.active_project_id.as_deref();
            let mut ssh_hits: Vec<_> = self
                .ssh
                .store
                .hosts
                .iter()
                .filter(|h| {
                    q_body.is_empty()
                        || h.name.to_lowercase().contains(&q_body)
                        || h.hostname.to_lowercase().contains(&q_body)
                        || h.group.to_lowercase().contains(&q_body)
                        || h.project_id
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(&q_body))
                })
                .collect();
            if active_proj.is_some() {
                ssh_hits.sort_by_key(|h| {
                    usize::from(!project_matches(h.project_id.as_deref(), active_proj))
                });
            }
            for (i, h) in ssh_hits.into_iter().take(4).enumerate() {
                entries.push(PaletteEntry {
                    group: "主机",
                    id: SharedString::from(format!("pal-ssh-{i}")),
                    icon: Icon::Terminal,
                    title: h.name.clone(),
                    meta: format!("{}@{}", h.username, h.hostname),
                    env: Some(h.env.clone()),
                    target: PaletteEntryTarget::SshHost(h.id.clone()),
                });
            }

            let mut rdp_hits: Vec<_> = self
                .rdp
                .store
                .hosts
                .iter()
                .filter(|h| {
                    q_body.is_empty()
                        || h.name.to_lowercase().contains(&q_body)
                        || h.hostname.to_lowercase().contains(&q_body)
                        || h.group.to_lowercase().contains(&q_body)
                        || h.project_id
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(&q_body))
                })
                .collect();
            if active_proj.is_some() {
                rdp_hits.sort_by_key(|h| {
                    usize::from(!project_matches(h.project_id.as_deref(), active_proj))
                });
            }
            for (i, h) in rdp_hits.into_iter().take(3).enumerate() {
                entries.push(PaletteEntry {
                    group: "远程桌面",
                    id: SharedString::from(format!("pal-rdp-{i}")),
                    icon: Icon::Monitor,
                    title: h.name.clone(),
                    meta: format!("{}:{}", h.hostname, h.port),
                    env: Some(h.env.clone()),
                    target: PaletteEntryTarget::RdpHost(h.id.clone()),
                });
            }
        }

        // 4. 数据库与库表/列
        if matches!(mode_prefix, None | Some('#')) {
            let active_proj = self.active_project_id.as_deref();
            let mut db_hits: Vec<_> = self
                .database
                .connections
                .iter()
                .filter(|c| {
                    q_body.is_empty()
                        || c.config.name.to_lowercase().contains(&q_body)
                        || c.config.driver_id.to_lowercase().contains(&q_body)
                        || c.config
                            .project_id
                            .as_deref()
                            .is_some_and(|p| p.to_lowercase().contains(&q_body))
                })
                .collect();
            if active_proj.is_some() {
                db_hits.sort_by_key(|c| {
                    usize::from(!project_matches(c.config.project_id.as_deref(), active_proj))
                });
            }
            for (i, c) in db_hits.into_iter().take(4).enumerate() {
                let engine = c.config.driver_id.trim_start_matches("drv-").to_uppercase();
                entries.push(PaletteEntry {
                    group: "数据库",
                    id: SharedString::from(format!("pal-db-{i}")),
                    icon: Icon::Database,
                    title: c.config.name.clone(),
                    meta: engine,
                    env: Some(c.config.env.clone()),
                    target: PaletteEntryTarget::DbConn(c.config.id.clone()),
                });
            }
            if !q_body.is_empty() {
                for (i, hit) in self
                    .database
                    .workbench
                    .find_in_db(&q_body, 6)
                    .into_iter()
                    .take(5)
                    .enumerate()
                {
                    let label = match &hit.column {
                        Some(col) => format!("{}.{}", hit.table, col),
                        None => hit.table.clone(),
                    };
                    entries.push(PaletteEntry {
                        group: "库表与列",
                        id: SharedString::from(format!("pal-dbobj-{i}")),
                        icon: Icon::Table,
                        title: label,
                        meta: hit.connection_name,
                        env: None,
                        target: PaletteEntryTarget::DbTable {
                            conn_id: hit.connection_id,
                            table_name: hit.table,
                        },
                    });
                }
            }
        }

        // 5. 动作 (>)
        if mode_prefix == Some('>') {
            let actions: &[(&'static str, Icon, &'static str)] = &[
                ("projects", Icon::Folder, "管理项目"),
                ("theme", Icon::Sun, "切换深色 / 浅色主题"),
                ("split", Icon::Columns2, "切换分屏工作区"),
                ("mcp", Icon::Plug, "打开本地 MCP 服务设置"),
                ("ai", Icon::MessageSquare, "管理 AI 模型服务"),
                ("http", Icon::Globe, "打开 HTTP 接口调试器"),
                ("cron", Icon::History, "打开 Cron 表达式预览"),
                ("settings", Icon::Settings, "打开设置"),
                ("tools", Icon::Wrench, "打开小工具"),
            ];
            for &(key, ic, label) in actions {
                if q_body.is_empty() || label.to_lowercase().contains(&q_body) || key.contains(&q_body) {
                    entries.push(PaletteEntry {
                        group: "动作",
                        id: SharedString::from(format!("pal-act-{key}")),
                        icon: ic,
                        title: label.into(),
                        meta: "动作".into(),
                        env: None,
                        target: PaletteEntryTarget::AppAction(key),
                    });
                }
            }
        }

        self.palette_entries = entries;
        if self.palette_entries.is_empty()
            || self.palette_selected_idx >= self.palette_entries.len()
        {
            self.palette_selected_idx = 0;
        }
    }

    pub fn execute_palette_selection(
        &mut self,
        in_split: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(entry) = self.palette_entries.get(self.palette_selected_idx).cloned() {
            self.execute_palette_entry(entry.target, in_split, window, cx);
        }
    }

    pub fn execute_palette_entry(
        &mut self,
        target: PaletteEntryTarget,
        in_split: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.palette_open = false;
        window.focus(&self.focus_handle);
        match target {
            PaletteEntryTarget::Preset(pid) => {
                self.apply_workspace_preset(&pid, cx);
            }
            PaletteEntryTarget::SwitchProject(pid) => {
                self.set_active_project(pid);
                let lbl = self.active_project_label();
                self.set_status_banner(format!("已切换项目筛选：{lbl}"));
            }
            PaletteEntryTarget::KnowledgeDoc(doc_id) => {
                self.knowledge.select_document(&doc_id, window, cx);
                if let Some(d) = self.knowledge.all_docs.iter().find(|d| d.id == doc_id) {
                    self.record_recent(RecentActivityItem {
                        key: format!("kn:{}", d.id),
                        icon: if d.ai_exclude { Icon::EyeOff } else { Icon::BookOpen },
                        title: d.title.clone(),
                        meta: match d.kind {
                            mod_knowledge::model::KnowledgeKind::Runbook => "Runbook".into(),
                            mod_knowledge::model::KnowledgeKind::Clip => "剪藏".into(),
                            mod_knowledge::model::KnowledgeKind::Feed => "订阅".into(),
                            _ => "笔记".into(),
                        },
                        env: None,
                        target: RecentActivityTarget::KnowledgeDoc(d.id.clone()),
                    });
                }
                if in_split {
                    self.config.window_layout.split_left = "knowledge".into();
                    if self.config.window_layout.split_right.eq_ignore_ascii_case("knowledge") {
                        self.config.window_layout.split_right = "ssh".into();
                    }
                    self.navigate_to(MainSection::Split, cx);
                } else {
                    self.navigate_to(MainSection::KnowledgeSlot, cx);
                }
            }
            PaletteEntryTarget::SshCommand { title, rendered } => {
                self.dispatch_runbook_to_ssh(&rendered, &title, window, cx);
            }
            PaletteEntryTarget::SshHost(hid) => {
                self.open_ssh_host(&hid, cx);
                window.focus(&self.ssh.canvas_focus);
                if in_split {
                    self.config.window_layout.split_right = "ssh".into();
                    if self.config.window_layout.split_left.eq_ignore_ascii_case("ssh") {
                        self.config.window_layout.split_left = "runbook".into();
                    }
                    self.navigate_to(MainSection::Split, cx);
                }
            }
            PaletteEntryTarget::RdpHost(hid) => {
                self.rdp.select_host(&hid, window, cx);
                if let Some(h) = self.rdp.store.hosts.iter().find(|h| h.id == hid) {
                    self.record_recent(RecentActivityItem {
                        key: format!("rdp:{}", h.id),
                        icon: Icon::Monitor,
                        title: h.name.clone(),
                        meta: format!("{}:{}", h.hostname, h.port),
                        env: Some(h.env.clone()),
                        target: RecentActivityTarget::RdpHost(h.id.clone()),
                    });
                }
                self.navigate_to(MainSection::Rdp, cx);
            }
            PaletteEntryTarget::DbConn(cid) => {
                if let Some(c) = self.database.connections.iter().find(|c| c.config.id == cid) {
                    self.record_recent(RecentActivityItem {
                        key: format!("db:{}", c.config.id),
                        icon: Icon::Database,
                        title: c.config.name.clone(),
                        meta: c.config.driver_id.trim_start_matches("drv-").to_uppercase(),
                        env: Some(c.config.env.clone()),
                        target: RecentActivityTarget::DbConn(c.config.id.clone()),
                    });
                }
                self.db_select_connection(cid, cx);
                if in_split {
                    self.config.window_layout.split_left = "database".into();
                    if self.config.window_layout.split_right.eq_ignore_ascii_case("database") {
                        self.config.window_layout.split_right = "knowledge".into();
                    }
                    self.navigate_to(MainSection::Split, cx);
                } else {
                    self.navigate_to(MainSection::Database, cx);
                }
            }
            PaletteEntryTarget::DbTable {
                conn_id,
                table_name,
            } => {
                if self.database.selected_conn_id != conn_id {
                    self.db_select_connection(conn_id, cx);
                }
                self.db_open_table(table_name, window, cx);
                if in_split {
                    self.config.window_layout.split_left = "database".into();
                    if self.config.window_layout.split_right.eq_ignore_ascii_case("database") {
                        self.config.window_layout.split_right = "knowledge".into();
                    }
                    self.navigate_to(MainSection::Split, cx);
                } else {
                    self.navigate_to(MainSection::Database, cx);
                }
            }
            PaletteEntryTarget::AppAction(key) => match key {
                "projects" => self.open_project_management(cx),
                "theme" => self.toggle_theme_mode(window, cx),
                "split" => self.navigate_to(MainSection::Split, cx),
                "mcp" => {
                    self.active_settings_tab = SettingsTab::Mcp;
                    self.navigate_to(MainSection::Settings, cx);
                }
                "ai" => {
                    self.active_settings_tab = SettingsTab::RemoteAi;
                    self.navigate_to(MainSection::Settings, cx);
                }
                "http" => {
                    self.switch_devtool(DevToolKind::Http, window, cx);
                    self.navigate_to(MainSection::DevTools, cx);
                }
                "cron" => {
                    self.switch_devtool(DevToolKind::Cron, window, cx);
                    self.navigate_to(MainSection::DevTools, cx);
                }
                "settings" => self.navigate_to(MainSection::Settings, cx),
                "tools" => self.navigate_to(MainSection::DevTools, cx),
                _ => {}
            },
        }
        cx.notify();
    }

    fn render_command_palette_overlay(
        &self,
        pal: &AtelierPalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut list = v_flex().w_full().pb(px(4.0));
        let mut last_group: Option<&'static str> = None;

        for (idx, entry) in self.palette_entries.iter().enumerate() {
            if last_group != Some(entry.group) {
                last_group = Some(entry.group);
                list = list.child(
                    div()
                        .pt(px(12.0))
                        .pb(px(4.0))
                        .px(px(16.0))
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(entry.group),
                );
            }
            let selected = idx == self.palette_selected_idx;
            let bg = if selected {
                pal.raise_2
            } else {
                Hsla::transparent_black()
            };
            let hover_bg = pal.raise_2;
            let target = entry.target.clone();
            list = list.child(
                h_flex()
                    .id(entry.id.clone())
                    .h(px(40.0))
                    .mx(px(8.0))
                    .px(px(8.0))
                    .gap(px(12.0))
                    .items_center()
                    .rounded(dim::RAD_ROW)
                    .bg(bg)
                    .text_size(px(13.0))
                    .text_color(pal.text_1)
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.execute_palette_entry(target.clone(), false, window, cx);
                    }))
                    .child(icon_16(entry.icon, pal.text_3))
                    .child(div().flex_1().min_w_0().truncate().child(entry.title.clone()))
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(10.0))
                            .items_center()
                            .child(
                                div()
                                    .whitespace_nowrap()
                                    .text_size(px(12.0))
                                    .text_color(pal.text_3)
                                    .child(entry.meta.clone()),
                            )
                            .when_some(
                                entry.env.as_deref().and_then(|e| ui::env_badge(e, pal)),
                                |el, b| el.child(b),
                            )
                            .when(selected, |el| el.child(kbd("⏎", pal))),
                    ),
            );
        }

        if self.palette_entries.is_empty() {
            list = list.child(
                div()
                    .px(px(16.0))
                    .py(px(24.0))
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("没有找到匹配的结果"),
            );
        }

        let vh: f32 = window.viewport_size().height.into();
        let top_pad = (vh * 0.12).clamp(24.0, 96.0);
        let max_modal_h = (vh - top_pad - 24.0).clamp(260.0, 520.0);
        let foot_hover = pal.text_1;
        let prefix_hint = |id: &'static str, pfx: &'static str, lbl: &'static str| {
            h_flex()
                .id(id)
                .flex_none()
                .whitespace_nowrap()
                .gap(px(6.0))
                .items_center()
                .cursor_pointer()
                .hover(move |s| s.text_color(foot_hover))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.open_palette_with_prefix(pfx, window, cx);
                }))
                .child(kbd(pfx, pal))
                .child(lbl)
        };

        let pal_modal = v_flex()
            .id("palette-modal")
            .key_context("CommandPalette")
            .on_action(cx.listener(|this, _: &PaletteMoveUp, _, cx| {
                let len = this.palette_entries.len();
                if len > 0 {
                    this.palette_selected_idx = if this.palette_selected_idx == 0 {
                        len - 1
                    } else {
                        this.palette_selected_idx - 1
                    };
                    this.scroll_palette_to_selected();
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &PaletteMoveDown, _, cx| {
                let len = this.palette_entries.len();
                if len > 0 {
                    this.palette_selected_idx = (this.palette_selected_idx + 1) % len;
                    this.scroll_palette_to_selected();
                    cx.notify();
                }
            }))
            .w_full()
            .max_w(dim::PALETTE_W)
            .mx(px(24.0))
            .max_h(px(max_modal_h))
            .rounded(px(14.0))
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line_2)
            .shadow_lg()
            .overflow_hidden()
            .occlude()
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                h_flex()
                    .flex_none()
                    .h(px(52.0))
                    .px(px(16.0))
                    .gap(px(12.0))
                    .items_center()
                    .border_b_1()
                    .border_color(pal.line)
                    .child(icon_18(Icon::Search, pal.text_3))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .items_center()
                            .child(
                                ui::bare_input(&self.search_input)
                                    .text_size(px(15.0))
                                    .line_height(px(24.0)),
                            ),
                    )
                    .child(
                        div()
                            .id("pal-esc")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.close_palette(window, cx);
                            }))
                            .child(kbd("esc", pal)),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h(px(100.0))
                    .overflow_hidden()
                    .child(
                        div()
                            .id("pal-results-scroll")
                            .size_full()
                            .track_scroll(&self.palette_scroll)
                            .overflow_y_scroll()
                            .child(list),
                    )
                    .vertical_scrollbar(&self.palette_scroll),
            )
            .child(
                h_flex()
                    .flex_none()
                    .h(px(40.0))
                    .px(px(16.0))
                    .gap(px(14.0))
                    .items_center()
                    .overflow_hidden()
                    .border_t_1()
                    .border_color(pal.line)
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(prefix_hint("pal-f-kn", "/", "知识"))
                    .child(prefix_hint("pal-f-ssh", "@", "主机"))
                    .child(prefix_hint("pal-f-db", "#", "数据库"))
                    .child(prefix_hint("pal-f-act", ">", "动作"))
                    .child(div().flex_1())
                    .child(
                        h_flex()
                            .flex_none()
                            .whitespace_nowrap()
                            .gap(px(4.0))
                            .items_center()
                            .child(kbd("↑↓", pal))
                            .child(kbd(if cfg!(target_os = "macos") { "⌘⏎" } else { "⌃⏎" }, pal))
                            .child(div().ml(px(2.0)).child("分屏打开")),
                    ),
            );

        div()
            .id("palette-scrim")
            .absolute()
            .inset_0()
            .bg(pal.scrim)
            .flex()
            .items_start()
            .justify_center()
            .pt(px(top_pad))
            .occlude()
            .on_click(cx.listener(|this, _, window, cx| {
                this.close_palette(window, cx);
            }))
            .child(pal_modal)
    }
}

impl Focusable for AtelierApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for AtelierApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.last_idle_check.elapsed() >= Duration::from_secs(5) {
            self.last_idle_check = Instant::now();
            self.sync_vault_state();
            // Periodic background auto-sync check (with 60s failure backoff; supports LocalFolder, GitRepo & WebDAV)
            let backoff_ok = self
                .last_auto_sync_attempt
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
            let webdav_ready = self.sync.backend != views::settings_sync::SyncBackendTab::WebDav
                || (!self.config.sync.webdav_url.trim().is_empty()
                    && self.config.sync.webdav_password_secret_id.is_some());
            let backend_creds_ready = if self.sync.backend
                == views::settings_sync::SyncBackendTab::AtelierServer
            {
                self.config.sync.is_server_bound()
            } else {
                self.config.sync.passphrase_secret_id.is_some() && webdav_ready
            };
            if !self.sync.busy
                && backoff_ok
                && !self.vault_locked
                && self.config.sync.auto_sync_interval_mins > 0
                && backend_creds_ready
                && atelier_sync::should_auto_sync(
                    self.config.sync.last_synced_at,
                    self.config.sync.auto_sync_interval_mins,
                    chrono::Utc::now(),
                )
            {
                self.last_auto_sync_attempt = Some(Instant::now());
                self.sync_push_auto_background(cx);
            }
        }
        // Keep persisted window geometry reasonably up to date without writing on every frame.
        let vp = window.viewport_size();
        let vp_w: f32 = vp.width.into();
        let vp_h: f32 = vp.height.into();
        if vp_w >= 960.0 && vp_h >= 640.0 {
            self.config.window_layout.width = vp_w;
            self.config.window_layout.height = vp_h;
        }
        self.rdp.prune_closed_sessions();
        self.mcp_sync_knowledge_space();

        self.knowledge.drain_async_events(window, cx);
        views::knowledge::share_drawer::drain_share_events(self);
        self.ssh.drain_async_events(window, cx);
        self.database.drain_async_events(window, cx);
        self.drain_sync_events(window, cx);
        self.ai_settings.drain_async_events(&self.tasks);
        let db_hub = self.database.workbench.hub().clone();
        self.store_state.drain_async_events(
            &mut self.registry,
            &mut self.installed_modules,
            &mut self.store_status_msg,
            &self.tasks,
            &db_hub,
        );
        self.devtools_extra.drain_async_events(
            self.active_devtool,
            &mut self.devtool_output,
            window,
            cx,
        );
        if let Some((title, sql)) = self.pending_db_sql.take() {
            self.database
                .load_sql_draft(&sql, format!("来自 Runbook「{title}」"), window, cx);
        }
        if matches!(self.active_section, MainSection::SshSlot | MainSection::Split) {
            let sb_w = if self.sidebar_collapsed {
                0.0
            } else {
                self.sidebar_width
            };
            let avail_w = if self.active_section == MainSection::Split {
                let left_ratio =
                    (f32::from(self.config.window_layout.split_ratio_pct.clamp(20, 80))) / 100.0;
                (vp_w - sb_w - 48.0).max(320.0) * (1.0 - left_ratio)
            } else {
                (vp_w - sb_w - 48.0).max(320.0)
            };
            let compose_h = if self.ssh.compose_collapsed { 44.0 } else { 156.0 };
            let avail_h = (vp_h - 44.0 - compose_h - 28.0).max(200.0);
            self.ssh.sync_viewport_pty_size(
                avail_w,
                avail_h,
                self.config.terminal_font_size,
            );
            self.ssh.ensure_default_local_session();
        }

        let metrics = self.engine.metrics();

        let pal = palette(cx);

        let content: AnyElement = match self.active_section {
            MainSection::Launcher => {
                views::launcher::render_launcher(self, &metrics, &pal, window, cx)
            }
            MainSection::Split => views::split::render_split(self, &pal, window, cx),
            MainSection::KnowledgeSlot => views::knowledge::render_knowledge(self, &pal, cx),
            MainSection::SshSlot => views::ssh::render_ssh(self, &pal, window, cx),
            MainSection::Database => views::database::render_database(self, &pal, cx),
            MainSection::Rdp => views::rdp::render_rdp(self, &pal, cx),
            MainSection::DevTools => views::devtools::render_devtools(self, &pal, cx),
            MainSection::ModuleStore | MainSection::Settings => {
                views::settings::render_settings(self, &metrics, &pal, cx)
            }
        };

        let mut root = div()
            .relative()
            .size_full()
            .key_context("AtelierShell")
            .track_focus(&self.focus_handle)
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                if this.active_resize.is_some() {
                    if ev.pressed_button != Some(MouseButton::Left) {
                        this.end_resize(cx);
                    } else {
                        this.update_resize(ev.position, cx);
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.active_resize.is_some() {
                        this.end_resize(cx);
                    }
                }),
            )
            .on_action(cx.listener(|this, _: &ToggleCommandPalette, window, cx| {
                if this.palette_open {
                    this.close_palette(window, cx);
                } else {
                    this.open_palette_with_prefix("", window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.sidebar_collapsed = !this.sidebar_collapsed;
                if this.active_section != MainSection::Launcher {
                    this.user_sidebar_collapsed = this.sidebar_collapsed;
                }
                this.persist_window_layout();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleSplit, _, cx| {
                if this.active_section == MainSection::Split {
                    let prev = this.last_non_split_section;
                    this.navigate_to(prev, cx);
                } else {
                    this.navigate_to(MainSection::Split, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &OpenSettings, _, cx| {
                this.navigate_to(MainSection::Settings, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseActiveTab, window, cx| {
                let sec = this.active_section;
                if sec != MainSection::Launcher {
                    this.close_tab(sec, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &NextTab, _, cx| {
                this.step_open_tab(1, cx);
            }))
            .on_action(cx.listener(|this, _: &PrevTab, _, cx| {
                this.step_open_tab(-1, cx);
            }))
            .on_action(cx.listener(|this, _: &DevToolRun, window, cx| {
                if this.active_section == MainSection::DevTools {
                    if this.active_devtool == DevToolKind::Http {
                        this.devtool_send_http(window, cx);
                    } else {
                        this.run_devtool_action(false, window, cx);
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &KnowledgeFindInDoc, window, cx| {
                if matches!(
                    this.active_section,
                    MainSection::KnowledgeSlot | MainSection::Split
                ) {
                    this.knowledge.open_doc_find(window, cx);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &KnowledgeToggleBold, window, cx| {
                if matches!(
                    this.active_section,
                    MainSection::KnowledgeSlot | MainSection::Split
                ) && this.knowledge.pane_mode != views::knowledge::KnowledgePaneMode::Reader
                {
                    this.knowledge.toggle_editor_bold(window, cx);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SaveDocument, window, cx| {
                if matches!(
                    this.active_section,
                    MainSection::KnowledgeSlot | MainSection::Split
                ) && this.knowledge.selected_doc_id.is_some()
                {
                    if this.knowledge.pane_mode != views::knowledge::KnowledgePaneMode::Reader {
                        this.knowledge.save_current_document(window, cx);
                    } else {
                        this.knowledge.status_msg = "已是最新保存状态".into();
                    }
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SshComposeSend, window, cx| {
                if matches!(this.active_section, MainSection::SshSlot | MainSection::Split) {
                    let use_broadcast =
                        this.ssh.broadcast.is_enabled() && !this.ssh.compose_secret_mode;
                    this.ssh
                        .request_dispatch_compose(use_broadcast, window, cx);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SshHistoryPrev, window, cx| {
                if matches!(this.active_section, MainSection::SshSlot | MainSection::Split)
                    && !this.ssh.compose_secret_mode
                {
                    this.ssh.step_compose_history(true, window, cx);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SshHistoryNext, window, cx| {
                if matches!(this.active_section, MainSection::SshSlot | MainSection::Split)
                    && !this.ssh.compose_secret_mode
                {
                    this.ssh.step_compose_history(false, window, cx);
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SshSearch, window, cx| {
                if this.active_section == MainSection::SshSlot {
                    this.ssh.search_open = true;
                    this.ssh.search_has_stepped = false;
                    this.ssh
                        .search_input
                        .update(cx, |i, cx| i.focus(window, cx));
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &DbRunSql, window, cx| {
                if matches!(this.active_section, MainSection::Database | MainSection::Split)
                    && this.database.active_subtab == views::database::DbSubTab::Query
                    && !this.database.is_busy()
                {
                    this.db_run_editor_sql(false, false, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DbCompletionNext, _, cx| {
                if matches!(this.active_section, MainSection::Database | MainSection::Split)
                    && this.database.active_subtab == views::database::DbSubTab::Query
                {
                    this.db_step_completion(1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DbCompletionPrev, _, cx| {
                if matches!(this.active_section, MainSection::Database | MainSection::Split)
                    && this.database.active_subtab == views::database::DbSubTab::Query
                {
                    this.db_step_completion(-1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DbCompletionApply, window, cx| {
                if matches!(this.active_section, MainSection::Database | MainSection::Split)
                    && this.database.active_subtab == views::database::DbSubTab::Query
                {
                    this.db_apply_selected_completion(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DbCompletionDismiss, _, cx| {
                if matches!(this.active_section, MainSection::Database | MainSection::Split)
                    && this.database.active_subtab == views::database::DbSubTab::Query
                {
                    this.database.completion_dismissed = true;
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &CloseOverlay, window, cx| {
                // 1. Global shell overlays (always highest priority)
                if this.palette_open {
                    this.close_palette(window, cx);
                    return;
                }
                if this.project_menu_open {
                    this.project_menu_open = false;
                    window.focus(&this.focus_handle);
                    cx.notify();
                    return;
                }

                // 2. Active-section-scoped overlays (never hijack hidden tabs!)
                let (sp_l, sp_r) = this.effective_split_kinds();
                let in_kn = this.active_section == MainSection::KnowledgeSlot
                    || (this.active_section == MainSection::Split
                        && (sp_l == views::split::SplitPaneKind::Knowledge
                            || sp_r == views::split::SplitPaneKind::Knowledge));
                let in_ssh = this.active_section == MainSection::SshSlot
                    || (this.active_section == MainSection::Split
                        && (sp_l == views::split::SplitPaneKind::Ssh
                            || sp_r == views::split::SplitPaneKind::Ssh));
                let in_db = this.active_section == MainSection::Database
                    || (this.active_section == MainSection::Split
                        && (sp_l == views::split::SplitPaneKind::Database
                            || sp_r == views::split::SplitPaneKind::Database));
                let in_rdp = this.active_section == MainSection::Rdp;
                let in_settings = matches!(
                    this.active_section,
                    MainSection::Settings | MainSection::ModuleStore
                );

                let mut closed = false;
                let mut custom_focus_set = false;
                if in_kn {
                    if this.knowledge.doc_find_open {
                        this.knowledge.doc_find_open = false;
                        closed = true;
                    } else if this.knowledge.close_popovers() {
                        closed = true;
                    } else if this.knowledge.github_pat_form_open {
                        this.knowledge.clear_github_pat_input(window, cx);
                        closed = true;
                    } else if this.knowledge.active_drawer != views::knowledge::KnowledgeDrawer::None
                    {
                        this.knowledge.close_active_drawer(window, cx);
                        closed = true;
                    }
                }
                if !closed && in_ssh {
                    let term_focused = this.ssh.canvas_focus.is_focused(window);
                    if this.ssh.more_menu_open {
                        this.ssh.more_menu_open = false;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.pending_confirm.is_some() {
                        this.ssh.pending_confirm = None;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.confirm_close_tab_id.is_some() {
                        this.ssh.confirm_close_tab_id = None;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.pending_tofu.is_some() {
                        this.ssh.pending_tofu = None;
                        closed = true;
                    } else if this
                        .ssh
                        .active_tab()
                        .is_some_and(|t| t.mfa_prompt.is_some())
                    {
                        this.ssh.dismiss_mfa_prompt(window, cx);
                        closed = true;
                    } else if this.ssh.compose_secret_mode {
                        this.ssh.compose_secret_mode = false;
                        this.ssh
                            .compose_secret_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.search_open {
                        this.ssh.search_open = false;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.add_host_open {
                        this.ssh.close_host_drawer(window, cx);
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.portal_bar_open {
                        this.ssh.close_portal_drawer(window, cx);
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.gateway_drawer_id.is_some() {
                        this.ssh.gateway_drawer_id = None;
                        this.ssh.gw_form_error = None;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.pending_import_hosts.is_some() {
                        this.ssh.pending_import_hosts = None;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.tools_drawer_open {
                        this.ssh.tools_drawer_open = false;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.sftp_mode != views::ssh::SftpViewMode::Hidden
                        && !term_focused
                    {
                        // Never steal Escape from vim/less when the terminal canvas itself has focus!
                        this.ssh.sftp_mode = views::ssh::SftpViewMode::Hidden;
                        this.ssh.sftp_pending_delete_path = None;
                        this.ssh.sftp_rename_target = None;
                        this.ssh.sftp_chmod_target = None;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    } else if this.ssh.diagnose_drawer_open {
                        this.ssh.diagnose_drawer_open = false;
                        window.focus(&this.ssh.canvas_focus);
                        custom_focus_set = true;
                        closed = true;
                    }
                }
                if !closed && in_db {
                    if this.database.tools_menu_open || this.database.more_menu_open {
                        this.database.tools_menu_open = false;
                        this.database.more_menu_open = false;
                        this.database.confirm_delete_conn_id = None;
                        closed = true;
                    } else if this.database.pending_confirm.is_some() {
                        this.database.pending_confirm = None;
                        closed = true;
                    } else if this.database.pending_kill_session.is_some() {
                        this.database.pending_kill_session = None;
                        closed = true;
                    } else if this.database.staged_edit_col.is_some() {
                        this.database.cancel_staged_cell_edit(window, cx);
                        closed = true;
                    } else if this.database.confirm_delete_conn_id.is_some() {
                        this.database.confirm_delete_conn_id = None;
                        closed = true;
                    } else if this.database.show_conn_form {
                        this.database.close_conn_form(window, cx);
                        closed = true;
                    } else if this.database.show_filter_bar {
                        this.database.show_filter_bar = false;
                        closed = true;
                    } else if this.database.show_inspector && this.active_section == MainSection::Split
                    {
                        this.database.show_inspector = false;
                        closed = true;
                    }
                }
                if !closed && in_rdp {
                    if this.rdp.pending_prod_share_confirm {
                        this.rdp.pending_prod_share_confirm = false;
                        closed = true;
                    } else if this.rdp.confirm_delete_host_id.is_some() {
                        this.rdp.confirm_delete_host_id = None;
                        closed = true;
                    } else if this.rdp.has_open_drawer() {
                        this.rdp.close_drawers();
                        closed = true;
                    }
                }
                if !closed && in_settings {
                    if this.project_settings.editor_open {
                        this.project_settings.close_editor();
                        closed = true;
                    } else if this.project_settings.confirm_delete_id.is_some() {
                        this.project_settings.confirm_delete_id = None;
                        closed = true;
                    } else if this.ai_settings.editor_open {
                        this.ai_settings.close_editor(window, cx);
                        closed = true;
                    } else if this.store_state.pending_install_module_id.is_some()
                        || this.store_state.confirm_uninstall_id.is_some()
                        || this.store_state.confirm_rollback_id.is_some()
                    {
                        this.store_state.clear_pending_confirms();
                        closed = true;
                    } else if this.sync.pending_pull_confirm
                        || this.sync.pending_restore_confirm
                        || this.sync.pending_conflict_restore_confirm
                    {
                        this.sync.clear_pending_confirms();
                        closed = true;
                    } else if this.ai_settings.confirm_delete_provider_id.is_some() {
                        this.ai_settings.confirm_delete_provider_id = None;
                        closed = true;
                    } else if this.mcp.confirm_rotate_token {
                        this.mcp.confirm_rotate_token = false;
                        closed = true;
                    } else if this.confirm_delete_secret_id.is_some() {
                        this.confirm_delete_secret_id = None;
                        closed = true;
                    } else if this.confirm_hibernate_sidecar {
                        this.confirm_hibernate_sidecar = false;
                        closed = true;
                    }
                }

                if closed {
                    if !custom_focus_set {
                        window.focus(&this.focus_handle);
                    }
                    cx.notify();
                } else {
                    // Never swallow Escape when no overlay is open!
                    cx.propagate();
                }
            }))
            .bg(pal.bg_1)
            .text_color(pal.text_1)
            .text_size(px(13.0))
            .child(
                h_flex()
                    .size_full()
                    .overflow_hidden()
                    .when(!self.sidebar_collapsed, |el| {
                        let sb_resizing = self
                            .active_resize
                            .is_some_and(|d| d.target == ResizeTarget::Sidebar);
                        el.child(self.render_sidebar(&pal, cx)).child(
                            ui::resize_divider_v("sb-resize", sb_resizing, &pal)
                                .tooltip(ui::tip("拖动调整侧栏宽度 · 双击还原"))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                        cx.stop_propagation();
                                        if ev.click_count >= 2 {
                                            this.sidebar_width = 248.0;
                                            cx.notify();
                                        } else {
                                            this.begin_resize(
                                                ResizeTarget::Sidebar,
                                                ev.position,
                                                this.sidebar_width,
                                                420.0,
                                                cx,
                                            );
                                        }
                                    }),
                                ),
                        )
                    })
                    .child(
                        v_flex()
                            .relative()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_hidden()
                            .child(self.render_tab_bar(&pal, window, cx))
                            .child(
                                v_flex()
                                    .relative()
                                    .flex_1()
                                    .min_h_0()
                                    .w_full()
                                    .overflow_hidden()
                                    .child(content),
                            )
                            .child(self.render_status_bar(&metrics, &pal, cx)),
                    ),
            );

        if self.project_menu_open && !self.sidebar_collapsed {
            root = root.child(self.render_project_menu_overlay(&pal, cx));
        }
        if self.palette_open {
            root = root.child(self.render_command_palette_overlay(&pal, window, cx));
        }
        root
    }
}

fn section_to_key(sec: MainSection) -> &'static str {
    match sec {
        MainSection::Launcher => "launcher",
        MainSection::Split => "split",
        MainSection::KnowledgeSlot => "knowledge",
        MainSection::SshSlot => "ssh",
        MainSection::Database => "database",
        MainSection::Rdp => "rdp",
        MainSection::DevTools => "devtools",
        MainSection::ModuleStore | MainSection::Settings => "settings",
    }
}

fn section_from_key(key: &str) -> MainSection {
    match key.trim().to_ascii_lowercase().as_str() {
        "split" => MainSection::Split,
        "knowledge" => MainSection::KnowledgeSlot,
        "ssh" | "terminal" => MainSection::SshSlot,
        "database" | "db" => MainSection::Database,
        "rdp" => MainSection::Rdp,
        "devtools" | "tools" => MainSection::DevTools,
        "settings" => MainSection::Settings,
        _ => MainSection::Launcher,
    }
}
